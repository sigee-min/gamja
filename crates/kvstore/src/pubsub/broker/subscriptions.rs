//! Subscription commands, activation waits, and stripe startup for `PubSubBroker`.

use std::collections::{BTreeMap, BTreeSet};
use std::future::poll_fn;
use std::sync::Arc;
use std::task::Poll;

use bytes::Bytes;
use tokio::sync::watch;

use super::super::poller::{
    ACTIVATION_TIMED_OUT_ERR, Activation, StripePollerSpec, spawn_stripe_poller,
};
use super::{
    BrokerState, PubSubBroker, PubSubScope, SubKind, SubscriberSlot, join, parse_single_name,
};
use crate::resp::RespValue;

impl PubSubBroker {
    /// Subscribe `sub_id` to one or more exact channels (`SUBSCRIBE ch...`). Returns only
    /// after every required stripe completes a pass for the new registrations.
    pub async fn subscribe(
        self: &Arc<Self>,
        sub_id: u64,
        channels: &[Bytes],
    ) -> Result<Vec<RespValue>, RespValue> {
        self.add_subscriptions(SubKind::Exact, sub_id, channels)
            .await
    }

    /// Subscribe `sub_id` to one or more glob patterns (`PSUBSCRIBE pat...`). Returns only
    /// after every required stripe completes a pass for the new registrations.
    pub async fn psubscribe(
        self: &Arc<Self>,
        sub_id: u64,
        patterns: &[Bytes],
    ) -> Result<Vec<RespValue>, RespValue> {
        self.add_subscriptions(SubKind::Pattern, sub_id, patterns)
            .await
    }

    /// Unsubscribe `sub_id` from specified channels, or all channels if `channels` is empty.
    pub async fn unsubscribe(
        &self,
        sub_id: u64,
        channels: &[Bytes],
    ) -> Result<Vec<RespValue>, RespValue> {
        self.remove_subscriptions(SubKind::Exact, sub_id, channels)
            .await
    }

    /// Unsubscribe `sub_id` from specified glob patterns, or all patterns if `patterns` is empty.
    pub async fn punsubscribe(
        &self,
        sub_id: u64,
        patterns: &[Bytes],
    ) -> Result<Vec<RespValue>, RespValue> {
        self.remove_subscriptions(SubKind::Pattern, sub_id, patterns)
            .await
    }

    async fn add_subscriptions(
        self: &Arc<Self>,
        kind: SubKind,
        sub_id: u64,
        raw: &[Bytes],
    ) -> Result<Vec<RespValue>, RespValue> {
        let (command, ack, _) = kind.verbs();
        if raw.is_empty() {
            return Err(RespValue::error(format!(
                "ERR wrong number of arguments for '{command}' command"
            )));
        }
        let parsed = parse_names(raw, kind.label())?;
        let command = self.lock_commands(sub_id).await?;
        let mut st = self.state.write().await;
        let slot = subscriber_slot(&st, sub_id)?;
        let new_count = parsed
            .iter()
            .filter(|name| !slot.names(kind).contains(*name))
            .collect::<BTreeSet<_>>()
            .len();
        if slot.total_subscriptions().saturating_add(new_count)
            > self.config.max_subscriptions_per_conn
        {
            return Err(RespValue::error(format!(
                "ERR max subscriptions per connection ({}) exceeded",
                self.config.max_subscriptions_per_conn
            )));
        }
        let scope = slot.scope.clone();
        let mut frames = Vec::with_capacity(parsed.len());
        let mut added = Vec::new();
        let mut activations = BTreeMap::new();
        for name in parsed {
            if st.add_membership(kind, sub_id, &scope, &name) {
                for stripe in kind.stripes(&name) {
                    activations
                        .entry(stripe)
                        .or_insert_with(|| self.ensure_stripe_poller(&mut st, &scope, stripe));
                }
                added.push(name.clone());
            }
            frames.push(ack_frame(&st, sub_id, ack, RespValue::bulk(name)));
        }
        if added.is_empty() {
            return Ok(frames);
        }
        let pending = join::Pending::new(self, command, kind, sub_id, scope, added);
        drop(st);
        let activated = self.await_activation(activations.into_values()).await;
        pending.finish(activated).await?;
        Ok(frames)
    }

    async fn remove_subscriptions(
        &self,
        kind: SubKind,
        sub_id: u64,
        raw: &[Bytes],
    ) -> Result<Vec<RespValue>, RespValue> {
        let (_, _, ack) = kind.verbs();
        let _command = self.lock_commands(sub_id).await?;
        let mut st = self.state.write().await;
        let slot = subscriber_slot(&st, sub_id)?;
        let scope = slot.scope.clone();
        let targets = if raw.is_empty() {
            slot.names(kind).iter().cloned().collect()
        } else {
            parse_names(raw, kind.label())?
        };
        if targets.is_empty() {
            return Ok(vec![ack_frame(&st, sub_id, ack, RespValue::Null)]);
        }
        Ok(targets
            .into_iter()
            .map(|name| {
                st.remove_membership(kind, sub_id, &scope, &name);
                ack_frame(&st, sub_id, ack, RespValue::bulk(name))
            })
            .collect())
    }

    /// Wait (bounded by `activation_timeout`) until every stripe completes its required pass.
    async fn await_activation(
        &self,
        activations: impl Iterator<Item = (u64, watch::Receiver<Activation>)>,
    ) -> Result<(), RespValue> {
        let mut pending: Vec<_> = activations
            .map(|(target, mut rx)| {
                Box::pin(async move {
                    let state = rx
                        .wait_for(|a| match a {
                            Activation::Priming => false,
                            Activation::Ready(pass) => *pass >= target,
                            Activation::Failed(_) => true,
                        })
                        .await
                        .map_err(|_| {
                            RespValue::error("ERR pubsub stripe stopped during activation")
                        })?;
                    if let Activation::Failed(err) = *state {
                        return Err(err.into_resp());
                    }
                    Ok(())
                })
            })
            .collect();
        // Poll all remaining receivers together (at most PUBSUB_STRIPES). A stripe
        // retrying back-pressure must not hide another stripe's definitive failure.
        let wait = poll_fn(|cx| {
            let mut i = 0;
            while i < pending.len() {
                match pending[i].as_mut().poll(cx) {
                    Poll::Ready(Ok(())) => drop(pending.swap_remove(i)),
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => i += 1,
                }
            }
            if pending.is_empty() {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        });
        tokio::time::timeout(self.config.activation_timeout, wait)
            .await
            .unwrap_or_else(|_| Err(RespValue::error(ACTIVATION_TIMED_OUT_ERR)))
    }

    /// Return the activation receiver of `(scope, stripe)`, spawning a fresh poller (whose
    /// first cycle is the baseline) if none is running or the previous one failed.
    fn ensure_stripe_poller(
        self: &Arc<Self>,
        st: &mut BrokerState,
        scope: &PubSubScope,
        stripe: u8,
    ) -> (u64, watch::Receiver<Activation>) {
        let key = (scope.clone(), stripe);
        if let Some(handle) = st.active_pollers.get(&key)
            && !handle.failed()
        {
            return handle.next_pass();
        }
        let handle = spawn_stripe_poller(StripePollerSpec {
            broker: Arc::downgrade(self),
            table: Arc::clone(&self.table),
            clock: Arc::clone(&self.clock),
            table_id: self.config.pubsub_table_id,
            scope: scope.clone(),
            stripe,
            pod_id: self.config.pod_id.to_string(),
            poll_interval: self.config.poll_interval,
            jitter_bps: self.config.poll_jitter_bps,
            activation_timeout: self.config.activation_timeout,
            poll_counter: Arc::clone(&self.ddb_polls),
            query_permits: Arc::clone(&self.query_permits),
        });
        let activation = handle.first_pass();
        if let Some(previous) = st.active_pollers.insert(key, handle) {
            previous.stop();
        }
        activation
    }
}

fn subscriber_slot(st: &BrokerState, sub_id: u64) -> Result<&SubscriberSlot, RespValue> {
    st.subscribers
        .get(&sub_id)
        .ok_or_else(|| RespValue::error("ERR subscriber disconnected"))
}

fn ack_frame(st: &BrokerState, sub_id: u64, kind: &'static str, name: RespValue) -> RespValue {
    RespValue::Push(vec![
        RespValue::bulk(kind),
        name,
        RespValue::integer(st.total_subscriptions(sub_id) as i64),
    ])
}

fn parse_names(raw: &[Bytes], label: &str) -> Result<Vec<String>, RespValue> {
    raw.iter()
        .map(|item| parse_single_name(item, label).map(str::to_owned))
        .collect()
}
