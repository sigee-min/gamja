use super::*;
use crate::{
    ControllerSpec,
    reconcile::{TenantWatchIndex, related_watch_stream},
};
use futures_util::{FutureExt, StreamExt};
use kube::{Api, ResourceExt, api::DynamicObject};
use kube_runtime::{
    Config, Controller, Predicate, WatchStreamExt,
    controller::Action,
    predicates,
    reflector::{self, store::Writer},
    watcher::{self, Event},
};
use parking_lot::Mutex;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::sync::{mpsc, watch};

struct State {
    ctx: ControllerContext,
    controller: PreviewController,
    delays: Mutex<BTreeMap<String, u64>>,
}

#[async_trait::async_trait]
impl ControllerSpec for PreviewController {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn run(
        &self,
        ctx: ControllerContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> model::Result<()> {
        let client = ctx.client.clone();
        let res = api_resource(KIND);
        let api = Api::<DynamicObject>::all_with(client.clone(), &res);
        let writer = Writer::new(res.clone());
        let reader = writer.as_reader();
        let index = TenantWatchIndex::default();
        let subscribed = index.clone();
        let (tx, rx) = mpsc::unbounded_channel();
        let primary = watcher::watcher(api, Default::default()).inspect(move |event| {
            let Ok(event) = event else { return };
            let mut index = subscribed.lock();
            let obj = match event {
                Event::Init => {
                    index.clear();
                    return;
                }
                Event::InitDone => return,
                Event::Apply(o) | Event::InitApply(o) | Event::Delete(o) => o,
            };
            let Some(ns) = obj.namespace() else { return };
            let remove = matches!(event, Event::Delete(_));
            let secrets = if remove {
                Vec::new()
            } else if let Ok(mut spec) =
                serde_json::from_value::<PreviewSpec>(obj.data["spec"].clone())
                && let Ok(groups) = crate::secret_resolver::grouped(&mut spec.stack)
            {
                groups.into_keys().collect()
            } else {
                Vec::new()
            };
            let tenant = index.entry(ns.clone()).or_default();
            tenant.update_cr(&obj.name_any(), remove, secrets);
            if tenant.crs.is_empty() {
                index.remove(&ns);
            } else if tenant.stop.is_none() {
                let (stop, done) = watch::channel(());
                tenant.stop = Some(stop);
                let _ = tx.send((ns, done));
            }
        });
        let trigger = reflector::reflector(writer, primary)
            .applied_objects()
            .predicate_filter(
                predicates::generation
                    .combine(predicates::annotations)
                    .combine(|obj: &DynamicObject| {
                        Some(u64::from(obj.metadata.deletion_timestamp.is_some()))
                    }),
                Default::default(),
            );
        let related = related_watch_stream(client, KIND, index, rx, true);
        let controller = Controller::for_stream_with(trigger, reader, res)
            .with_config(Config::default().concurrency(ctx.config.max_concurrent_reconciles as u16))
            .reconcile_on(related);
        let state = Arc::new(State {
            ctx: ctx.clone(),
            controller: self.clone(),
            delays: Mutex::default(),
        });
        let events = controller.run(
            |obj, state: Arc<State>| {
                async move {
                    let uid = obj.uid().unwrap_or_default();
                    let ns = obj.namespace().unwrap_or_default();
                    let delay = match state
                        .controller
                        .reconcile(&state.ctx, &ns, &obj.name_any())
                        .await
                    {
                        Ok(ttl_hint) => {
                            state.delays.lock().remove(&uid);
                            let resync = state
                                .ctx
                                .config
                                .jittered_resync_interval(getrandom::u64().unwrap_or_default());
                            ttl_hint.map_or(resync, |hint| hint.min(resync))
                        }
                        Err(_) => {
                            let mut delays = state.delays.lock();
                            let d = delays.entry(uid).or_insert(1);
                            let delay = Duration::from_secs(*d);
                            *d = (*d * 2).min(300);
                            delay
                        }
                    };
                    Ok::<_, std::convert::Infallible>(Action::requeue(delay))
                }
                .boxed()
            },
            |_, err, _| match *err {},
            state,
        );

        let mut sweep_tick = tokio::time::interval(self.sweep_interval);
        sweep_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick so initial startup lets primary watches settle first.
        sweep_tick.tick().await;

        tokio::pin!(events);
        loop {
            tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                _ = sweep_tick.tick() => {
                    let _ = self.sweep_once(&ctx).await;
                }
                event = events.next() => {
                    if event.is_none() {
                        return Err(model::Error::backend_message("GamjaPreview watcher stopped"));
                    }
                }
            }
        }
    }
}
