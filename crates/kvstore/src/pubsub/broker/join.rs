//! Keep a command's unrouted reservations isolated through cancellation.
use std::sync::Arc;

use tokio::sync::OwnedMutexGuard;

use super::{BrokerState, PubSubBroker, PubSubScope, RespValue, SubKind};

impl PubSubBroker {
    // Serialize membership changes only for this connection. A duplicate must
    // never acknowledge a reservation that can still roll back.
    pub(super) async fn lock_commands(&self, id: u64) -> Result<OwnedMutexGuard<()>, RespValue> {
        let commands = self
            .state
            .read()
            .await
            .subscribers
            .get(&id)
            .map(|slot| Arc::clone(&slot.commands))
            .ok_or_else(|| RespValue::error("ERR subscriber disconnected"))?;
        Ok(commands.lock_owned().await)
    }
}

struct Reservation {
    _command: OwnedMutexGuard<()>,
    kind: SubKind,
    id: u64,
    scope: PubSubScope,
    added: Vec<String>,
}

impl Reservation {
    fn rollback(self, state: &mut BrokerState) {
        for name in self.added {
            state.remove_membership(self.kind, self.id, &self.scope, &name);
        }
    }
}

pub(super) struct Pending<'a> {
    broker: &'a Arc<PubSubBroker>,
    reservation: Option<Reservation>,
}

impl<'a> Pending<'a> {
    pub(super) fn new(
        broker: &'a Arc<PubSubBroker>,
        command: OwnedMutexGuard<()>,
        kind: SubKind,
        id: u64,
        scope: PubSubScope,
        added: Vec<String>,
    ) -> Self {
        Self {
            broker,
            reservation: Some(Reservation {
                _command: command,
                kind,
                id,
                scope,
                added,
            }),
        }
    }

    pub(super) async fn finish(mut self, result: Result<(), RespValue>) -> Result<(), RespValue> {
        let mut state = self.broker.state.write().await;
        let Some(join) = self.reservation.take() else {
            unreachable!()
        };
        if let Err(err) = result {
            join.rollback(&mut state);
            return Err(err);
        }
        if !state.subscribers.contains_key(&join.id) {
            return Err(RespValue::error("ERR subscriber disconnected"));
        }
        for name in join.added {
            state.route_membership(join.kind, join.id, &join.scope, &name);
        }
        Ok(())
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        let Some(join) = self.reservation.take() else {
            return;
        };
        if let Ok(mut state) = self.broker.state.try_write() {
            join.rollback(&mut state);
        } else {
            // Keep the connection's command guard until cleanup has the lock.
            let broker = Arc::clone(self.broker);
            tokio::spawn(async move {
                let mut state = broker.state.write().await;
                join.rollback(&mut state);
            });
        }
    }
}
