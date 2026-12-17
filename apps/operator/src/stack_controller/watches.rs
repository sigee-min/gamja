use super::*;
use crate::{
    ControllerSpec,
    reconcile::{TenantWatchIndex, related_watch_stream},
};
use futures_util::StreamExt;
use kube::{Api, api::DynamicObject};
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
    controller: StackController,
    delays: Mutex<BTreeMap<String, u64>>,
}

#[async_trait::async_trait]
impl ControllerSpec for StackController {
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
                serde_json::from_value::<StackSpec>(obj.data["spec"].clone())
                && let Ok(groups) = crate::secret_resolver::grouped(&mut spec)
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
        let related = related_watch_stream(client, KIND, index, rx, false);
        let controller = Controller::for_stream_with(trigger, reader, res)
            .with_config(Config::default().concurrency(ctx.config.max_concurrent_reconciles as u16))
            .reconcile_on(related);
        let state = Arc::new(State {
            ctx,
            controller: StackController {
                cluster_uid: self.cluster_uid.clone(),
            },
            delays: Mutex::default(),
        });
        let events = controller.run(
            |obj, state: Arc<State>| {
                async move {
                    let uid = obj.uid().unwrap_or_default();
                    let ns = obj.namespace().unwrap_or_default();
                    let delay = if state
                        .controller
                        .reconcile(&state.ctx, &ns, &obj.name_any())
                        .await
                        .is_ok()
                    {
                        state.delays.lock().remove(&uid);
                        state
                            .ctx
                            .config
                            .jittered_resync_interval(getrandom::u64().unwrap_or_default())
                    } else {
                        let mut delays = state.delays.lock();
                        let d = delays.entry(uid).or_insert(1);
                        let delay = Duration::from_secs(*d);
                        *d = (*d * 2).min(300);
                        delay
                    };
                    Ok::<_, std::convert::Infallible>(Action::requeue(delay))
                }
                .boxed()
            },
            |_, err, _| match *err {},
            state,
        );
        tokio::pin!(events);
        loop {
            tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                event = events.next() => {
                    if event.is_none() {
                        return Err(model::Error::backend_message("GamjaStack watcher stopped"));
                    }
                }
            }
        }
    }
}
