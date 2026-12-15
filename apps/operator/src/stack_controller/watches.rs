use super::*;
use crate::ControllerSpec;
use futures_util::{StreamExt, stream};
use k8s_openapi::api::core::v1::Secret;
use kube_runtime::{
    Config, Controller, Predicate, WatchStreamExt,
    controller::Action,
    predicates,
    reflector::{self, ObjectRef, store::Writer},
    watcher::{self, Event},
};
use parking_lot::Mutex;
use std::{collections::BTreeSet, time::Duration};
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::UnboundedReceiverStream;

#[derive(Default)]
struct Tenant {
    secrets: BTreeMap<String, BTreeSet<String>>,
    stacks: BTreeSet<String>,
    stop: Option<watch::Sender<()>>,
}

type Index = Arc<Mutex<BTreeMap<String, Tenant>>>;

impl Tenant {
    fn update(&mut self, obj: &DynamicObject, remove: bool) {
        let name = obj.name_any();
        self.secrets.retain(|_, refs| {
            refs.remove(&name);
            !refs.is_empty()
        });
        if remove {
            self.stacks.remove(&name);
            return;
        }
        self.stacks.insert(name.clone());
        if let Ok(mut spec) = serde_json::from_value::<StackSpec>(obj.data["spec"].clone())
            && let Ok(groups) = crate::secret_resolver::grouped(&mut spec)
        {
            for secret in groups.into_keys() {
                self.secrets.entry(secret).or_default().insert(name.clone());
            }
        }
    }
}

struct State {
    ctx: ControllerContext,
    controller: StackController,
    delays: Mutex<BTreeMap<String, u64>>,
}

#[async_trait::async_trait]
impl ControllerSpec for StackController {
    fn kind(&self) -> &'static str {
        "GamjaStack"
    }
    async fn run(
        &self,
        ctx: ControllerContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> model::Result<()> {
        let client = ctx.client.clone();
        let api = Api::<DynamicObject>::all_with(client.clone(), &resource());
        let writer = Writer::new(resource());
        let reader = writer.as_reader();
        let index = Index::default();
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
            let tenant = index.entry(ns.clone()).or_default();
            tenant.update(obj, matches!(event, Event::Delete(_)));
            if tenant.stacks.is_empty() {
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
        // Never request cluster-wide Secret or ConfigMap access. Watch metadata
        // only, one pair per namespace, until its last CR is removed.
        let related =
            UnboundedReceiverStream::new(rx).flat_map_unordered(None, move |(ns, mut done)| {
                let secrets = watcher::watcher(
                    Api::<kube::core::PartialObjectMeta<Secret>>::namespaced(client.clone(), &ns),
                    Default::default(),
                )
                .default_backoff()
                .touched_objects();
                let lookup = index.clone();
                let namespace = ns.clone();
                let secrets = secrets.flat_map(move |res| {
                    let refs = res
                        .ok()
                        .and_then(|o| {
                            lookup
                                .lock()
                                .get(&namespace)?
                                .secrets
                                .get(&o.name_any())
                                .cloned()
                        })
                        .unwrap_or_default();
                    let ns = namespace.clone();
                    stream::iter(
                        refs.into_iter()
                            .map(move |name| ObjectRef::new_with(&name, resource()).within(&ns)),
                    )
                });
                let outputs = watcher::watcher(
                    Api::<kube::core::PartialObjectMeta<ConfigMap>>::namespaced(
                        client.clone(),
                        &ns,
                    ),
                    Default::default(),
                )
                .default_backoff()
                .touched_objects()
                .filter_map(move |res| {
                    let owner = res.ok().and_then(|o| {
                        o.owner_references()
                            .iter()
                            .find(|r| {
                                r.controller == Some(true)
                                    && r.kind == "GamjaStack"
                                    && r.api_version == "stack.gamja.io/v1alpha1"
                            })
                            .map(|r| ObjectRef::new_with(&r.name, resource()).within(&ns))
                    });
                    std::future::ready(owner)
                });
                stream::select(secrets, outputs)
                    .take_until(async move {
                        let _ = done.changed().await;
                    })
                    .boxed()
            });
        let controller = Controller::for_stream_with(trigger, reader, resource())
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
                use futures_util::FutureExt;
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
                _=shutdown.changed()=>return Ok(()),
                event=events.next()=>if event.is_none(){return Err(model::Error::backend_message("GamjaStack watcher stopped"))}
            }
        }
    }
}
