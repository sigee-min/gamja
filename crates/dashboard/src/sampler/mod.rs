use crate::{model::Sample, provider::Provider};
use ::model::{Error, Result};
use contracts::console::{ConsoleAsset, ConsoleUi};
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use std::{future::Future, pin::Pin, sync::Arc};

#[derive(Clone)]
pub struct Settings {
    pub interval: Duration,
    pub history_samples: usize,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(5),
            history_samples: 120,
        }
    }
}
struct Cache {
    bytes: Arc<Vec<u8>>,
    updated_at: Instant,
}
pub struct Dashboard {
    provider: Arc<dyn Provider>,
    settings: Settings,
    cache: Mutex<Cache>,
    history: Mutex<crate::history::History>,
    stop: tokio::sync::watch::Sender<bool>,
    task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    operation: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    jobs: Arc<Mutex<crate::management::Jobs>>,
    closing: Arc<AtomicBool>,
}
impl Dashboard {
    pub async fn new(provider: Arc<dyn Provider>, settings: Settings) -> Result<Arc<Self>> {
        if !(Duration::from_secs(1)..=Duration::from_secs(60)).contains(&settings.interval)
            || settings.history_samples == 0
            || settings.history_samples > 120
        {
            return Err(Error::InvalidArgument(
                "invalid dashboard sampling limits".into(),
            ));
        }
        let (stop, mut stopping) = tokio::sync::watch::channel(false);
        let this = Arc::new(Self {
            provider,
            settings: settings.clone(),
            cache: Mutex::new(Cache {
                bytes: Arc::new(Vec::new()),
                updated_at: Instant::now(),
            }),
            history: Mutex::new(crate::history::History::new(settings.history_samples)),
            stop,
            task: tokio::sync::Mutex::new(None),
            operation: tokio::sync::Mutex::new(None),
            jobs: Arc::new(Mutex::new(crate::management::Jobs::default())),
            closing: Arc::new(AtomicBool::new(false)),
        });
        this.refresh().await?;
        let weak = Arc::downgrade(&this);
        let mut schedule = model::JitterSchedule::new_default(this.settings.interval);
        let task = tokio::spawn(async move {
            // First refresh ran synchronously above; desynchronize the periodic cadence.
            let mut wait = schedule.initial_phase();
            loop {
                tokio::select! {_ = tokio::time::sleep(wait)=>{},_ = stopping.changed()=>break}
                wait = schedule.next_interval();
                if *stopping.borrow() {
                    break;
                }
                let Some(this) = weak.upgrade() else {
                    break;
                };
                let _ = this.refresh().await;
            }
        });
        *this.task.lock().await = Some(task);
        Ok(this)
    }
    pub async fn stop_sampling(&self, timeout: Duration) -> Result<()> {
        let _ = self.stop.send(true);
        tokio::time::timeout(timeout, async {
            let mut slot = self.task.lock().await;
            if let Some(task) = slot.as_mut() {
                let result = task.await;
                slot.take();
                result.map_err(|_| {
                    Error::ResourceExhausted("dashboard sampler failed during drain".into())
                })?;
            }
            Ok(())
        })
        .await
        .map_err(|_| {
            Error::ResourceExhausted("dashboard sampler did not drain before deadline".into())
        })?
    }
    async fn refresh(&self) -> Result<()> {
        let provider = self.provider.clone();
        let mut snapshot = tokio::task::spawn_blocking(move || provider.snapshot())
            .await
            .map_err(|_| Error::ResourceExhausted("dashboard sampler failed".into()))??;
        let mut jobs: Vec<_> = self.jobs.lock().records.iter().cloned().collect();
        jobs.extend(snapshot.jobs);
        jobs.truncate(16);
        snapshot.jobs = jobs;
        snapshot.validate_fields()?;
        let bytes = if snapshot.history.is_empty() {
            let sample = Sample {
                at_ms: snapshot.captured_at_ms,
                read_iops: snapshot.performance.read_iops,
                write_iops: snapshot.performance.write_iops,
                p99_ms: snapshot.performance.p99_ms,
                rss_bytes: snapshot.memory.rss_bytes,
                accounted_bytes: snapshot.memory.accounted_bytes,
            };
            let mut history = self.history.lock();
            let mut next = history.clone();
            next.push(&sample);
            let windows = next.windows();
            for derived in windows.latest().into_iter().flatten() {
                crate::model::Snapshot::validate_sample(derived)?;
            }
            snapshot.history = windows.recent;
            snapshot.history_hour = windows.hour;
            snapshot.history_six_hours = windows.six_hours;
            let bytes = snapshot.encode_bounded()?;
            *history = next;
            bytes
        } else {
            snapshot.encode_bounded()?
        };
        let next = Arc::new(bytes);
        drop({
            let mut cache = self.cache.lock();
            cache.updated_at = Instant::now();
            std::mem::replace(&mut cache.bytes, next)
        });
        Ok(())
    }
}
impl ConsoleUi for Dashboard {
    fn preview_placement(
        &self,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async move {
            let mut slot = self
                .operation
                .try_lock()
                .map_err(|_| Error::Conflict("management worker is busy".into()))?;
            if self.closing.load(Ordering::Acquire) {
                return Err(Error::ResourceExhausted("console is draining".into()));
            }
            if slot.as_ref().is_some_and(|task| !task.is_finished()) {
                return Err(Error::Conflict("management worker is busy".into()));
            }
            let provider = self.provider.clone();
            let (send, receive) = tokio::sync::oneshot::channel();
            *slot = Some(tokio::task::spawn_blocking(move || {
                let _ = send.send(provider.preview_placement(&bytes));
            }));
            drop(slot);
            receive
                .await
                .map_err(|_| Error::ResourceExhausted("placement preview stopped".into()))?
        })
    }

    fn command(
        &self,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async move {
            let request: crate::management::Request = serde_json::from_slice(&bytes)
                .map_err(|_| Error::InvalidArgument("invalid management command".into()))?;
            let mut slot = self.operation.lock().await;
            if self.closing.load(Ordering::Acquire) {
                return Err(Error::ResourceExhausted("console is draining".into()));
            }
            if slot.as_ref().is_some_and(|task| !task.is_finished()) {
                return Err(Error::Conflict("management worker is busy".into()));
            }
            if let Some(task) = slot.take() {
                task.await
                    .map_err(|_| Error::ResourceExhausted("management worker failed".into()))?;
            }
            let bytes = Arc::clone(&self.cache.lock().bytes);
            let snapshot: crate::model::Snapshot =
                serde_json::from_slice(&bytes).map_err(|_| Error::NotFound)?;
            if !snapshot
                .management
                .iter()
                .any(|c| c == request.command.name())
            {
                return Err(Error::NotFound);
            }
            if request.command.name() != "analyze" && request.confirmation != snapshot.volume.id {
                return Err(Error::InvalidArgument(
                    "volume confirmation does not match".into(),
                ));
            }
            let job = self.jobs.lock().start(request.command.name())?;
            let shutdown = matches!(
                request.command,
                crate::management::Command::Drain
                    | crate::management::Command::Handoff
                    | crate::management::Command::Restart
                    | crate::management::Command::Replace { .. }
                    | crate::management::Command::Remove { .. }
            );
            let provider = self.provider.clone();
            let jobs = self.jobs.clone();
            let id = job.id;
            let cancelled = self.closing.clone();
            *slot = Some(tokio::task::spawn_blocking(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    provider.execute(request.command, &cancelled)
                }))
                .unwrap_or_else(|_| {
                    Err(Error::OutcomeUnknown(
                        "management worker panicked; verify storage state".into(),
                    ))
                });
                jobs.lock().finish(id, result);
            }));
            if shutdown {
                if let Some(task) = slot.as_mut() {
                    task.await
                        .map_err(|_| Error::OutcomeUnknown("lifecycle request failed".into()))?;
                }
                slot.take();
                let current = self
                    .jobs
                    .lock()
                    .records
                    .front()
                    .cloned()
                    .ok_or(Error::NotFound)?;
                return serde_json::to_vec(&current).map_err(Error::backend);
            }
            serde_json::to_vec(&job).map_err(Error::backend)
        })
    }
    fn quiesce(&self, timeout: Duration) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            self.closing.store(true, Ordering::Release);
            tokio::time::timeout(timeout, async {
                let mut operation = self.operation.lock().await;
                if let Some(task) = operation.as_mut() {
                    task.await.map_err(|_| {
                        Error::OutcomeUnknown("management task failed during drain".into())
                    })?;
                }
                operation.take();
                self.stop_sampling(timeout).await
            })
            .await
            .map_err(|_| Error::ResourceExhausted("management work did not drain".into()))?
        })
    }
    fn asset(&self, path: &str) -> Option<ConsoleAsset> {
        crate::assets::get_admin_asset(path)
    }
    fn snapshot(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async move {
            let (bytes, updated_at) = {
                let cache = self.cache.lock();
                (Arc::clone(&cache.bytes), cache.updated_at)
            };
            if updated_at.elapsed() > self.settings.interval * 3 {
                return Err(Error::ResourceExhausted(
                    "dashboard telemetry is stale".into(),
                ));
            }
            Ok((*bytes).clone())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Seq(std::sync::atomic::AtomicU64);
    impl Provider for Seq {
        fn snapshot(&self) -> Result<crate::model::Snapshot> {
            let n = self.0.fetch_add(1, Ordering::SeqCst);
            (n != 2).then_some(()).ok_or(Error::NotFound)?;
            let mut s: crate::model::Snapshot =
                serde_json::from_str(include_str!("../../examples/fixtures/overview.json"))
                    .map_err(Error::backend)?;
            s.captured_at_ms = 1_000 + n;
            Ok(s)
        }
    }
    #[tokio::test]
    async fn cached_snapshot_semantics() -> Result<()> {
        let ui = Dashboard::new(Arc::new(Seq(0.into())), Settings::default()).await?;
        let v0 = ui.snapshot().await?;
        let (r, x, y, z) = tokio::join!(ui.refresh(), ui.snapshot(), ui.snapshot(), ui.snapshot());
        let ((), v1) = (r?, ui.snapshot().await?);
        assert!(v1 != v0 && [x?, y?, z?].into_iter().all(|b| b == v0 || b == v1));
        assert!(ui.refresh().await.is_err() && ui.snapshot().await? == v1);
        ui.cache.lock().updated_at -= Duration::from_secs(16);
        let stale = ui.snapshot().await;
        assert!(matches!(stale, Err(Error::ResourceExhausted(_))));
        ui.stop_sampling(Duration::from_secs(5)).await
    }
}
