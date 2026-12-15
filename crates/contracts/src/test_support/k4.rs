//! Restartable four-shard test fixtures. Configuration owns persistent
//! storage and outlives every generation of live handles.
use model::Result;
use std::ops::Deref;

pub const SHARDS: usize = 4;

pub trait Fixture {
    type Running;
    fn open(&self, fresh: bool) -> Result<Self::Running>;
    fn close(running: Self::Running) -> Result<()> {
        drop(running);
        Ok(())
    }
}

pub struct K4<F: Fixture> {
    running: Option<F::Running>,
    config: F,
}

impl<F: Fixture> K4<F> {
    pub fn start(config: F, fresh: bool) -> Result<Self> {
        let running = config.open(fresh)?;
        Ok(Self {
            running: Some(running),
            config,
        })
    }

    /// Release locks before changing roles. A failed close or reopen leaves
    /// no stale handle for the next test operation to use.
    pub fn restart(&mut self, change: impl FnOnce(&mut F)) -> Result<()> {
        self.stop()?;
        change(&mut self.config);
        self.running = Some(self.config.open(false)?);
        Ok(())
    }

    pub fn stop(&mut self) -> Result<()> {
        if let Some(live) = self.running.take() {
            F::close(live)?;
        }
        Ok(())
    }

    pub fn config(&self) -> &F {
        &self.config
    }
    pub fn shutdown(mut self) -> Result<()> {
        self.stop()
    }
}

impl<F: Fixture> Deref for K4<F> {
    type Target = F::Running;
    fn deref(&self) -> &Self::Target {
        match &self.running {
            Some(live) => live,
            None => panic!("fixture is stopped"),
        }
    }
}

impl<F: Fixture> std::ops::DerefMut for K4<F> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match &mut self.running {
            Some(live) => live,
            None => panic!("fixture is stopped"),
        }
    }
}
impl<F: Fixture> Drop for K4<F> {
    fn drop(&mut self) {
        if let Err(error) = self.stop()
            && !std::thread::panicking()
        {
            panic!("K4 shutdown failed: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::Fault;
    use parking_lot::Mutex;
    use std::sync::{Arc, Barrier};

    #[derive(Default)]
    struct Images {
        events: Mutex<Vec<&'static str>>,
        close: Fault,
    }
    impl Fixture for Arc<Images> {
        type Running = Self;
        fn open(&self, fresh: bool) -> Result<Self> {
            self.events
                .lock()
                .push(if fresh { "create" } else { "reopen" });
            Ok(self.clone())
        }
        fn close(live: Self) -> Result<()> {
            live.events.lock().push("close");
            live.close.check()
        }
    }
    #[test]
    fn parallel_teardown_fences_failed_close_before_role_change() {
        let barrier = Barrier::new(SHARDS);
        std::thread::scope(|scope| {
            for shard in 0..SHARDS {
                let barrier = &barrier;
                scope.spawn(move || {
                    let images = Arc::new(Images::default());
                    let Ok(mut node) = K4::start(images.clone(), true) else {
                        panic!("open failed")
                    };
                    if shard == 0 {
                        images.close.fail_io_after(0, "close");
                    }
                    barrier.wait();
                    let result = node.restart(|state| state.events.lock().push("promote"));
                    drop(node);
                    assert_eq!(Arc::strong_count(&images), 1);
                    if shard == 0 {
                        assert!(matches!(result, Err(model::Error::Io(_))));
                        assert_eq!(images.close.calls.count(), 1);
                        assert_eq!(*images.events.lock(), ["create", "close"]);
                    } else {
                        assert!(result.is_ok());
                        assert_eq!(
                            *images.events.lock(),
                            ["create", "close", "promote", "reopen", "close"]
                        );
                    }
                });
            }
        });
    }
}
