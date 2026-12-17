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

