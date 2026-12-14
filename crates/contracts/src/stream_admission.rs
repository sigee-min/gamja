//! Request-scoped admission port. Only the gateway knows the budget implementation.
use parking_lot::Mutex;

#[derive(Debug, Clone, Copy)]
pub struct PlaneThrottleError {
    pub retry_after_secs: u64,
}

pub type Permit = Box<dyn Send + Sync>;
pub type Handoff = Box<dyn FnOnce(bool) -> Result<Permit, PlaneThrottleError> + Send>;

pub trait PlaneAdmissionHook: Send + Sync {
    fn try_acquire_preauth(&self) -> Result<Handoff, PlaneThrottleError>;
}

/// One owner moves from authentication to service and then into the response watchdog.
pub struct Admission(Mutex<State>);

#[derive(Default)]
struct State {
    pending: Option<Handoff>,
    _permit: Option<Permit>,
    rejection: Option<PlaneThrottleError>,
}

impl Admission {
    pub fn begin(hook: &dyn PlaneAdmissionHook) -> Result<Self, PlaneThrottleError> {
        Ok(Self(Mutex::new(State {
            pending: Some(hook.try_acquire_preauth()?),
            ..State::default()
        })))
    }

    /// Embedded listeners have one request budget and no plane partition.
    pub fn embedded(permit: Permit) -> Self {
        Self(Mutex::new(State {
            _permit: Some(permit),
            ..State::default()
        }))
    }

    pub fn handoff(&self, control: bool) -> Result<(), PlaneThrottleError> {
        let mut state = self.0.lock();
        if let Some(acquire) = state.pending.take() {
            match acquire(control) {
                Ok(permit) => state._permit = Some(permit),
                Err(err) => state.rejection = Some(err),
            }
        }
        state.rejection.map_or(Ok(()), Err)
    }

    pub fn release(&self) {
        *self.0.lock() = State::default();
    }

    pub fn rejection(&self) -> Option<PlaneThrottleError> {
        self.0.lock().rejection
    }
}
