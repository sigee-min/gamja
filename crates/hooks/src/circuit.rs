#![forbid(unsafe_code)]
//! Per-hook circuit breaker (`Closed` -> `Open` -> `HalfOpen` -> `Closed`).

/// Current circuit breaker state for a single webhook target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open { opened_at_ms: u64 },
    HalfOpen { probe_in_flight: bool },
}

/// Configuration for per-hook circuit breaking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CircuitBreakerConfig {
    pub failure_threshold: u32,
    pub cooldown_ms: u64,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 3,
            cooldown_ms: 30_000,
        }
    }
}

/// Explicit state-machine inputs for [`CircuitBreaker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CircuitEvent {
    Request { now_ms: u64 },
    Success,
    Failure { now_ms: u64 },
}

/// Deterministic per-hook circuit breaker state machine.
#[derive(Clone, Debug)]
pub(crate) struct CircuitBreaker {
    config: CircuitBreakerConfig,
    state: CircuitState,
    consecutive_failures: u32,
    probe_started_at_ms: Option<u64>,
}

impl CircuitBreaker {
    pub(crate) fn new(config: CircuitBreakerConfig) -> Self {
        Self {
            config: CircuitBreakerConfig {
                failure_threshold: config.failure_threshold.max(1),
                cooldown_ms: config.cooldown_ms,
            },
            state: CircuitState::Closed,
            consecutive_failures: 0,
            probe_started_at_ms: None,
        }
    }

    pub(crate) fn state(&self) -> CircuitState {
        self.state
    }

    /// Evaluate whether a delivery attempt is admitted at `now_ms`, advancing the state machine.
    pub(crate) fn allow_request(&mut self, now_ms: u64) -> bool {
        self.step(CircuitEvent::Request { now_ms })
    }

    /// Record a successful delivery, transitioning the state machine back to [`CircuitState::Closed`].
    pub(crate) fn record_success(&mut self) {
        self.step(CircuitEvent::Success);
    }

    /// Record a failed delivery at `now_ms`, tripping or re-opening the circuit as needed.
    pub(crate) fn record_failure(&mut self, now_ms: u64) {
        self.step(CircuitEvent::Failure { now_ms });
    }

    /// Release an in-flight `HalfOpen` probe lease (e.g., on cancelled task or pre-send error)
    /// so the circuit cannot wedge permanently in `HalfOpen { probe_in_flight: true }`.
    pub(crate) fn release_probe(&mut self) {
        if matches!(
            self.state,
            CircuitState::HalfOpen {
                probe_in_flight: true
            }
        ) {
            self.state = CircuitState::HalfOpen {
                probe_in_flight: false,
            };
            self.probe_started_at_ms = None;
        }
    }

    fn step(&mut self, event: CircuitEvent) -> bool {
        match (self.state, event) {
            // Closed: admit all requests; reset failures on success; trip to Open at threshold.
            (CircuitState::Closed, CircuitEvent::Request { .. }) => true,
            (CircuitState::Closed, CircuitEvent::Success) => {
                self.consecutive_failures = 0;
                self.probe_started_at_ms = None;
                true
            }
            (CircuitState::Closed, CircuitEvent::Failure { now_ms }) => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                if self.consecutive_failures >= self.config.failure_threshold {
                    self.transition_open(now_ms);
                }
                false
            }

            // Open: reject until cooldown elapses, then transition Open -> HalfOpen(probe_in_flight=true).
            (CircuitState::Open { opened_at_ms }, CircuitEvent::Request { now_ms }) => {
                if now_ms.saturating_sub(opened_at_ms) >= self.config.cooldown_ms {
                    self.state = CircuitState::HalfOpen {
                        probe_in_flight: true,
                    };
                    self.probe_started_at_ms = Some(now_ms);
                    true
                } else {
                    false
                }
            }
            (CircuitState::Open { .. }, CircuitEvent::Success) => {
                self.transition_closed();
                true
            }
            (CircuitState::Open { .. }, CircuitEvent::Failure { now_ms }) => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                self.transition_open(now_ms);
                false
            }

            // HalfOpen: allow one probe (reclaiming stale leases past cooldown); success closes circuit.
            (
                CircuitState::HalfOpen {
                    probe_in_flight: false,
                },
                CircuitEvent::Request { now_ms },
            ) => {
                self.state = CircuitState::HalfOpen {
                    probe_in_flight: true,
                };
                self.probe_started_at_ms = Some(now_ms);
                true
            }
            (
                CircuitState::HalfOpen {
                    probe_in_flight: true,
                },
                CircuitEvent::Request { now_ms },
            ) => {
                let stale = self.probe_started_at_ms.is_some_and(|started| {
                    now_ms.saturating_sub(started) >= self.config.cooldown_ms.max(1)
                });
                if stale {
                    self.probe_started_at_ms = Some(now_ms);
                    true
                } else {
                    false
                }
            }
            (CircuitState::HalfOpen { .. }, CircuitEvent::Success) => {
                self.transition_closed();
                true
            }
            (CircuitState::HalfOpen { .. }, CircuitEvent::Failure { now_ms }) => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                self.transition_open(now_ms);
                false
            }
        }
    }

    fn transition_closed(&mut self) {
        self.consecutive_failures = 0;
        self.probe_started_at_ms = None;
        self.state = CircuitState::Closed;
    }

    fn transition_open(&mut self, opened_at_ms: u64) {
        self.probe_started_at_ms = None;
        self.state = CircuitState::Open { opened_at_ms };
    }
}
