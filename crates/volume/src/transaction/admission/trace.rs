use super::SLOTS;
use model::io::{Class, trace};
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
struct Lease {
    request: u64,
    class: Class,
    granted_ns: u64,
    released_ns: u64,
}

type Slots = [Option<Lease>; SLOTS];

#[derive(Default)]
pub(super) struct History {
    active: Slots,
    released: Slots,
    emitted: [Option<Instant>; 2],
    deferred: [Option<WaitLog>; SLOTS],
}

impl History {
    pub(super) fn start(&mut self, class: Class, deferred: Option<WaitLog>) -> Option<u8> {
        let slot = self.active.iter().position(Option::is_none)?;
        self.active[slot] = Some(Lease {
            request: trace::current().map_or(0, |request| request.id()),
            class,
            granted_ns: trace::monotonic_ns(),
            released_ns: 0,
        });
        self.deferred[slot] = deferred;
        Some(slot as u8)
    }

    pub(super) fn release(&mut self, slot: u8) -> Option<WaitLog> {
        let slot = usize::from(slot);
        self.released[slot] = self.active[slot].take().map(|mut lease| {
            lease.released_ns = trace::monotonic_ns();
            lease
        });
        self.deferred[slot].take()
    }

    pub(super) fn snapshot(&self) -> Snapshot {
        Snapshot(self.active)
    }

    pub(super) fn capture(&mut self, start: Snapshot, expired: bool) -> Option<Capture> {
        let now = Instant::now();
        let emitted = &mut self.emitted[usize::from(expired)];
        if emitted.is_some_and(|prior| now.duration_since(prior) < Duration::from_secs(1)) {
            return None;
        }
        *emitted = Some(now);
        Some(Capture {
            observed_ns: trace::monotonic_ns(),
            expired,
            start: start.0,
            active: self.active,
            released: self.released,
        })
    }
}

pub(super) struct Snapshot(Slots);

pub(super) struct Capture {
    observed_ns: u64,
    expired: bool,
    start: Slots,
    active: Slots,
    released: Slots,
}

impl Capture {
    pub(super) fn for_waiter(
        self,
        class: Class,
        waited: Duration,
        eligible: bool,
        accepted: bool,
    ) -> WaitLog {
        WaitLog {
            capture: self,
            request: trace::current().map_or(0, |request| request.id()),
            class,
            waited,
            eligible,
            accepted,
        }
    }
}

pub(super) struct WaitLog {
    capture: Capture,
    request: u64,
    class: Class,
    waited: Duration,
    eligible: bool,
    accepted: bool,
}

impl WaitLog {
    pub(super) fn emit(self) {
        use std::io::{BufWriter, Write};
        let Self {
            capture,
            request,
            class,
            waited,
            eligible,
            accepted,
        } = self;
        let mut stderr = BufWriter::new(std::io::stderr().lock());
        let _ = writeln!(
            stderr,
            "journal_slot_wait waiter={request} class={} observed_ns={} wait_ns={} eligible={} expired={} accepted={}",
            class.name(),
            capture.observed_ns,
            waited.as_nanos(),
            u8::from(eligible),
            u8::from(capture.expired),
            u8::from(accepted)
        );
        for (when, leases) in [
            ("start", capture.start),
            ("end", capture.active),
            ("released", capture.released),
        ] {
            for (slot, lease) in leases.into_iter().enumerate() {
                if let Some(lease) = lease {
                    let _ = writeln!(
                        stderr,
                        "journal_slot_holder waiter={request} observed_ns={} when={when} slot={slot} request={} class={} granted_ns={} released_ns={}",
                        capture.observed_ns,
                        lease.request,
                        lease.class.name(),
                        lease.granted_ns,
                        lease.released_ns
                    );
                }
            }
        }
        let _ = stderr.flush();
    }
}

