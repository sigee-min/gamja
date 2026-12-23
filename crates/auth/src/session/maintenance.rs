//! Scheduled reclaim of expired records, run by each process that writes the authority state.

use crate::{
    Authority,
    records::{Kind, Unresolved},
};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::watch,
    time::{Instant, MissedTickBehavior},
};

const INTERVAL: Duration = Duration::from_secs(5);
const PAGE: usize = 128;
const REPORT_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Default)]
struct Pass {
    after: Option<String>,
    ticks: u64,
}

impl Authority {
    /// Each interval, delete the expired records of one page of every expiring class, until `stop`
    /// is set or its sender is gone. A tick that overruns delays the next one and nothing else.
    pub async fn run_expiry_maintenance(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let mut passes: [Pass; Kind::ALL.len()] = Default::default();
        let mut ticks = tokio::time::interval(INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut reported: Option<Instant> = None;
        loop {
            tokio::select! {
                biased;
                _ = stop.wait_for(|stop| *stop) => break,
                _ = ticks.tick() => {}
            }
            let started = Instant::now();
            let report = reported.is_none_or(|at| at.elapsed() >= REPORT_INTERVAL);
            let mut behind = Vec::new();
            for kind in Kind::ALL {
                if kind.ttl_prefix().is_none() || *stop.borrow() {
                    continue;
                }
                let pass = &mut passes[kind.index()];
                pass.ticks += 1;
                let mut unread = Unresolved::default();
                if pass.ticks > kind.limit(&self.config.limits).div_ceil(PAGE as u64) + 1 {
                    behind.push(format!("{}: pass overdue", kind.stripe_tag()));
                }
                // A failed page keeps its position and is read again on the next tick.
                match self
                    .prune_page(kind, pass.after.clone(), PAGE, &mut unread)
                    .await
                {
                    Ok((next, _)) => {
                        if next.is_none() {
                            pass.ticks = 0;
                        }
                        pass.after = next;
                    }
                    Err(error) => behind.push(format!("{}: {error}", kind.stripe_tag())),
                }
                if report && unread.count > 0 {
                    unread.report(kind, pass.after.is_some());
                    reported = Some(started);
                }
            }
            if started.elapsed() > INTERVAL {
                behind.push("tick longer than the interval".to_owned());
            }
            if report && !behind.is_empty() {
                let message = format!("authority maintenance is behind: {}", behind.join(", "));
                model::log::warn("auth", &message, &[]);
                reported = Some(started);
            }
        }
        self.release_recounts().await;
    }
}
