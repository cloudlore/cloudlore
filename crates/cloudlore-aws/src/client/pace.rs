//! When a request may start, so that cloudlore stays below the limits that the account's own systems
//! share.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::{Mutex as Turn, OwnedSemaphorePermit, Semaphore, SemaphorePermit};

use crate::rules::{Call, Rate, Service};

/// How much of a quota of AWS cloudlore takes at most, in percent. The systems of the account share
/// it. The owner chose this on 2026-12-28.
const QUOTA_SHARE: f64 = 50.0;
/// How many requests to one service are on their way at the same time, in one region. So one that
/// never answers cannot hold all connections.
const PER_SERVICE: usize = 10;
/// The pause between two requests after AWS said that they come too fast. It doubles each time, and
/// gets shorter with each answer after that. Without it, all requests that waited would start again
/// together and be refused again.
const FIRST_GAP: Duration = Duration::from_millis(50);
const LONGEST_GAP: Duration = Duration::from_secs(1);
const FASTER: f64 = 0.98;
/// If AWS let nothing through for so long, no request is tried again. All tries of a single request take
/// 33 seconds.
const HOPELESS: Duration = Duration::from_secs(45);
/// So short that it makes no difference.
const NO_GAP: Duration = Duration::from_millis(10);

/// The pace of each service in one region. AWS counts them apart.
#[derive(Default)]
pub(super) struct Paces {
    /// By the name that a service is signed with, because two plans can be about the same one.
    services: Mutex<HashMap<String, Arc<Pace>>>,
    /// When the next call with a quota can start, by the quota.
    quotas: Mutex<HashMap<String, Arc<Turn<Option<Instant>>>>>,
}

struct Pace {
    /// Whoever holds it is the next one to start.
    turn: Turn<()>,
    in_flight: Arc<Semaphore>,
    state: Mutex<State>,
}

struct State {
    /// No request starts before this moment.
    not_before: Instant,
    /// At least this much between two requests.
    gap: Duration,
    last_start: Option<Instant>,
    /// When AWS last said that we are too fast.
    slowed: Option<Instant>,
    /// Since when it refuses every request for that.
    refused_since: Option<Instant>,
}

/// Lets one request be on its way.
pub(super) struct Start<'a> {
    pace: Arc<Pace>,
    pub(super) at: Instant,
    _own: Option<OwnedSemaphorePermit>,
    _all: Option<SemaphorePermit<'a>>,
}

impl Paces {
    /// Waits until this call may start. `all` counts the requests to all services.
    pub(super) async fn start<'a>(
        &self,
        service: &Service,
        call: &Call,
        all: &'a Semaphore,
    ) -> Start<'a> {
        let quota = self.quota(service, call);
        // Kept until the request starts. So two calls that share the quota never start together,
        // however long they had to wait for something else.
        let mut quota = match &quota {
            Some((next, rate)) => Some((next.lock().await, *rate)),
            None => None,
        };
        if let Some(next) = quota.as_ref().and_then(|(next, _)| **next) {
            tokio::time::sleep(next.saturating_duration_since(Instant::now())).await;
        }
        let pace = self.of(service);
        let turn = pace.turn.lock().await;
        // Both only fail if they are closed, which never happens.
        let own = Arc::clone(&pace.in_flight).acquire_owned().await.ok();
        let permit = loop {
            pace.wait().await;
            // Last, so that a request that waits does not keep others from going.
            let permit = all.acquire().await.ok();
            if pace.left().is_zero() {
                break permit;
            }
        };
        let now = Instant::now();
        pace.state().last_start = Some(now);
        if let Some((next, rate)) = &mut quota {
            **next = Some(now + gap(rate));
        }
        drop(turn);
        Start {
            pace,
            at: now,
            _own: own,
            _all: permit,
        }
    }

    fn of(&self, service: &Service) -> Arc<Pace> {
        let mut services = locked(&self.services);
        let pace = services.entry(service.signing_name.clone());
        Arc::clone(pace.or_insert_with(|| Arc::new(Pace::new())))
    }

    fn quota<'b>(
        &self,
        service: &'b Service,
        call: &Call,
    ) -> Option<(Arc<Turn<Option<Instant>>>, &'b Rate)> {
        let mut groups = service.rate.iter().enumerate();
        let (group, rate) = groups.find(|(_, rate)| rate.calls.contains(&call.name))?;
        let name = rate.shared_as.clone();
        let name = name.unwrap_or_else(|| format!("{} {group}", service.name));
        Some((
            Arc::clone(locked(&self.quotas).entry(name).or_default()),
            rate,
        ))
    }
}

/// Between two calls that share a quota.
fn gap(rate: &Rate) -> Duration {
    Duration::from_secs_f64(100.0 / QUOTA_SHARE / rate.per_second.get())
}

impl Pace {
    fn new() -> Self {
        Self {
            turn: Turn::new(()),
            in_flight: Arc::new(Semaphore::new(PER_SERVICE)),
            state: Mutex::new(State {
                not_before: Instant::now(),
                gap: Duration::ZERO,
                last_start: None,
                slowed: None,
                refused_since: None,
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        locked(&self.state)
    }

    async fn wait(&self) {
        loop {
            let left = self.left();
            if left.is_zero() {
                return;
            }
            tokio::time::sleep(left).await;
        }
    }

    /// Until the next request may start.
    fn left(&self) -> Duration {
        let state = self.state();
        let after_last = state.last_start.map(|last| last + state.gap);
        let start = after_last.map_or(state.not_before, |start| start.max(state.not_before));
        start.saturating_duration_since(Instant::now())
    }
}

impl State {
    /// Requests that were on their way when AWS said so say nothing new.
    fn is_old(&self, started: Instant) -> bool {
        self.slowed.is_some_and(|slowed| started <= slowed)
    }
}

impl Start<'_> {
    /// AWS said that requests come too fast. Holds back all to this service, not only the one that
    /// was refused. Returns whether another try can still work.
    pub(super) fn was_too_fast(&self, wait: Duration) -> bool {
        let now = Instant::now();
        let mut state = self.pace.state();
        let since = *state.refused_since.get_or_insert(now);
        let can_work = now.duration_since(since) < HOPELESS;
        if can_work {
            state.not_before = state.not_before.max(now + wait);
        }
        if !state.is_old(self.at) {
            state.gap = (state.gap * 2).clamp(FIRST_GAP, LONGEST_GAP);
            state.slowed = Some(now);
        }
        can_work
    }

    /// AWS answered, or at least did not say that.
    pub(super) fn was_slow_enough(&self) {
        let mut state = self.pace.state();
        state.refused_since = None;
        if !state.is_old(self.at) {
            let gap = state.gap.mul_f64(FASTER);
            state.gap = if gap < NO_GAP { Duration::ZERO } else { gap };
        }
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests;
