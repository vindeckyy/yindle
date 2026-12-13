//! IPP event subscriptions + notifications — a port of
//! `scheduler/subscriptions.c` + `scheduler/event.c`.
//!
//! A [`Subscriptions`] table holds `Create-{Printer,Job}-Subscriptions`
//! objects. State changes call [`Subscriptions::push`], which appends a
//! [`Notification`] with a monotonic sequence number to every covering
//! subscription's bounded ring buffer and wakes any async (`notify-wait=true`)
//! or blocking waiters via [`EventNotifier`].
//!
//! Multi-client `ippget` consumers should read non-destructively with
//! [`Subscriptions::get_notifications`] (or [`Subscriptions::get_notifications_from`])
//! rather than the legacy destructive [`Subscriptions::drain`].
//! Subscriptions can be persisted atomically to `subscriptions.conf` with
//! [`Subscriptions::save_file`] / [`Subscriptions::load_file`].

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::future::Future;
use std::io::{self, BufRead};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Default permissions for `subscriptions.conf` (`0640`).
pub const CONFIG_FILE_MODE: u32 = 0o640;

/// Hard maximum byte size when reading `subscriptions.conf` (`BUG-119`).
pub const MAX_CONFIG_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Default `notify-lease-duration` (seconds) — upstream `DefaultLeaseDuration`.
pub const DEFAULT_LEASE_DURATION: i32 = 86_400;

/// `notify-lease-duration` meaning "never expire".
pub const NEVER_EXPIRE: i32 = 0;

/// Default maximum buffered notifications per subscription (`MaxEvents`).
pub const DEFAULT_MAX_EVENTS: usize = 100;

/// Default maximum concurrent subscriptions enforced inside [`Subscriptions`] (`BUG-92`).
pub const DEFAULT_MAX_SUBSCRIPTIONS: usize = 1024;

/// Default grace window (seconds) keeping terminal job subscriptions readable
/// by `ippget` pull clients (`ippget-event-life`, RFC 3996, `BUG-33`).
pub const DEFAULT_IPPGET_EVENT_LIFE: i32 = 15;

static WAITER_COUNTER: AtomicU64 = AtomicU64::new(1);

/// IPP `notify-events` keywords (`cupsdEventName`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    PrinterAdded,
    PrinterDeleted,
    PrinterModified,
    PrinterState,
    PrinterStateChanged,
    PrinterConfigChanged,
    PrinterChanged,
    PrinterFinishingsChanged,
    PrinterMediaChanged,
    PrinterRestarted,
    PrinterShutdown,
    PrinterStopped,
    JobCreated,
    JobCompleted,
    JobStopped,
    JobStateChanged,
    JobConfigChanged,
    JobProgress,
    ServerRestarted,
    ServerStarted,
    ServerStopped,
    ServerAudit,
    /// `all` — matches every event.
    All,
}

impl Event {
    /// RFC 3995 / CUPS `notify-events` keyword.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::PrinterAdded => "printer-added",
            Self::PrinterDeleted => "printer-deleted",
            Self::PrinterModified => "printer-modified",
            Self::PrinterState => "printer-state",
            Self::PrinterStateChanged => "printer-state-changed",
            Self::PrinterConfigChanged => "printer-config-changed",
            Self::PrinterChanged => "printer-changed",
            Self::PrinterFinishingsChanged => "printer-finishings-changed",
            Self::PrinterMediaChanged => "printer-media-changed",
            Self::PrinterRestarted => "printer-restarted",
            Self::PrinterShutdown => "printer-shutdown",
            Self::PrinterStopped => "printer-stopped",
            Self::JobCreated => "job-created",
            Self::JobCompleted => "job-completed",
            Self::JobStopped => "job-stopped",
            Self::JobStateChanged => "job-state-changed",
            Self::JobConfigChanged => "job-config-changed",
            Self::JobProgress => "job-progress",
            Self::ServerRestarted => "server-restarted",
            Self::ServerStarted => "server-started",
            Self::ServerStopped => "server-stopped",
            Self::ServerAudit => "server-audit",
            Self::All => "all",
        }
    }

    /// Parse a `notify-events` keyword. `None` if unknown.
    #[must_use]
    pub fn from_name(n: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|e| e.name() == n)
    }

    /// Every recognized `Event` variant.
    pub const ALL: &'static [Self] = &[
        Self::PrinterAdded,
        Self::PrinterDeleted,
        Self::PrinterModified,
        Self::PrinterState,
        Self::PrinterStateChanged,
        Self::PrinterConfigChanged,
        Self::PrinterChanged,
        Self::PrinterFinishingsChanged,
        Self::PrinterMediaChanged,
        Self::PrinterRestarted,
        Self::PrinterShutdown,
        Self::PrinterStopped,
        Self::JobCreated,
        Self::JobCompleted,
        Self::JobStopped,
        Self::JobStateChanged,
        Self::JobConfigChanged,
        Self::JobProgress,
        Self::ServerRestarted,
        Self::ServerStarted,
        Self::ServerStopped,
        Self::ServerAudit,
        Self::All,
    ];

    /// Does `sub`'s event mask cover `ev` (including RFC 3995 categories & `All`)?
    #[must_use]
    pub fn covered(mask: &[Self], ev: Self) -> bool {
        mask.iter().any(|&m| m.matches(ev))
    }

    fn matches(self, ev: Self) -> bool {
        if self == ev || self == Self::All {
            return true;
        }
        match self {
            Self::PrinterState => matches!(
                ev,
                Self::PrinterStateChanged
                    | Self::PrinterStopped
                    | Self::PrinterRestarted
                    | Self::PrinterShutdown
            ),
            Self::PrinterStateChanged => matches!(
                ev,
                Self::PrinterStopped | Self::PrinterRestarted | Self::PrinterShutdown
            ),
            Self::PrinterConfigChanged => {
                matches!(
                    ev,
                    Self::PrinterFinishingsChanged | Self::PrinterMediaChanged
                )
            }
            Self::PrinterChanged => matches!(
                ev,
                Self::PrinterAdded
                    | Self::PrinterDeleted
                    | Self::PrinterModified
                    | Self::PrinterState
                    | Self::PrinterStateChanged
                    | Self::PrinterConfigChanged
                    | Self::PrinterFinishingsChanged
                    | Self::PrinterMediaChanged
                    | Self::PrinterRestarted
                    | Self::PrinterShutdown
                    | Self::PrinterStopped
            ),
            Self::JobStateChanged => {
                matches!(ev, Self::JobCreated | Self::JobCompleted | Self::JobStopped)
            }
            _ => false,
        }
    }
}

/// A queued event notification for the `ippget` pull.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notification {
    pub seq: i32,
    pub event: Event,
    pub time: i64,
    pub printer: Option<String>,
    pub job_id: Option<i32>,
    pub job_state: Option<i32>,
    pub text: String,
}

/// One subscription (`cupsd_subscription_t`).
#[derive(Clone, Debug)]
pub struct Subscription {
    pub id: i32,
    /// Printer scope — `None` = all printers.
    pub printer: Option<String>,
    /// Job scope — `None` = printer/system subscription.
    pub job_id: Option<i32>,
    pub events: Vec<Event>,
    pub owner: String,
    /// Absolute lease expiry (epoch secs); `i64::MAX` = never.
    pub lease: i64,
    /// Effective `notify-lease-duration` (clamped), for `Renew`.
    pub lease_duration: i32,
    pub user_data: Option<Vec<u8>>,
    /// Push recipient URI (e.g. `mailto:`, `rss:`, `dbus:`), if push subscription.
    pub recipient_uri: Option<String>,
    next_seq: i32,
    seq_exhausted: bool,
    queue: VecDeque<Notification>,
}

// ---------- async + sync notification wakeup ----------

#[derive(Default)]
struct WaitState {
    version: u64,
    wakers: Vec<(u64, Waker)>,
}

/// Cloneable wakeup handle for `Get-Notifications` with `notify-wait=true`.
///
/// Works with any async runtime (`tokio`, `tokio::time::timeout`, etc.) via
/// [`EventNotifier::notified`] and also supports blocking threads via
/// [`EventNotifier::wait_timeout`]. Uses a monotonic generation counter so
/// events pushed between checking [`Subscriptions`] and awaiting never suffer
/// lost wakeups.
#[derive(Clone)]
pub struct EventNotifier {
    inner: Arc<(Mutex<WaitState>, Condvar)>,
}

impl std::fmt::Debug for EventNotifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventNotifier")
            .field("version", &self.version())
            .finish()
    }
}

impl EventNotifier {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new((Mutex::new(WaitState::default()), Condvar::new())),
        }
    }

    /// Current monotonic change version. Snapshot this before dropping a read
    /// lock on [`Subscriptions`], then pass it to [`Self::notified`].
    #[must_use]
    pub fn version(&self) -> u64 {
        let state = self
            .inner
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.version
    }

    /// Bump the generation version and wake every waiting async task and thread.
    pub fn notify_all(&self) {
        let wakers = {
            let mut state = self
                .inner
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.version = state.version.wrapping_add(1);
            std::mem::take(&mut state.wakers)
        };
        self.inner.1.notify_all();
        for (_, w) in wakers {
            w.wake();
        }
    }

    /// Return a [`Future`] that resolves to the new generation version once
    /// `version != seen_version`. Resolves immediately if an update already
    /// occurred since `seen_version`.
    #[must_use]
    pub fn notified(&self, seen_version: u64) -> Notified {
        Notified {
            inner: Arc::clone(&self.inner),
            seen_version,
            waiter_id: WAITER_COUNTER.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// Block the current thread until `version != seen_version` or `timeout`
    /// elapses. Returns `Some(new_version)` if woken, or `None` on timeout.
    ///
    /// Uses `Instant::checked_add` so `Duration::MAX` never panics (`BUG-92`).
    #[must_use]
    pub fn wait_timeout(&self, seen_version: u64, timeout: Duration) -> Option<u64> {
        let deadline = Instant::now().checked_add(timeout);
        let mut state = self
            .inner
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while state.version == seen_version {
            if let Some(dl) = deadline {
                let remaining = dl.checked_duration_since(Instant::now())?;
                let (guard, wait_res) = self
                    .inner
                    .1
                    .wait_timeout(state, remaining)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state = guard;
                if wait_res.timed_out() && state.version == seen_version {
                    return None;
                }
            } else {
                state = self
                    .inner
                    .1
                    .wait(state)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        }
        Some(state.version)
    }
}

impl Default for EventNotifier {
    fn default() -> Self {
        Self::new()
    }
}

/// Future returned by [`EventNotifier::notified`]. Cleans up its registered
/// waker automatically on drop (e.g. when cancelled by a lease/request timeout).
pub struct Notified {
    inner: Arc<(Mutex<WaitState>, Condvar)>,
    seen_version: u64,
    waiter_id: u64,
}

impl Future for Notified {
    type Output = u64;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = self
            .inner
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.version != self.seen_version {
            state.wakers.retain(|(id, _)| *id != self.waiter_id);
            return Poll::Ready(state.version);
        }
        if let Some((_, existing)) = state
            .wakers
            .iter_mut()
            .find(|(id, _)| *id == self.waiter_id)
        {
            existing.clone_from(cx.waker());
        } else {
            state.wakers.push((self.waiter_id, cx.waker().clone()));
        }
        Poll::Pending
    }
}

impl Drop for Notified {
    fn drop(&mut self) {
        let mut state = self
            .inner
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.wakers.retain(|(id, _)| *id != self.waiter_id);
    }
}

/// The subscription table (`Subscriptions` global).
pub struct Subscriptions {
    subs: BTreeMap<i32, Subscription>,
    next_id: i32,
    default_lease_duration: i32,
    max_lease_duration: i32,
    max_events: usize,
    max_entries: usize,
    ippget_event_life: i32,
    notifier: EventNotifier,
}

impl Default for Subscriptions {
    fn default() -> Self {
        Self::new()
    }
}

impl Subscriptions {
    #[must_use]
    pub fn new() -> Self {
        Self {
            subs: BTreeMap::new(),
            next_id: 1,
            default_lease_duration: DEFAULT_LEASE_DURATION,
            max_lease_duration: DEFAULT_LEASE_DURATION,
            max_events: DEFAULT_MAX_EVENTS,
            max_entries: DEFAULT_MAX_SUBSCRIPTIONS,
            ippget_event_life: DEFAULT_IPPGET_EVENT_LIFE,
            notifier: EventNotifier::new(),
        }
    }

    /// Configure `DefaultLeaseDuration` and `MaxLeaseDuration` (`0` = unlimited).
    pub fn set_lease_limits(&mut self, default_lease: i32, max_lease: i32) {
        self.default_lease_duration = default_lease.max(1);
        self.max_lease_duration = max_lease.max(0);
    }

    /// Configure maximum retained notifications per subscription ring buffer.
    pub fn set_max_events(&mut self, max_events: usize) {
        self.max_events = max_events.max(1);
    }

    /// Configure maximum concurrent live subscriptions (`0` = unlimited;
    /// defaults to [`DEFAULT_MAX_SUBSCRIPTIONS`], `BUG-92`).
    pub fn set_max_subscriptions(&mut self, max_subscriptions: usize) {
        self.max_entries = max_subscriptions;
    }

    /// Configure the grace window (seconds) retained after a job terminates for
    /// `ippget` clients (`ippget-event-life`, default 15s, `BUG-33`).
    pub fn set_ippget_event_life(&mut self, secs: i32) {
        self.ippget_event_life = secs.max(0);
    }

    /// Return a cloneable [`EventNotifier`] woken on every pushed event or
    /// subscription cancellation/expiry.
    #[must_use]
    pub fn notifier(&self) -> EventNotifier {
        self.notifier.clone()
    }

    /// Clamp a requested lease duration against `DefaultLeaseDuration` and
    /// `MaxLeaseDuration` (`BUG-27`).
    ///
    /// Allows `NEVER_EXPIRE` (`0`) ONLY when `max_lease_duration == 0`
    /// (unlimited); when `max_lease_duration > 0`, clamps `0` to
    /// `max_lease_duration` so clients cannot bypass `MaxLeaseDuration`.
    #[must_use]
    pub fn clamp_lease_duration(&self, requested: i32) -> i32 {
        if requested == NEVER_EXPIRE {
            return if self.max_lease_duration == 0 {
                NEVER_EXPIRE
            } else {
                self.max_lease_duration
            };
        }
        let base = if requested < 0 {
            self.default_lease_duration.max(1)
        } else {
            requested
        };
        if self.max_lease_duration > 0 {
            base.min(self.max_lease_duration).max(1)
        } else {
            base.max(1)
        }
    }

    fn alloc_sub_id(&mut self) -> io::Result<i32> {
        let start = self.next_id.max(1);
        let mut candidate = start;
        loop {
            if !self.subs.contains_key(&candidate) {
                self.next_id = next_id_after(candidate);
                return Ok(candidate);
            }
            candidate = next_id_after(candidate);
            if candidate == start {
                return Err(io::Error::other(
                    "all subscription IDs (1..=i32::MAX) are in use",
                ));
            }
        }
    }

    /// Fallible `cupsdAddSubscription` enforcing `max_subscriptions` after
    /// expiring lapsed leases and wrapping IDs past `i32::MAX` (`BUG-87`, `BUG-92`).
    #[allow(clippy::too_many_arguments)]
    pub fn try_add_with_recipient(
        &mut self,
        printer: Option<String>,
        job_id: Option<i32>,
        events: Vec<Event>,
        owner: String,
        lease_duration: i32,
        user_data: Option<Vec<u8>>,
        recipient_uri: Option<String>,
    ) -> io::Result<i32> {
        self.expire();
        if self.max_entries > 0 && self.subs.len() >= self.max_entries {
            return Err(io::Error::other("maximum number of subscriptions reached"));
        }
        let id = self.alloc_sub_id()?;
        // BUG-27: Explicit job subscriptions live for the job lifetime when
        // lease_duration == 0; printer/system subscriptions clamp 0 against
        // MaxLeaseDuration.
        let clamped = if job_id.is_some() && lease_duration == NEVER_EXPIRE {
            NEVER_EXPIRE
        } else {
            self.clamp_lease_duration(lease_duration)
        };
        let lease = if clamped == NEVER_EXPIRE {
            i64::MAX
        } else {
            now().saturating_add(i64::from(clamped))
        };
        self.subs.insert(
            id,
            Subscription {
                id,
                printer,
                job_id,
                events,
                owner,
                lease,
                lease_duration: clamped,
                user_data,
                recipient_uri,
                next_seq: 1,
                seq_exhausted: false,
                queue: VecDeque::new(),
            },
        );
        Ok(id)
    }

    /// `cupsdAddSubscription` — returns the new subscription id.
    pub fn add(
        &mut self,
        printer: Option<String>,
        job_id: Option<i32>,
        events: Vec<Event>,
        owner: String,
        lease_duration: i32,
        user_data: Option<Vec<u8>>,
    ) -> i32 {
        self.add_with_recipient(
            printer,
            job_id,
            events,
            owner,
            lease_duration,
            user_data,
            None,
        )
    }

    /// Create a subscription with an optional push `recipient_uri`.
    ///
    /// Expires lapsed subscriptions and enforces `max_subscriptions` (`BUG-92`);
    /// returns `0` if the table is at capacity or ID space is exhausted (prefer
    /// [`Self::try_add_with_recipient`] for explicit error handling).
    #[allow(clippy::too_many_arguments)]
    pub fn add_with_recipient(
        &mut self,
        printer: Option<String>,
        job_id: Option<i32>,
        events: Vec<Event>,
        owner: String,
        lease_duration: i32,
        user_data: Option<Vec<u8>>,
        recipient_uri: Option<String>,
    ) -> i32 {
        self.try_add_with_recipient(
            printer,
            job_id,
            events,
            owner,
            lease_duration,
            user_data,
            recipient_uri,
        )
        .unwrap_or(0)
    }

    /// `cupsdExpireSubscriptions` — drop expired subs; call on each op.
    pub fn expire(&mut self) {
        let t = now();
        let before = self.subs.len();
        self.subs.retain(|_, s| s.lease > t);
        if self.subs.len() != before {
            self.notifier.notify_all();
        }
    }

    /// `cupsdExpireSubscriptions(NULL, job)` — drop every subscription tied
    /// to a job immediately.
    ///
    /// For terminal job transitions where `ippget` pull clients must still
    /// retrieve a final `JobCompleted` event, call [`Self::expire_job_with_grace`]
    /// or [`Self::expire_job_after`] (`BUG-33`).
    pub fn expire_job(&mut self, job_id: i32) {
        let before = self.subs.len();
        self.subs.retain(|_, s| s.job_id != Some(job_id));
        if self.subs.len() != before {
            self.notifier.notify_all();
        }
    }

    /// Schedule every subscription tied to `job_id` to expire after the
    /// configured `ippget-event-life` grace window (default 15s, `BUG-33`) so
    /// pull clients can fetch final `JobCompleted` notifications before reaping.
    pub fn expire_job_with_grace(&mut self, job_id: i32) {
        self.expire_job_after(job_id, self.ippget_event_life);
    }

    /// Schedule every `ippget` pull subscription tied to `job_id` to expire
    /// after `grace_secs` seconds (`<= 0` expires immediately, `BUG-33`), and
    /// immediately expire push subscriptions (`recipient_uri.is_some()`) since
    /// push recipients have no `Get-Notifications` pull grace phase (RFC 3995/3996).
    pub fn expire_job_after(&mut self, job_id: i32, grace_secs: i32) {
        if grace_secs <= 0 {
            self.expire_job(job_id);
            return;
        }
        let before = self.subs.len();
        self.subs
            .retain(|_, s| !(s.job_id == Some(job_id) && s.recipient_uri.is_some()));
        let mut changed = self.subs.len() != before;
        let deadline = now().saturating_add(i64::from(grace_secs));
        for s in self.subs.values_mut() {
            if s.job_id == Some(job_id) && s.lease > deadline {
                s.lease = deadline;
                s.lease_duration = grace_secs;
                changed = true;
            }
        }
        if changed {
            self.notifier.notify_all();
        }
    }

    /// Push an event — appends a [`Notification`] with a monotonic sequence
    /// number to every covering subscription's ring buffer and wakes waiters.
    ///
    /// Retires subscriptions whose `next_seq` exhausts `i32::MAX` so `ippget`
    /// polling never stalls permanently on duplicate `i32::MAX` sequence numbers (`BUG-87`).
    pub fn push(
        &mut self,
        event: Event,
        printer: Option<&str>,
        job_id: Option<i32>,
        job_state: Option<i32>,
        text: &str,
    ) {
        self.expire();
        let mut pushed_any = false;
        let mut retired = Vec::new();
        let ts = now();
        let cap = self.max_events.max(1);
        for (&sub_id, s) in &mut self.subs {
            if !Event::covered(&s.events, event) {
                continue;
            }
            if s.printer.as_deref().is_some_and(|p| Some(p) != printer) {
                continue;
            }
            if s.job_id.is_some() && s.job_id != job_id {
                continue;
            }
            if s.seq_exhausted {
                retired.push(sub_id);
                continue;
            }
            let seq = s.next_seq;
            if seq == i32::MAX {
                // Deliver final `i32::MAX` notification, mark exhausted, and cap
                // lease to grace window so subsequent pushes retire this sub cleanly.
                s.seq_exhausted = true;
                let grace_deadline = ts.saturating_add(i64::from(self.ippget_event_life.max(1)));
                if s.lease > grace_deadline {
                    s.lease = grace_deadline;
                }
            } else {
                s.next_seq = seq + 1;
            }
            s.queue.push_back(Notification {
                seq,
                event,
                time: ts,
                printer: printer.map(str::to_string),
                job_id,
                job_state,
                text: text.to_string(),
            });
            while s.queue.len() > cap {
                s.queue.pop_front();
            }
            pushed_any = true;
        }
        for sub_id in &retired {
            self.subs.remove(sub_id);
        }
        if pushed_any || !retired.is_empty() {
            self.notifier.notify_all();
        }
    }

    /// A live subscription reads `None` once its lease lapses.
    #[must_use]
    pub fn find(&self, id: i32) -> Option<&Subscription> {
        self.subs.get(&id).filter(|s| !s.expired())
    }

    pub fn find_mut(&mut self, id: i32) -> Option<&mut Subscription> {
        self.subs.get_mut(&id).filter(|s| !s.expired())
    }

    pub fn remove(&mut self, id: i32) -> Option<Subscription> {
        let removed = self.subs.remove(&id);
        if removed.is_some() {
            self.notifier.notify_all();
        }
        removed
    }

    /// Renew a subscription's lease (`Renew-Subscription`).
    pub fn renew(&mut self, id: i32) -> bool {
        self.renew_with_duration(id, None).is_some()
    }

    /// Renew a live subscription's lease, optionally updating
    /// `notify-lease-duration` (clamped to configured lease limits).
    /// Returns `None` if the subscription is missing or already expired.
    pub fn renew_with_duration(&mut self, id: i32, requested: Option<i32>) -> Option<i32> {
        let clamped = requested.map(|r| self.clamp_lease_duration(r));
        let s = self.subs.get_mut(&id)?;
        if s.expired() {
            return None;
        }
        if let Some(d) = clamped {
            s.lease_duration = d;
        }
        s.lease = if s.lease_duration == NEVER_EXPIRE {
            i64::MAX
        } else {
            now().saturating_add(i64::from(s.lease_duration))
        };
        Some(s.lease_duration)
    }

    /// All *live* subscriptions, optionally filtered to a printer/owner.
    #[must_use]
    pub fn list(&self, printer: Option<&str>, owner: Option<&str>) -> Vec<&Subscription> {
        self.subs
            .values()
            .filter(|s| {
                !s.expired()
                    && (printer.is_none() || s.printer.as_deref() == printer)
                    && (owner.is_none() || s.owner == owner.unwrap_or(""))
            })
            .collect()
    }

    /// Raw entry count including lapsed leases.
    #[must_use]
    pub fn count(&self) -> usize {
        self.subs.len()
    }

    /// Non-destructive `ippget` read: returns all retained notifications for
    /// live subscription `sub_id` with `n.seq > since_seq`.
    ///
    /// Pass `since_seq = 0` to read from the oldest retained event; pass the
    /// highest `n.seq` already seen on subsequent polls so multiple `ippget`
    /// clients can track independent cursors without losing events.
    #[must_use]
    pub fn get_notifications(&self, sub_id: i32, since_seq: i32) -> Vec<Notification> {
        self.try_get_notifications(sub_id, since_seq)
            .unwrap_or_default()
    }

    /// RFC 3996 inclusive `notify-sequence-numbers` read (`n.seq >= first_seq`).
    #[must_use]
    pub fn get_notifications_from(&self, sub_id: i32, first_seq: i32) -> Vec<Notification> {
        self.get_notifications(sub_id, first_seq.saturating_sub(1))
    }

    /// Non-destructive read distinguishing a missing/expired subscription
    /// (`None`) from a live subscription with zero unseen events (`Some([])`).
    #[must_use]
    pub fn try_get_notifications(&self, sub_id: i32, since_seq: i32) -> Option<Vec<Notification>> {
        self.find(sub_id).map(|s| s.notifications_since(since_seq))
    }

    /// Highest sequence number assigned so far on `sub_id` (`0` if none yet).
    #[must_use]
    pub fn latest_seq(&self, sub_id: i32) -> Option<i32> {
        self.find(sub_id).map(Subscription::latest_seq)
    }

    /// Atomic snapshot for `Get-Notifications` with `notify-wait=true`: returns
    /// `(notifications, current_version, notifier)` under the caller's read lock
    /// so awaiting `notifier.notified(version)` after dropping the lock cannot
    /// miss concurrent pushes.
    #[must_use]
    pub fn snapshot_wait(
        &self,
        sub_id: i32,
        since_seq: i32,
    ) -> (Option<Vec<Notification>>, u64, EventNotifier) {
        let ver = self.notifier.version();
        let notes = self.try_get_notifications(sub_id, since_seq);
        (notes, ver, self.notifier.clone())
    }

    /// Legacy destructive drain kept for backward compatibility.
    /// Prefer [`Self::get_notifications`] for RFC 3996 multi-client `ippget`.
    /// Skips expired subscriptions (`BUG-92`).
    pub fn drain(&mut self, id: i32) -> Vec<Notification> {
        self.subs
            .get_mut(&id)
            .filter(|s| !s.expired())
            .map(|s| s.queue.drain(..).collect())
            .unwrap_or_default()
    }

    /// Serialize live subscriptions in CUPS `subscriptions.conf` format.
    #[must_use]
    pub fn save_conf(&self) -> Vec<u8> {
        let mut out = String::new();
        out.push_str("# Subscription configuration file for CUPS v2.5-rust\n");
        out.push_str("# Written by cupsd\n");
        out.push_str("# DO NOT EDIT THIS FILE WHEN CUPSD IS RUNNING\n\n");
        let _ = writeln!(out, "NextSubscriptionId {}", self.next_id.max(1));

        for s in self.subs.values() {
            if s.expired() || s.seq_exhausted {
                continue;
            }
            let _ = writeln!(out, "<Subscription {}>", s.id);
            let ev_list = s.event_names().join(" ");
            let _ = writeln!(out, "Events {ev_list}");
            let _ = writeln!(out, "Owner {}", esc(&s.owner));
            if let Some(ref p) = s.printer {
                let _ = writeln!(out, "PrinterName {}", esc(p));
            }
            if let Some(j) = s.job_id {
                let _ = writeln!(out, "JobId {j}");
            }
            if let Some(ref r) = s.recipient_uri {
                let _ = writeln!(out, "Recipient {}", esc(r));
            }
            let _ = writeln!(out, "LeaseDuration {}", s.lease_duration);
            if s.lease != i64::MAX {
                let _ = writeln!(out, "ExpirationTime {}", s.lease);
            }
            let _ = writeln!(out, "NextEventId {}", s.next_seq);
            if let Some(ref ud) = s.user_data {
                let _ = writeln!(out, "UserData {}", hex_encode(ud));
            }
            out.push_str("</Subscription>\n\n");
        }
        out.into_bytes()
    }

    /// Parse `subscriptions.conf` from a buffered reader, skipping expired
    /// entries while preserving sequence numbers and `NextSubscriptionId`.
    ///
    /// Records I/O and non-UTF8 errors instead of silently truncating, trims
    /// raw lines before unescaping, and rejects negative `ExpirationTime` (`BUG-93`).
    pub fn load_conf<R: BufRead>(&mut self, mut r: R) -> Vec<String> {
        let mut errors = Vec::new();
        let mut cur: Option<Subscription> = None;
        let mut raw_buf = Vec::new();
        let mut linenum = 0usize;

        loop {
            raw_buf.clear();
            let n = match r.read_until(b'\n', &mut raw_buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    errors.push(format!(
                        "I/O error on line {} of subscriptions.conf: {e}",
                        linenum + 1
                    ));
                    break;
                }
            };
            linenum += 1;
            let raw_slice = &raw_buf[..n];
            let line_text: std::borrow::Cow<'_, str> = if let Ok(s) = std::str::from_utf8(raw_slice)
            {
                std::borrow::Cow::Borrowed(s)
            } else {
                errors.push(format!(
                    "Non-UTF8 bytes on line {linenum} of subscriptions.conf; decoded lossily."
                ));
                String::from_utf8_lossy(raw_slice)
            };

            let Some((name, val)) = parse_sub_line(&line_text) else {
                continue;
            };
            if name.eq_ignore_ascii_case("NextSubscriptionId") {
                if let Ok(id) = val.parse::<i32>() {
                    if id >= 1 {
                        self.next_id = self.next_id.max(id);
                    }
                }
            } else if name.eq_ignore_ascii_case("<Subscription") {
                let id_str = val.strip_suffix('>').map(str::trim);
                if let (None, Some(Ok(id))) = (&cur, id_str.map(str::parse::<i32>)) {
                    if id > 0 {
                        cur = Some(Subscription {
                            id,
                            printer: None,
                            job_id: None,
                            events: Vec::new(),
                            owner: String::new(),
                            lease: i64::MAX,
                            lease_duration: NEVER_EXPIRE,
                            user_data: None,
                            recipient_uri: None,
                            next_seq: 1,
                            seq_exhausted: false,
                            queue: VecDeque::new(),
                        });
                    } else {
                        errors.push(format!("Invalid subscription id on line {linenum}."));
                    }
                } else {
                    errors.push(format!(
                        "Syntax error on line {linenum} of subscriptions.conf."
                    ));
                }
            } else if name.eq_ignore_ascii_case("</Subscription>") {
                if let Some(s) = cur.take() {
                    if s.id >= self.next_id {
                        self.next_id = next_id_after(s.id);
                    }
                    if !s.expired() {
                        self.subs.insert(s.id, s);
                    }
                } else {
                    errors.push(format!(
                        "Unexpected </Subscription> on line {linenum} of subscriptions.conf."
                    ));
                }
            } else if let Some(s) = cur.as_mut() {
                if let Err(msg) = apply_sub_directive(s, &name, &val) {
                    errors.push(format!(
                        "Invalid directive on line {linenum} of subscriptions.conf: {msg}"
                    ));
                }
            }
        }
        if cur.is_some() {
            errors.push("Unterminated <Subscription> block in subscriptions.conf.".into());
        }
        errors
    }

    /// Atomically write `subscriptions.conf` with default mode `0640`.
    pub fn save_file(&self, path: &Path) -> io::Result<()> {
        self.save_file_with_mode(path, CONFIG_FILE_MODE)
    }

    /// Atomically write `subscriptions.conf` with an explicit permission mode.
    pub fn save_file_with_mode(&self, path: &Path, mode: u32) -> io::Result<()> {
        write_atomic(path, &self.save_conf(), mode)
    }

    /// Load `subscriptions.conf` from disk (`O_NONBLOCK | O_NOFOLLOW` +
    /// `S_IFREG` + [`MAX_CONFIG_FILE_BYTES`] cap, `BUG-119`).
    /// Missing file returns `Ok(Vec::new())`.
    pub fn load_file(&mut self, path: &Path) -> io::Result<Vec<String>> {
        match sys::read_file_nofollow_bounded(path, MAX_CONFIG_FILE_BYTES) {
            Ok(bytes) => Ok(self.load_conf(io::Cursor::new(bytes))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }
}

fn next_id_after(id: i32) -> i32 {
    if (1..i32::MAX).contains(&id) {
        id + 1
    } else {
        1
    }
}

/// `Subscription` helpers for building IPP attrs.
impl Subscription {
    /// Lease lapsed (always false for a `NEVER_EXPIRE` lease).
    #[must_use]
    pub fn expired(&self) -> bool {
        self.lease != i64::MAX && self.lease <= now()
    }

    /// `notify-lease-duration` remaining (0 = expired/never).
    #[must_use]
    pub fn lease_remaining(&self) -> i32 {
        if self.lease == i64::MAX {
            0
        } else {
            i32::try_from((self.lease - now()).max(0)).unwrap_or(i32::MAX)
        }
    }

    /// Queued notification count currently retained in the ring buffer.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.queue.len()
    }

    /// Next sequence number to be assigned on the next event.
    #[must_use]
    pub fn next_seq(&self) -> i32 {
        self.next_seq
    }

    /// Highest sequence number assigned so far (`0` before the first event).
    #[must_use]
    pub fn latest_seq(&self) -> i32 {
        if self.seq_exhausted {
            i32::MAX
        } else {
            self.next_seq.saturating_sub(1)
        }
    }

    /// Non-destructive slice of buffered notifications with `n.seq > since_seq`.
    #[must_use]
    pub fn notifications_since(&self, since_seq: i32) -> Vec<Notification> {
        self.queue
            .iter()
            .filter(|n| n.seq > since_seq)
            .cloned()
            .collect()
    }

    /// Event keyword names for IPP `notify-events`.
    #[must_use]
    pub fn event_names(&self) -> Vec<String> {
        self.events.iter().map(|e| e.name().to_string()).collect()
    }
}

// ---------- subscriptions.conf parsing & formatting ----------

/// Strip unescaped `#` comments and trim raw line whitespace BEFORE unescaping
/// so escaped leading/trailing whitespace (`\ `) and newlines (`\n`/`\r`) survive
/// round-trips (`BUG-93`).
fn parse_sub_line(raw: &str) -> Option<(String, String)> {
    let bytes = raw.as_bytes();
    let mut end = bytes.len();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'#' {
            end = i;
            break;
        }
        i += 1;
    }
    let trimmed = trim_unescaped_end(&raw[..end]).trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let split_at = trimmed
        .char_indices()
        .find(|(_, c)| c.is_whitespace())
        .map_or(trimmed.len(), |(idx, _)| idx);
    let name = unescape_sub(&trimmed[..split_at]);
    let val = if split_at < trimmed.len() {
        unescape_sub(trimmed[split_at..].trim_start())
    } else {
        String::new()
    };
    Some((name, val))
}

fn trim_unescaped_end(s: &str) -> &str {
    let s = s.trim_end_matches(['\r', '\n']);
    let mut end = s.len();
    while end > 0 {
        let Some((idx, ch)) = s[..end].char_indices().next_back() else {
            break;
        };
        if !ch.is_whitespace() {
            break;
        }
        let bs = s.as_bytes()[..idx]
            .iter()
            .rev()
            .take_while(|&&b| b == b'\\')
            .count();
        if bs % 2 == 1 {
            break;
        }
        end = idx;
    }
    &s[..end]
}

fn apply_sub_directive(s: &mut Subscription, name: &str, val: &str) -> Result<(), String> {
    if name.eq_ignore_ascii_case("Events") {
        s.events = val
            .split_whitespace()
            .filter_map(Event::from_name)
            .collect();
    } else if name.eq_ignore_ascii_case("Owner") {
        s.owner = val.to_string();
    } else if name.eq_ignore_ascii_case("PrinterName") {
        s.printer = Some(val.to_string());
    } else if name.eq_ignore_ascii_case("JobId") {
        s.job_id = val.parse().ok();
    } else if name.eq_ignore_ascii_case("Recipient") {
        s.recipient_uri = Some(val.to_string());
    } else if name.eq_ignore_ascii_case("LeaseDuration") {
        if let Ok(d) = val.parse::<i32>() {
            s.lease_duration = d.max(0);
        }
    } else if name.eq_ignore_ascii_case("ExpirationTime") {
        // BUG-93: Map ONLY `0` to `i64::MAX`; reject negative timestamps and
        // mark expired (`lease = 0`) so corrupt entries never become immortal.
        match val.parse::<i64>() {
            Ok(0) => s.lease = i64::MAX,
            Ok(t) if t > 0 => s.lease = t,
            Ok(t) => {
                s.lease = 0;
                return Err(format!("negative ExpirationTime {t} rejected"));
            }
            Err(_) => {
                s.lease = 0;
                return Err(format!("invalid ExpirationTime '{val}'"));
            }
        }
    } else if name.eq_ignore_ascii_case("NextEventId") {
        if let Ok(seq) = val.parse::<i32>() {
            s.next_seq = seq.max(1);
        }
    } else if name.eq_ignore_ascii_case("UserData") {
        s.user_data = hex_decode(val);
    }
    Ok(())
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    let char_count = s.chars().count();
    for (idx, c) in s.chars().enumerate() {
        match c {
            '\\' => o.push_str("\\\\"),
            '#' => o.push_str("\\#"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            ' ' if idx == 0 || idx + 1 == char_count => o.push_str("\\ "),
            c => o.push(c),
        }
    }
    o
}

fn unescape_sub(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') | None => out.push('\\'),
                Some('#') => out.push('#'),
                Some(' ') => out.push(' '),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut i = 0;
    while i < s.len() {
        let byte = u8::from_str_radix(s.get(i..i + 2)?, 16).ok()?;
        out.push(byte);
        i += 2;
    }
    Some(out)
}

// ---------- hardened atomic file I/O ----------

/// Atomically write `data` to `path` via a CSPRNG-named temp file pinned inside
/// the parent directory with `O_CREAT | O_EXCL | O_NOFOLLOW` and `mode`,
/// then `fchmod`, `fsync`, `renameat`, and parent-dir `fsync`.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    sys::atomic_write_secure(path, data, mode, true)
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicBool;
    use std::task::Wake;

    fn temp_dir(tag: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let id = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "yindle-events-test-{}-{}-{id}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct FlagWaker(AtomicBool);
    impl Wake for FlagWaker {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn add_scope_and_drain() {
        let mut t = Subscriptions::new();
        let a = t.add(
            Some("p1".into()),
            None,
            vec![Event::PrinterStateChanged],
            "u".into(),
            0,
            None,
        );
        let _b = t.add(
            Some("p2".into()),
            None,
            vec![Event::All],
            "u".into(),
            0,
            None,
        );
        t.push(Event::PrinterStateChanged, Some("p1"), None, None, "x");
        assert_eq!(t.find(a).unwrap().pending(), 1);
        assert_eq!(t.drain(a).len(), 1);
        assert_eq!(t.drain(a).len(), 0);
    }

    #[test]
    fn all_advertised_events_round_trip_and_categories() {
        let advertised = [
            "job-completed",
            "job-config-changed",
            "job-created",
            "job-progress",
            "job-state-changed",
            "job-stopped",
            "printer-added",
            "printer-changed",
            "printer-config-changed",
            "printer-deleted",
            "printer-finishings-changed",
            "printer-media-changed",
            "printer-modified",
            "printer-restarted",
            "printer-shutdown",
            "printer-state",
            "printer-state-changed",
            "printer-stopped",
            "server-audit",
            "server-restarted",
            "server-started",
            "server-stopped",
            "all",
        ];
        for name in advertised {
            let ev = Event::from_name(name).unwrap_or_else(|| panic!("missing event {name}"));
            assert_eq!(ev.name(), name);
        }
        assert_eq!(Event::from_name("not-a-real-event"), None);
        for e in Event::ALL {
            assert_eq!(Event::from_name(e.name()), Some(*e));
        }

        // Category coverage checks.
        assert!(Event::covered(&[Event::All], Event::JobProgress));
        assert!(!Event::covered(&[Event::JobCreated], Event::JobCompleted));
        assert!(Event::covered(
            &[Event::PrinterState],
            Event::PrinterStopped
        ));
        assert!(Event::covered(
            &[Event::PrinterStateChanged],
            Event::PrinterRestarted
        ));
        assert!(Event::covered(
            &[Event::PrinterConfigChanged],
            Event::PrinterMediaChanged
        ));
        assert!(Event::covered(
            &[Event::PrinterConfigChanged],
            Event::PrinterFinishingsChanged
        ));
        assert!(Event::covered(
            &[Event::PrinterChanged],
            Event::PrinterShutdown
        ));
        assert!(Event::covered(
            &[Event::JobStateChanged],
            Event::JobCompleted
        ));
        assert!(!Event::covered(
            &[Event::PrinterStateChanged],
            Event::PrinterMediaChanged
        ));
    }

    #[test]
    fn job_scope_and_expire_job() {
        let mut t = Subscriptions::default();
        let a = t.add(
            None,
            Some(7),
            vec![Event::JobStateChanged],
            "u".into(),
            0,
            None,
        );
        t.push(Event::JobStateChanged, None, Some(8), None, "wrong job");
        t.push(Event::JobStateChanged, None, Some(7), Some(5), "right");
        assert_eq!(t.find(a).unwrap().pending(), 1);
        assert_eq!(t.count(), 1);
        assert_eq!(t.list(None, Some("u")).len(), 1);

        t.expire_job(7);
        assert!(t.find(a).is_none());
        assert_eq!(t.count(), 0);
    }

    #[test]
    fn non_destructive_ring_buffer_and_multi_client_ippget() {
        let mut t = Subscriptions::new();
        t.set_max_events(3);
        t.set_lease_limits(DEFAULT_LEASE_DURATION, 0);
        let id = t.add(
            Some("laser".into()),
            None,
            vec![Event::PrinterChanged],
            "alice".into(),
            NEVER_EXPIRE,
            None,
        );
        assert_eq!(t.latest_seq(id), Some(0));
        assert_eq!(t.find(id).unwrap().next_seq(), 1);
        assert_eq!(t.find(id).unwrap().lease_remaining(), 0);

        for i in 1..=5 {
            t.push(
                Event::PrinterStopped,
                Some("laser"),
                None,
                None,
                &format!("ev-{i}"),
            );
        }

        // Ring buffer keeps the latest 3 events: seq 3, 4, 5.
        assert_eq!(t.latest_seq(id), Some(5));
        let client_a = t.get_notifications(id, 0);
        assert_eq!(
            client_a.iter().map(|n| n.seq).collect::<Vec<_>>(),
            vec![3, 4, 5]
        );
        // Second client reads the exact same events non-destructively!
        let client_b = t.get_notifications_from(id, 1);
        assert_eq!(client_b, client_a);
        // Client A advances cursor to 4 -> sees only 5.
        let client_a_next = t.get_notifications(id, 4);
        assert_eq!(
            client_a_next.iter().map(|n| n.seq).collect::<Vec<_>>(),
            vec![5]
        );
        // RFC 3996 inclusive `first_seq = 5` also returns [5].
        assert_eq!(t.get_notifications_from(id, 5), client_a_next);
        // Missing sub returns None on try_get_notifications and empty on get_notifications.
        assert!(t.try_get_notifications(999, 0).is_none());
        assert_eq!(t.get_notifications(999, 0), Vec::<Notification>::new());
    }

    #[test]
    fn lease_duration_clamping_and_renewal() {
        let mut t = Subscriptions::new();
        // Negative lease clamps to default (86400).
        let s_neg = t.add(None, None, vec![Event::All], "u".into(), -50, None);
        assert_eq!(
            t.find(s_neg).unwrap().lease_duration,
            DEFAULT_LEASE_DURATION
        );
        assert!(t.find(s_neg).unwrap().lease_remaining() > 86_000);

        // Oversized lease clamps to max_lease_duration (default 86400).
        let s_big = t.add(None, None, vec![Event::All], "u".into(), 999_999, None);
        assert_eq!(
            t.find(s_big).unwrap().lease_duration,
            DEFAULT_LEASE_DURATION
        );

        // Normal lease kept verbatim.
        let s_ok = t.add(None, None, vec![Event::All], "u".into(), 120, None);
        assert_eq!(t.find(s_ok).unwrap().lease_duration, 120);

        // Custom limits + unlimited max (0).
        t.set_lease_limits(600, 300);
        assert_eq!(t.clamp_lease_duration(-1), 300);
        assert_eq!(t.clamp_lease_duration(1000), 300);
        t.set_lease_limits(600, 0);
        assert_eq!(t.clamp_lease_duration(1000), 1000);

        // Renew existing and missing subscriptions.
        assert!(t.renew(s_ok));
        assert_eq!(t.renew_with_duration(s_ok, Some(500)), Some(500));
        assert_eq!(t.renew_with_duration(s_ok, Some(NEVER_EXPIRE)), Some(0));
        assert_eq!(t.find(s_ok).unwrap().lease, i64::MAX);
        assert!(!t.renew(9999));

        // Expired subscription filtered on find, rejected on renew, and reaped on expire.
        t.find_mut(s_big).unwrap().lease = now() - 10;
        assert!(t.find(s_big).is_none());
        assert!(!t.renew(s_big));
        assert_eq!(t.renew_with_duration(s_big, Some(300)), None);
        t.expire();
        assert_eq!(t.count(), 2);
        assert!(t.remove(s_neg).is_some());
        assert!(t.remove(s_neg).is_none());
    }

    #[test]
    fn async_and_blocking_notifier_wakeups() {
        let mut t = Subscriptions::new();
        let id = t.add(
            Some("p1".into()),
            None,
            vec![Event::PrinterAdded],
            "alice".into(),
            NEVER_EXPIRE,
            None,
        );

        let (notes, ver, notifier) = t.snapshot_wait(id, 0);
        assert_eq!(notes, Some(Vec::new()));
        assert!(format!("{notifier:?}").contains("EventNotifier"));

        // Poll Notified before push -> Pending, registers waker.
        let flag = Arc::new(FlagWaker(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&flag));
        let mut cx = Context::from_waker(&waker);
        let mut fut = notifier.notified(ver);
        assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);
        // Repoll with same waker updates in place cleanly.
        assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);
        assert!(!flag.0.load(Ordering::SeqCst));

        // Dropping a cancelled future cleans up its waker slot.
        let mut cancelled = notifier.notified(ver);
        assert_eq!(Pin::new(&mut cancelled).poll(&mut cx), Poll::Pending);
        drop(cancelled);

        // Push event -> wakes the registered async waker!
        t.push(Event::PrinterAdded, Some("p1"), None, None, "added");
        assert!(flag.0.load(Ordering::SeqCst));
        let new_ver = match Pin::new(&mut fut).poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("expected Ready after push"),
        };
        assert_ne!(new_ver, ver);

        // Late poll with stale `ver` resolves immediately (zero lost wakeup!).
        let mut immediate = notifier.notified(ver);
        assert_eq!(Pin::new(&mut immediate).poll(&mut cx), Poll::Ready(new_ver));

        // Blocking wait_timeout: returns None on timeout, Some on cross-thread notify.
        let notifier_default = EventNotifier::default();
        let v0 = notifier_default.version();
        assert_eq!(
            notifier_default.wait_timeout(v0, Duration::from_millis(15)),
            None
        );
        let n2 = notifier_default.clone();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            n2.notify_all();
        });
        let woken = notifier_default.wait_timeout(v0, Duration::from_secs(2));
        handle.join().unwrap();
        assert_eq!(woken, Some(v0 + 1));
    }

    #[test]
    fn subscriptions_conf_roundtrip_and_atomic_save() {
        let dir = temp_dir("conf");
        let path = dir.join("subscriptions.conf");

        let mut t = Subscriptions::new();
        let id1 = t.add_with_recipient(
            Some("laser#1\\a\nb\rc".into()),
            Some(42),
            vec![
                Event::PrinterFinishingsChanged,
                Event::PrinterMediaChanged,
                Event::JobCompleted,
            ],
            "alice#1".into(),
            3600,
            Some(vec![0xde, 0xad, 0xbe, 0xef]),
            Some("mailto:ops@example.com".into()),
        );
        t.push(
            Event::JobCompleted,
            Some("laser#1\\a\nb\rc"),
            Some(42),
            Some(9),
            "done",
        );

        t.set_lease_limits(DEFAULT_LEASE_DURATION, 0);
        let id2 = t.add(
            None,
            None,
            vec![Event::ServerAudit],
            "root".into(),
            NEVER_EXPIRE,
            None,
        );
        // Add an already-expired subscription that should NOT be persisted.
        let id3 = t.add(None, None, vec![Event::All], "old".into(), 60, None);
        t.find_mut(id3).unwrap().lease = now() - 5;

        t.save_file(&path).unwrap();
        #[cfg(unix)]
        {
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o640);
        }

        let mut t2 = Subscriptions::new();
        assert_eq!(t2.load_file(&path).unwrap(), Vec::<String>::new());
        // Missing file returns Ok(empty).
        assert_eq!(
            t2.load_file(&dir.join("missing.conf")).unwrap(),
            Vec::<String>::new()
        );

        let s1 = t2.find(id1).unwrap();
        assert_eq!(s1.printer.as_deref(), Some("laser#1\\a\nb\rc"));
        assert_eq!(s1.job_id, Some(42));
        assert_eq!(s1.owner, "alice#1");
        assert_eq!(s1.lease_duration, 3600);
        assert_eq!(s1.next_seq(), 2); // monotonic seq survived restart!
        assert_eq!(s1.user_data.as_deref(), Some(&[0xde, 0xad, 0xbe, 0xef][..]));
        assert_eq!(s1.recipient_uri.as_deref(), Some("mailto:ops@example.com"));
        assert_eq!(
            s1.events,
            vec![
                Event::PrinterFinishingsChanged,
                Event::PrinterMediaChanged,
                Event::JobCompleted,
            ]
        );

        let s2 = t2.find(id2).unwrap();
        assert_eq!(s2.lease, i64::MAX);
        assert!(t2.find(id3).is_none());

        // Exercise parser error branches & escaping edge cases.
        let bad_conf = "\
# comment
NextSubscriptionId 10
</Subscription>
<Subscription 0>
<Subscription bad>
<Subscription 5>
Owner bob\\x\\
ExpirationTime 0
UserData abc
<Subscription 6>
";
        let mut t3 = Subscriptions::new();
        let errs = t3.load_conf(io::Cursor::new(bad_conf.as_bytes()));
        assert!(errs.len() >= 4, "expected syntax errors, got {errs:?}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn nofollow_rejects_symlink_on_subscriptions_load() {
        use std::os::unix::fs::symlink;
        let dir = temp_dir("symlink");
        let real = dir.join("real.conf");
        fs::write(&real, b"NextSubscriptionId 1\n").unwrap();
        let link = dir.join("subscriptions.conf");
        symlink(&real, &link).unwrap();
        let mut t = Subscriptions::new();
        let err = t.load_file(&link).unwrap_err();
        #[cfg(target_os = "linux")]
        assert_eq!(err.raw_os_error(), Some(40)); // ELOOP
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        assert_eq!(err.raw_os_error(), Some(62)); // ELOOP
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bug_27_never_expire_clamped_by_max_lease_duration() {
        let mut t = Subscriptions::new();
        t.set_lease_limits(600, 300);

        // Printer/system subscription requesting 0 (NEVER_EXPIRE) is clamped to max_lease_duration.
        assert_eq!(t.clamp_lease_duration(NEVER_EXPIRE), 300);
        let printer_sub = t.add(
            Some("laser".into()),
            None,
            vec![Event::PrinterChanged],
            "alice".into(),
            NEVER_EXPIRE,
            None,
        );
        let ps = t.find(printer_sub).unwrap();
        assert_eq!(ps.lease_duration, 300);
        assert!(ps.lease < i64::MAX);
        assert!(ps.lease_remaining() > 0 && ps.lease_remaining() <= 300);

        // Renewing with NEVER_EXPIRE is also clamped when max_lease_duration > 0.
        assert_eq!(
            t.renew_with_duration(printer_sub, Some(NEVER_EXPIRE)),
            Some(300)
        );
        assert!(t.find(printer_sub).unwrap().lease < i64::MAX);

        // Explicit job subscription (job_id.is_some()) still permits NEVER_EXPIRE
        // because its lifetime is bounded by the job itself (RFC 3995 §5.3.3.4.2).
        let job_sub = t.add(
            None,
            Some(99),
            vec![Event::JobCompleted],
            "alice".into(),
            NEVER_EXPIRE,
            None,
        );
        let js = t.find(job_sub).unwrap();
        assert_eq!(js.lease_duration, NEVER_EXPIRE);
        assert_eq!(js.lease, i64::MAX);

        // When MaxLeaseDuration == 0 (unlimited), NEVER_EXPIRE is honored for printer subs too.
        t.set_lease_limits(600, 0);
        assert_eq!(t.clamp_lease_duration(NEVER_EXPIRE), NEVER_EXPIRE);
        let unlimited_sub = t.add(
            Some("laser".into()),
            None,
            vec![Event::PrinterChanged],
            "alice".into(),
            NEVER_EXPIRE,
            None,
        );
        assert_eq!(t.find(unlimited_sub).unwrap().lease, i64::MAX);
    }

    #[test]
    fn bug_33_expire_job_with_grace_preserves_terminal_ippget_events() {
        let mut t = Subscriptions::new();
        t.set_ippget_event_life(15);
        let sub_id = t.add(
            None,
            Some(77),
            vec![Event::JobCompleted, Event::JobStateChanged],
            "alice".into(),
            NEVER_EXPIRE,
            None,
        );
        t.push(Event::JobCompleted, Some("p1"), Some(77), Some(9), "done");

        // Graceful expiration caps lease to now + 15s instead of deleting immediately.
        t.expire_job_with_grace(77);
        let sub = t
            .find(sub_id)
            .expect("sub should remain readable during grace window");
        assert!(sub.lease < i64::MAX);
        assert!(sub.lease_remaining() > 0 && sub.lease_remaining() <= 15);
        let notes = t.get_notifications(sub_id, 0);
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].event, Event::JobCompleted);

        // Explicit zero grace drops immediately.
        t.expire_job_after(77, 0);
        assert!(t.find(sub_id).is_none());
    }

    #[test]
    fn bug_87_sub_id_wrap_and_event_seq_exhaustion() {
        let mut t = Subscriptions::new();
        let seed_conf = format!(
            "NextSubscriptionId {}\n<Subscription 1>\nEvents all\nOwner bob\nExpirationTime 0\nNextEventId {}\n</Subscription>\n",
            i32::MAX,
            i32::MAX
        );
        let errs = t.load_conf(io::Cursor::new(seed_conf.as_bytes()));
        assert!(errs.is_empty(), "unexpected errs: {errs:?}");

        // Next subscription gets i32::MAX, and the one after wraps past i32::MAX to 2 (skipping 1).
        let id_max = t.add(None, None, vec![Event::All], "a".into(), 60, None);
        assert_eq!(id_max, i32::MAX);
        let id_wrapped = t.add(None, None, vec![Event::All], "b".into(), 60, None);
        assert_eq!(id_wrapped, 2);

        // Subscription 1 starts with next_seq = i32::MAX: pushing once delivers seq = i32::MAX,
        // reports latest_seq == i32::MAX, and sets a bounded grace lease.
        t.push(Event::ServerAudit, None, None, None, "final");
        assert_eq!(t.latest_seq(1), Some(i32::MAX));
        let notes = t.get_notifications(1, 0);
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].seq, i32::MAX);
        assert!(t.find(1).unwrap().lease < i64::MAX);

        // Subsequent push retires the exhausted subscription cleanly without overflowing.
        t.push(Event::ServerAudit, None, None, None, "after-final");
        assert!(t.find(1).is_none());
    }

    #[test]
    fn bug_92_max_subscriptions_expire_on_add_drain_expired_and_wait_overflow() {
        let mut t = Subscriptions::new();
        t.set_max_subscriptions(2);
        let s1 = t.add(None, None, vec![Event::All], "u".into(), 60, None);
        let s2 = t.add(None, None, vec![Event::All], "u".into(), 60, None);
        assert!(s1 > 0 && s2 > 0);

        // Third live subscription rejected cleanly.
        assert!(t
            .try_add_with_recipient(None, None, vec![Event::All], "u".into(), 60, None, None)
            .is_err());
        assert_eq!(t.add(None, None, vec![Event::All], "u".into(), 60, None), 0);

        // Push an event to s1, then expire s1: drain() must NOT return events for expired sub.
        t.push(Event::ServerAudit, None, None, None, "ev");
        t.find_mut(s1).unwrap().lease = now() - 10;
        assert_eq!(t.drain(s1), Vec::<Notification>::new());

        // Adding a new sub reaps expired s1 first, freeing a slot!
        let s3 = t.add(None, None, vec![Event::All], "u".into(), 60, None);
        assert!(s3 > 0);
        assert_eq!(t.count(), 2);

        // EventNotifier::wait_timeout(ver, Duration::MAX) must not panic on Instant overflow.
        let notifier = EventNotifier::new();
        let v0 = notifier.version();
        let n2 = notifier.clone();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            n2.notify_all();
        });
        assert_eq!(notifier.wait_timeout(v0, Duration::MAX), Some(v0 + 1));
        handle.join().unwrap();
    }

    #[test]
    fn bug_93_load_conf_io_errors_utf8_whitespace_and_negative_expiration() {
        // 1. I/O error is recorded rather than silently truncating.
        struct FailingReader;
        impl io::Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "simulated failure",
                ))
            }
        }
        let mut t_io = Subscriptions::new();
        let io_errs = t_io.load_conf(io::BufReader::new(FailingReader));
        assert!(
            io_errs.iter().any(|e| e.contains("I/O error")),
            "expected I/O error, got {io_errs:?}"
        );

        // 2. Non-UTF-8 line records an error but subsequent subscriptions still load.
        let mut raw_bytes = Vec::new();
        raw_bytes.extend_from_slice(
            b"<Subscription 1>\nEvents all\nOwner bad\xffuser\nExpirationTime 0\n</Subscription>\n",
        );
        raw_bytes.extend_from_slice(
            b"<Subscription 2>\nEvents all\nOwner good\nExpirationTime 0\n</Subscription>\n",
        );
        let mut t_utf8 = Subscriptions::new();
        let utf8_errs = t_utf8.load_conf(io::Cursor::new(raw_bytes));
        assert!(utf8_errs.iter().any(|e| e.contains("Non-UTF8")));
        assert!(t_utf8.find(2).is_some());

        // 3. Negative ExpirationTime is rejected and fails closed (not treated as i64::MAX).
        let neg_conf =
            "<Subscription 5>\nEvents all\nOwner evil\nExpirationTime -1\n</Subscription>\n";
        let mut t_neg = Subscriptions::new();
        let neg_errs = t_neg.load_conf(io::Cursor::new(neg_conf.as_bytes()));
        assert!(neg_errs
            .iter()
            .any(|e| e.contains("negative ExpirationTime")));
        assert!(t_neg.find(5).is_none());

        // 4. Leading/trailing spaces, tabs, and newlines survive round-trip.
        let dir = temp_dir("bug93-ws");
        let path = dir.join("subscriptions.conf");
        let mut t_ws = Subscriptions::new();
        t_ws.set_lease_limits(DEFAULT_LEASE_DURATION, 0);
        let id = t_ws.add_with_recipient(
            Some("  spaced printer  ".into()),
            None,
            vec![Event::All],
            "  alice \t\n ".into(),
            NEVER_EXPIRE,
            None,
            Some(" mailto:a@b.c ".into()),
        );
        t_ws.save_file(&path).unwrap();
        let mut t_loaded = Subscriptions::new();
        assert_eq!(t_loaded.load_file(&path).unwrap(), Vec::<String>::new());
        let s = t_loaded.find(id).unwrap();
        assert_eq!(s.printer.as_deref(), Some("  spaced printer  "));
        assert_eq!(s.owner, "  alice \t\n ");
        assert_eq!(s.recipient_uri.as_deref(), Some(" mailto:a@b.c "));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bug_119_load_file_rejects_non_regular_file() {
        let dir = temp_dir("bug119-dir");
        let mut t = Subscriptions::new();
        let err = t.load_file(&dir).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let _ = fs::remove_dir_all(&dir);
    }
}
