//! Zero-dependency non-blocking subprocess runner and async timer primitives.
//!
//! Ensures `cups-deviced`, `cups-driverd`, and `Get-Notifications`
//! (`notify-wait=true`) never block Tokio worker threads when invoked via
//! [`crate::dispatch_async`], while enforcing bounded helper concurrency,
//! fallible thread creation, child cancellation on future drop, strict stdout
//! truncation detection, lock-free `Waker::wake()`, and zero-leak timer
//! cleanup (`BUG-28`).

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io::Read;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::{Duration, Instant};

/// Maximum number of helper subprocesses (`cups-deviced` / `cups-driverd`)
/// permitted to execute concurrently across the daemon (`BUG-28`).
const MAX_CONCURRENT_HELPERS: usize = 8;

/// Maximum queued async waiters for helper concurrency slots before shedding
/// excess load cleanly (`BUG-28`).
const MAX_HELPER_WAITERS: usize = 64;

/// Output returned by bounded helper execution (`cups-deviced` / `cups-driverd`).
#[derive(Debug, Clone)]
pub struct HelperOutput {
    pub success: bool,
    pub stdout: Vec<u8>,
}

/// Parameters for launching an external CUPS daemon helper.
#[derive(Debug, Clone)]
pub struct HelperSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub timeout: Duration,
    pub max_stdout: usize,
}

// ---------- Bounded helper concurrency semaphore (sync + async) ----------

struct WaiterSlot {
    granted: bool,
    waker: Option<Waker>,
}

struct SemState {
    available: usize,
    next_id: u64,
    order: VecDeque<u64>,
    waiters: BTreeMap<u64, WaiterSlot>,
}

struct HelperSemaphore {
    state: Mutex<SemState>,
    cv: Condvar,
}

impl HelperSemaphore {
    fn new(limit: usize) -> Self {
        Self {
            state: Mutex::new(SemState {
                available: limit,
                next_id: 1,
                order: VecDeque::new(),
                waiters: BTreeMap::new(),
            }),
            cv: Condvar::new(),
        }
    }

    fn release_locked(&self, st: &mut SemState) -> Option<Waker> {
        while let Some(id) = st.order.pop_front() {
            if let Some(slot) = st.waiters.get_mut(&id) {
                slot.granted = true;
                return slot.waker.take();
            }
        }
        st.available = st.available.saturating_add(1);
        self.cv.notify_one();
        None
    }

    fn release(&self) {
        let waker = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            self.release_locked(&mut st)
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn acquire_sync(self: &Arc<Self>, timeout: Duration) -> Option<HelperPermit> {
        let deadline = Instant::now().checked_add(timeout);
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if st.available > 0 && st.waiters.is_empty() {
                st.available -= 1;
                return Some(HelperPermit {
                    sem: Arc::clone(self),
                });
            }
            if let Some(dl) = deadline {
                let now = Instant::now();
                if now >= dl {
                    return None;
                }
                let rem = dl.saturating_duration_since(now);
                let (guard, _) = self
                    .cv
                    .wait_timeout(st, rem)
                    .unwrap_or_else(PoisonError::into_inner);
                st = guard;
            } else {
                st = self.cv.wait(st).unwrap_or_else(PoisonError::into_inner);
            }
        }
    }

    async fn acquire_async(self: &Arc<Self>, timeout: Duration) -> Option<HelperPermit> {
        struct PermitFuture {
            sem: Arc<HelperSemaphore>,
            waiter_id: u64,
            timer: DeadlineTimer,
            completed: bool,
        }

        impl Drop for PermitFuture {
            fn drop(&mut self) {
                if self.completed {
                    return;
                }
                let waker = {
                    let mut st = self
                        .sem
                        .state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if let Some(slot) = st.waiters.remove(&self.waiter_id) {
                        if slot.granted {
                            self.sem.release_locked(&mut st)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some(w) = waker {
                    w.wake();
                }
            }
        }

        impl Future for PermitFuture {
            type Output = Option<HelperPermit>;

            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
                let this = self.get_mut();
                let mut st = this
                    .sem
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Some(slot) = st.waiters.get_mut(&this.waiter_id) {
                    if slot.granted {
                        st.waiters.remove(&this.waiter_id);
                        this.completed = true;
                        return Poll::Ready(Some(HelperPermit {
                            sem: Arc::clone(&this.sem),
                        }));
                    }
                    if this.timer.is_expired() {
                        st.waiters.remove(&this.waiter_id);
                        this.completed = true;
                        return Poll::Ready(None);
                    }
                    slot.waker = Some(cx.waker().clone());
                } else {
                    this.completed = true;
                    return Poll::Ready(None);
                }
                drop(st);
                this.timer.arm(cx.waker());
                Poll::Pending
            }
        }

        // Fast path: permit immediately available.
        let waiter_id = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if st.available > 0 && st.waiters.is_empty() {
                st.available -= 1;
                return Some(HelperPermit {
                    sem: Arc::clone(self),
                });
            }
            if st.waiters.len() >= MAX_HELPER_WAITERS {
                return None;
            }
            let id = st.next_id;
            st.next_id = st.next_id.wrapping_add(1).max(1);
            st.order.push_back(id);
            st.waiters.insert(
                id,
                WaiterSlot {
                    granted: false,
                    waker: None,
                },
            );
            id
        };

        PermitFuture {
            sem: Arc::clone(self),
            waiter_id,
            timer: DeadlineTimer::new(timeout),
            completed: false,
        }
        .await
    }
}

struct HelperPermit {
    sem: Arc<HelperSemaphore>,
}

impl Drop for HelperPermit {
    fn drop(&mut self) {
        self.sem.release();
    }
}

static HELPER_SEM: OnceLock<Arc<HelperSemaphore>> = OnceLock::new();

fn helper_semaphore() -> &'static Arc<HelperSemaphore> {
    HELPER_SEM.get_or_init(|| Arc::new(HelperSemaphore::new(MAX_CONCURRENT_HELPERS)))
}

/// Core helper execution with hard timeout, stdout byte cap (failing on
/// truncation), fallible thread spawn, and optional cancellation flag (`BUG-28`).
#[allow(clippy::too_many_lines)]
fn run_helper_with_permit(
    spec: &HelperSpec,
    cancelled: Option<&Arc<AtomicBool>>,
) -> Option<HelperOutput> {
    if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
        return None;
    }

    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().ok()?;
    let stdout_pipe = child.stdout.take();
    let max_bytes = spec.max_stdout;
    let truncated = Arc::new(AtomicBool::new(false));
    let truncated_reader = Arc::clone(&truncated);

    // Drain stdout on a short-lived reader thread using fallible `Builder::spawn`
    // so large output never deadlocks the child and OS thread exhaustion never panics.
    let Ok(reader) =
        thread::Builder::new()
            .name("ops-helper-io".into())
            .spawn(move || -> Vec<u8> {
                let mut buf = Vec::new();
                if let Some(pipe) = stdout_pipe {
                    let cap = u64::try_from(max_bytes).unwrap_or(u64::MAX);
                    let mut limited = pipe.take(cap.saturating_add(1));
                    let mut chunk = [0u8; 8192];
                    loop {
                        match limited.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if buf.len().saturating_add(n) > max_bytes {
                                    truncated_reader.store(true, Ordering::Release);
                                    buf.clear();
                                    break;
                                }
                                buf.extend_from_slice(&chunk[..n]);
                            }
                        }
                    }
                }
                buf
            })
    else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };

    let deadline = Instant::now().checked_add(spec.timeout);
    let mut aborted = false;
    let mut was_cancelled = false;
    let success = loop {
        if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
            let _ = child.kill();
            let _ = child.wait();
            aborted = true;
            was_cancelled = true;
            break false;
        }
        if truncated.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            aborted = true;
            break false;
        }
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) => {
                if let Some(dl) = deadline {
                    let now = Instant::now();
                    if now >= dl {
                        let _ = child.kill();
                        let _ = child.wait();
                        aborted = true;
                        break false;
                    }
                    let step = dl
                        .saturating_duration_since(now)
                        .min(Duration::from_millis(10));
                    thread::sleep(step);
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                aborted = true;
                break false;
            }
        }
    };

    if was_cancelled {
        return None;
    }

    // On timeout/truncation, detach the reader thread so a grandchild holding
    // stdout open cannot block the daemon past `spec.timeout`.
    if aborted {
        return Some(HelperOutput {
            success: false,
            stdout: Vec::new(),
        });
    }

    let stdout = reader.join().unwrap_or_default();
    if truncated.load(Ordering::Acquire) {
        return Some(HelperOutput {
            success: false,
            stdout: Vec::new(),
        });
    }
    Some(HelperOutput { success, stdout })
}

/// Run a helper synchronously with bounded concurrency, hard timeout, and
/// strict stdout byte cap (`BUG-28`).
#[must_use]
pub fn run_helper_sync(spec: &HelperSpec) -> Option<HelperOutput> {
    let _permit = helper_semaphore().acquire_sync(spec.timeout)?;
    run_helper_with_permit(spec, None)
}

/// Run a helper asynchronously on a background OS thread without blocking the
/// calling async runtime worker thread, bounded by the global helper semaphore
/// and canceling/killing the subprocess if the future is dropped (`BUG-28`).
pub async fn run_helper_async(spec: HelperSpec) -> Option<HelperOutput> {
    enum SlotState {
        Pending,
        Ready(Option<HelperOutput>),
    }

    struct Slot {
        state: SlotState,
        waker: Option<Waker>,
    }

    struct HelperFuture {
        slot: Arc<Mutex<Slot>>,
        cancelled: Arc<AtomicBool>,
        finished: bool,
    }

    impl Drop for HelperFuture {
        fn drop(&mut self) {
            if !self.finished {
                self.cancelled.store(true, Ordering::Release);
            }
        }
    }

    impl Future for HelperFuture {
        type Output = Option<HelperOutput>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.get_mut();
            let mut guard = this.slot.lock().unwrap_or_else(PoisonError::into_inner);
            match std::mem::replace(&mut guard.state, SlotState::Pending) {
                SlotState::Ready(res) => {
                    this.finished = true;
                    Poll::Ready(res)
                }
                SlotState::Pending => {
                    guard.waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        }
    }

    let permit = helper_semaphore().acquire_async(spec.timeout).await?;

    let slot = Arc::new(Mutex::new(Slot {
        state: SlotState::Pending,
        waker: None,
    }));
    let cancelled = Arc::new(AtomicBool::new(false));
    let worker_slot = Arc::clone(&slot);
    let worker_cancelled = Arc::clone(&cancelled);

    let spawn_res = thread::Builder::new()
        .name("ops-helper".into())
        .spawn(move || {
            let _held_permit = permit;
            let out = run_helper_with_permit(&spec, Some(&worker_cancelled));
            let waker = {
                let mut guard = worker_slot.lock().unwrap_or_else(PoisonError::into_inner);
                guard.state = SlotState::Ready(out);
                guard.waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        });

    if spawn_res.is_err() {
        return None;
    }

    HelperFuture {
        slot,
        cancelled,
        finished: false,
    }
    .await
}

// ---------- Lightweight shared async deadline timer ----------

type TimerWakerSlot = Arc<Mutex<Option<Waker>>>;
type TimerQueue = BTreeMap<(Instant, u64), TimerWakerSlot>;

struct TimerDriver {
    queue: Mutex<TimerQueue>,
    cv: Condvar,
}

static TIMER_DRIVER: OnceLock<Arc<TimerDriver>> = OnceLock::new();
static TIMER_ID: AtomicU64 = AtomicU64::new(1);

fn timer_driver() -> &'static Arc<TimerDriver> {
    TIMER_DRIVER.get_or_init(|| {
        let driver = Arc::new(TimerDriver {
            queue: Mutex::new(BTreeMap::new()),
            cv: Condvar::new(),
        });
        let bg = Arc::clone(&driver);
        let _ = thread::Builder::new()
            .name("ops-timer".into())
            .spawn(move || loop {
                let mut due_wakers = Vec::new();
                {
                    let mut q = bg.queue.lock().unwrap_or_else(PoisonError::into_inner);
                    loop {
                        let now = Instant::now();
                        let expired_key = q
                            .first_key_value()
                            .filter(|((dl, _), _)| *dl <= now)
                            .map(|(&k, _)| k);
                        if let Some(key) = expired_key {
                            if let Some(waker_slot) = q.remove(&key) {
                                if let Some(w) = waker_slot
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .take()
                                {
                                    due_wakers.push(w);
                                }
                            }
                            continue;
                        }
                        if !due_wakers.is_empty() {
                            // Break out and DROP `q` BEFORE waking any wakers (`BUG-28`).
                            break;
                        }
                        if let Some((&(dl, _), _)) = q.first_key_value() {
                            let wait = dl.saturating_duration_since(Instant::now());
                            let (guard, _) = bg
                                .cv
                                .wait_timeout(q, wait)
                                .unwrap_or_else(PoisonError::into_inner);
                            q = guard;
                        } else {
                            q = bg.cv.wait(q).unwrap_or_else(PoisonError::into_inner);
                        }
                    }
                }
                for w in due_wakers {
                    w.wake();
                }
            });
        driver
    })
}

/// Reusable async deadline timer registration that removes its entry from
/// [`TIMER_DRIVER`] immediately on drop (`BUG-28`).
pub(crate) struct DeadlineTimer {
    deadline: Option<Instant>,
    timer_id: u64,
    waker_slot: Arc<Mutex<Option<Waker>>>,
    armed: bool,
}

impl DeadlineTimer {
    #[must_use]
    pub fn new(timeout: Duration) -> Self {
        Self {
            deadline: Instant::now().checked_add(timeout),
            timer_id: TIMER_ID.fetch_add(1, Ordering::Relaxed),
            waker_slot: Arc::new(Mutex::new(None)),
            armed: false,
        }
    }

    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.deadline.is_some_and(|dl| Instant::now() >= dl)
    }

    /// Update the stored waker and ensure this timer is registered once with
    /// [`TIMER_DRIVER`].
    pub fn arm(&mut self, waker: &Waker) {
        {
            let mut slot = self
                .waker_slot
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *slot = Some(waker.clone());
        }
        if !self.armed {
            if let Some(dl) = self.deadline {
                let driver = timer_driver();
                let mut q = driver.queue.lock().unwrap_or_else(PoisonError::into_inner);
                q.insert((dl, self.timer_id), Arc::clone(&self.waker_slot));
                self.armed = true;
                driver.cv.notify_one();
            }
        }
    }

    /// Await `notifier.notified(seen_version)` reusing this single timer
    /// registration across loop iterations (`BUG-28`).
    pub async fn wait_notifier(
        &mut self,
        notifier: &events::EventNotifier,
        seen_version: u64,
    ) -> Option<u64> {
        struct WaitFuture<'a> {
            notified: events::Notified,
            timer: &'a mut DeadlineTimer,
        }

        impl Future for WaitFuture<'_> {
            type Output = Option<u64>;

            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
                // Check notifier first so events ready at the exact deadline win.
                if let Poll::Ready(ver) = Pin::new(&mut self.notified).poll(cx) {
                    return Poll::Ready(Some(ver));
                }
                if self.timer.is_expired() {
                    return Poll::Ready(None);
                }
                self.timer.arm(cx.waker());
                Poll::Pending
            }
        }

        WaitFuture {
            notified: notifier.notified(seen_version),
            timer: self,
        }
        .await
    }
}

impl Drop for DeadlineTimer {
    fn drop(&mut self) {
        let _ = self
            .waker_slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if self.armed {
            if let Some(dl) = self.deadline {
                let driver = timer_driver();
                let mut q = driver.queue.lock().unwrap_or_else(PoisonError::into_inner);
                q.remove(&(dl, self.timer_id));
            }
        }
    }
}

/// Await `notifier.notified(seen_version)` up to `timeout` without blocking
/// the async worker thread. Returns `Some(new_version)` if notified before the
/// deadline, or `None` on timeout.
#[allow(dead_code)]
pub async fn wait_notifier_async(
    notifier: &events::EventNotifier,
    seen_version: u64,
    timeout: Duration,
) -> Option<u64> {
    let mut timer = DeadlineTimer::new(timeout);
    timer.wait_notifier(notifier, seen_version).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Wake;

    static TIMER_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn dropped_deadline_timer_removes_entry_and_reentrant_waker_does_not_deadlock() {
        struct ReentrantWaker {
            fired: Arc<AtomicBool>,
            main: thread::Thread,
        }
        impl Wake for ReentrantWaker {
            fn wake(self: Arc<Self>) {
                // Re-acquire global timer queue inside wake() — would deadlock
                // if `timer_driver` held `bg.queue.lock()` across `w.wake()`.
                let _guard = timer_driver()
                    .queue
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                self.fired.store(true, Ordering::Release);
                self.main.unpark();
            }
        }

        let _serial = TIMER_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        let notifier = events::EventNotifier::new();
        let ver = notifier.version();

        // 1. Arm a long-lived timer and immediately drop it — must not leave a
        // zombie entry behind in `TIMER_DRIVER.queue`.
        let before = timer_driver()
            .queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        {
            let mut t = DeadlineTimer::new(Duration::from_secs(600));
            t.arm(Waker::noop());
            let armed = timer_driver()
                .queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len();
            assert!(armed > before);
        }
        let after = timer_driver()
            .queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        assert_eq!(after, before, "dropped timer must be removed from queue");

        // 2. Re-entrant waker that locks `TIMER_DRIVER.queue` inside `wake()`
        // must never deadlock (`BUG-28`).
        let fired = Arc::new(AtomicBool::new(false));
        let fired_w = Arc::clone(&fired);
        let main_thread = thread::current();
        let w = Waker::from(Arc::new(ReentrantWaker {
            fired: fired_w,
            main: main_thread,
        }));
        let mut short_timer = DeadlineTimer::new(Duration::from_millis(20));
        let mut fut = std::pin::pin!(short_timer.wait_notifier(&notifier, ver));
        let mut cx = Context::from_waker(&w);
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while !fired.load(Ordering::Acquire) && Instant::now() < wait_deadline {
            thread::park_timeout(Duration::from_millis(50));
        }
        assert!(
            fired.load(Ordering::Acquire),
            "timer_driver must wake re-entrant waker without deadlocking"
        );
    }

    #[test]
    fn helper_stdout_cap_breach_fails_closed() {
        let spec = HelperSpec {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), "printf '0123456789ABCDEF'".into()],
            env: Vec::new(),
            timeout: Duration::from_secs(5),
            max_stdout: 8,
        };
        let out = run_helper_sync(&spec).expect("spawn /bin/sh");
        assert!(
            !out.success,
            "truncated helper stdout must report success=false"
        );
        assert_eq!(out.stdout, [] as [u8; 0]);
    }

    fn block_on_unit<F: Future>(fut: F) -> F::Output {
        struct ThreadWaker(thread::Thread);
        impl Wake for ThreadWaker {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
        }
        let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
        let mut cx = Context::from_waker(&waker);
        let mut fut = std::pin::pin!(fut);
        loop {
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(v) => return v,
                Poll::Pending => thread::park(),
            }
        }
    }

    #[test]
    fn helper_semaphore_sync_contention_timeout_and_unbounded_wait() {
        let sem = Arc::new(HelperSemaphore::new(1));
        let held = sem
            .acquire_sync(Duration::from_secs(1))
            .expect("first permit");

        // Contended sync acquire times out cleanly when permit stays held.
        assert!(sem.acquire_sync(Duration::from_millis(25)).is_none());

        // Contended sync acquire with Duration::MAX (no deadline) wakes on release.
        let sem2 = Arc::clone(&sem);
        let waiter = thread::spawn(move || {
            let p = sem2.acquire_sync(Duration::MAX);
            p.is_some()
        });
        thread::sleep(Duration::from_millis(20));
        drop(held);
        assert!(waiter.join().unwrap());
    }

    #[test]
    fn helper_semaphore_async_queue_wake_timeout_drop_and_load_shed() {
        let _serial = TIMER_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let sem = Arc::new(HelperSemaphore::new(1));
        let held = sem
            .acquire_sync(Duration::from_secs(1))
            .expect("hold sole permit");

        // 1. Async waiter times out while permit is held.
        let timed_out = block_on_unit(sem.acquire_async(Duration::from_millis(25)));
        assert!(timed_out.is_none());

        // 2. Async waiter queued, then woken and granted when permit is released.
        let mut cx = Context::from_waker(Waker::noop());
        let mut fut1 = Box::pin(sem.acquire_async(Duration::from_secs(5)));
        assert!(matches!(fut1.as_mut().poll(&mut cx), Poll::Pending));

        // 3. Second waiter queued then dropped BEFORE being granted.
        {
            let mut fut_drop_pending = std::pin::pin!(sem.acquire_async(Duration::from_secs(5)));
            assert!(matches!(
                fut_drop_pending.as_mut().poll(&mut cx),
                Poll::Pending
            ));
        }

        // 4. Third waiter queued; release transfers permit to fut1, then drop fut1
        //    WHILE granted (before polling it again) so PermitFuture::drop hands
        //    the permit to fut3!
        let mut fut3 = std::pin::pin!(sem.acquire_async(Duration::from_secs(5)));
        assert!(matches!(fut3.as_mut().poll(&mut cx), Poll::Pending));
        drop(held); // grants fut1
        drop(fut1); // granted-but-unpolled drop forwards permit to fut3
        let Poll::Ready(Some(p3)) = fut3.as_mut().poll(&mut cx) else {
            unreachable!("fut3 should receive forwarded permit");
        };

        // 5. Waiter removed externally returns Ready(None) on next poll.
        {
            let mut fut_gone = std::pin::pin!(sem.acquire_async(Duration::from_secs(5)));
            assert!(matches!(fut_gone.as_mut().poll(&mut cx), Poll::Pending));
            sem.state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .waiters
                .clear();
            assert!(matches!(fut_gone.as_mut().poll(&mut cx), Poll::Ready(None)));
        }

        // 6. Saturate MAX_HELPER_WAITERS and verify excess waiter is shed cleanly.
        let mut parked = Vec::new();
        for _ in 0..MAX_HELPER_WAITERS {
            let mut f = Box::pin(sem.acquire_async(Duration::from_secs(5)));
            assert!(matches!(f.as_mut().poll(&mut cx), Poll::Pending));
            parked.push(f);
        }
        assert!(block_on_unit(sem.acquire_async(Duration::from_millis(50))).is_none());
        drop(parked);
        drop(p3);
    }

    #[test]
    fn helper_cancel_before_spawn_mid_run_async_drop_and_unbounded_timeout() {
        // Pre-cancelled returns None immediately without spawning.
        let spec_ok = HelperSpec {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), "echo $YINDLE_ENV_TEST".into()],
            env: vec![("YINDLE_ENV_TEST".into(), "ok".into())],
            timeout: Duration::MAX,
            max_stdout: 1024,
        };
        let pre_cancel = Arc::new(AtomicBool::new(true));
        assert!(run_helper_with_permit(&spec_ok, Some(&pre_cancel)).is_none());

        // Duration::MAX timeout hits the `deadline: None` branch and succeeds.
        let sleep_ok = HelperSpec {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), "sleep 0.03; printf hi".into()],
            env: vec![("YINDLE_ENV_TEST".into(), "ok".into())],
            timeout: Duration::MAX,
            max_stdout: 1024,
        };
        let out = run_helper_with_permit(&sleep_ok, None).expect("run with Duration::MAX");
        assert!(out.success);
        assert_eq!(out.stdout, b"hi");

        // Mid-flight cancellation via run_helper_async drop kills child cleanly.
        let slow_spec = HelperSpec {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), "sleep 5".into()],
            env: Vec::new(),
            timeout: Duration::from_secs(5),
            max_stdout: 1024,
        };
        let mut fut = Box::pin(run_helper_async(slow_spec));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        thread::sleep(Duration::from_millis(30));
        drop(fut);
        // Give worker thread a brief moment to observe cancellation and release permit.
        thread::sleep(Duration::from_millis(40));
    }

    #[test]
    fn wait_notifier_async_notified_and_timeout() {
        let _serial = TIMER_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let notifier = events::EventNotifier::new();
        let ver = notifier.version();
        assert!(block_on_unit(wait_notifier_async(
            &notifier,
            ver,
            Duration::from_millis(20)
        ))
        .is_none());

        let n2 = notifier.clone();
        let ver2 = notifier.version();
        let t = thread::spawn(move || {
            thread::sleep(Duration::from_millis(15));
            n2.notify_all();
        });
        let woke = block_on_unit(wait_notifier_async(&notifier, ver2, Duration::from_secs(2)));
        t.join().unwrap();
        assert!(woke.is_some_and(|v| v > ver2));
    }
}
