//! Running work on several threads.

use std::any::Any;
use std::cell::Cell;
use std::panic::resume_unwind;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;

/// Stack of the thread that runs the compiler, and of the workers of `in_parallel`: the passes
/// recurse as deep as the source nests.
pub const MAIN_STACK_BYTES: usize = 128 << 20;

thread_local! {
    static HAS_BIG_STACK: Cell<bool> = const { Cell::new(false) };
}

/// Active extra worker threads currently running across `in_parallel` calls, so nested or
/// background calls do not multiply 128 MiB thread stacks without bound.
static ACTIVE_WORKERS: AtomicUsize = AtomicUsize::new(0);

/// Mark the current thread as already having at least `MAIN_STACK_BYTES` of stack.
pub fn mark_big_stack() {
    HAS_BIG_STACK.with(|b| b.set(true));
}

fn has_big_stack() -> bool {
    cfg!(target_family = "wasm") || HAS_BIG_STACK.with(Cell::get)
}

struct WorkerLease(usize);

impl WorkerLease {
    fn acquire(want: usize, cap: usize) -> Self {
        let mut got = 0;
        while got < want {
            let cur = ACTIVE_WORKERS.load(Ordering::Relaxed);
            let avail = cap.saturating_sub(cur);
            if avail == 0 {
                break;
            }
            let take = (want - got).min(avail);
            if ACTIVE_WORKERS
                .compare_exchange_weak(cur, cur + take, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                got += take;
                break;
            }
        }
        Self(got)
    }
}

impl Drop for WorkerLease {
    fn drop(&mut self) {
        if self.0 > 0 {
            ACTIVE_WORKERS.fetch_sub(self.0, Ordering::Relaxed);
        }
    }
}

struct PanicSignal<'a> {
    flag: &'a AtomicBool,
    armed: bool,
}

impl<'a> PanicSignal<'a> {
    fn new(flag: &'a AtomicBool) -> Self {
        Self { flag, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PanicSignal<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.flag.store(true, Ordering::Relaxed);
        }
    }
}

fn run_on_big_stack<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    if has_big_stack() {
        return f();
    }
    let slot = std::sync::Mutex::new(Some(f));
    let spawned = std::thread::scope(|scope| {
        let thread = std::thread::Builder::new().stack_size(MAIN_STACK_BYTES);
        match thread.spawn_scoped(scope, || {
            mark_big_stack();
            let f = slot.lock().unwrap().take().expect("closure present");
            f()
        }) {
            Ok(h) => Some(h.join()),
            Err(_) => None,
        }
    });
    match spawned {
        Some(Ok(r)) => r,
        Some(Err(payload)) => resume_unwind(payload),
        None => (slot.into_inner().unwrap().take().expect("closure present"))(),
    }
}

/// `f` of each item, in order, worked out on several threads with room for deep recursion.
pub fn in_parallel<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    if items.is_empty() {
        return Vec::new();
    }
    let max_workers = if cfg!(target_family = "wasm") {
        1
    } else {
        std::thread::available_parallelism().map_or(1, |n| n.get()).min(8)
    };
    let want_workers = max_workers.min(items.len());
    if want_workers <= 1 {
        return if has_big_stack() {
            items.iter().map(f).collect()
        } else {
            run_on_big_stack(|| items.iter().map(&f).collect())
        };
    }

    let caller_big = has_big_stack();
    let want_spawn = if caller_big { want_workers - 1 } else { want_workers };
    let lease = WorkerLease::acquire(want_spawn, max_workers);
    if lease.0 == 0 {
        return if caller_big {
            items.iter().map(f).collect()
        } else {
            run_on_big_stack(|| items.iter().map(&f).collect())
        };
    }

    let total_workers = lease.0 + usize::from(caller_big);
    let chunk = (items.len() / (total_workers * 8)).clamp(1, 64);
    let next = AtomicUsize::new(0);
    let panicked = AtomicBool::new(false);
    let work = || {
        let mut guard = PanicSignal::new(&panicked);
        let mut done = Vec::new();
        loop {
            if panicked.load(Ordering::Relaxed) {
                break;
            }
            let start = next.fetch_add(chunk, Ordering::Relaxed);
            if start >= items.len() {
                break;
            }
            let end = (start + chunk).min(items.len());
            for (offset, item) in items[start..end].iter().enumerate() {
                if panicked.load(Ordering::Relaxed) {
                    break;
                }
                done.push((start + offset, f(item)));
            }
        }
        guard.disarm();
        done
    };

    let mut first_panic: Option<Box<dyn Any + Send>> = None;
    let mut out: Vec<(usize, R)> = Vec::with_capacity(items.len());
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(lease.0);
        for _ in 0..lease.0 {
            let thread = std::thread::Builder::new().stack_size(MAIN_STACK_BYTES);
            if let Ok(h) = thread.spawn_scoped(scope, || {
                mark_big_stack();
                work()
            }) {
                handles.push(h);
            }
        }
        if caller_big || handles.is_empty() {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)) {
                Ok(part) => out.extend(part),
                Err(payload) => {
                    panicked.store(true, Ordering::Relaxed);
                    first_panic = Some(payload);
                }
            }
        }
        for h in handles {
            match h.join() {
                Ok(part) => out.extend(part),
                Err(payload) => {
                    panicked.store(true, Ordering::Relaxed);
                    if first_panic.is_none() {
                        first_panic = Some(payload);
                    }
                }
            }
        }
    });
    drop(lease);
    if let Some(payload) = first_panic {
        resume_unwind(payload);
    }
    out.sort_unstable_by_key(|(i, _)| *i);
    out.into_iter().map(|(_, r)| r).collect()
}

enum BackgroundInner<T> {
    Running(JoinHandle<T>),
    Done(T),
}

/// Work on a thread of its own, or, on WebAssembly, work already done.
/// Joined automatically on drop if `wait` was not called.
pub struct Background<T>(Option<BackgroundInner<T>>);

impl<T: Send + 'static> Background<T> {
    pub fn start(f: impl FnOnce() -> T + Send + 'static) -> Self {
        if cfg!(target_family = "wasm") {
            return Self(Some(BackgroundInner::Done(f())));
        }
        let slot = std::sync::Arc::new(std::sync::Mutex::new(Some(f)));
        let slot_bg = std::sync::Arc::clone(&slot);
        let thread = std::thread::Builder::new().stack_size(MAIN_STACK_BYTES);
        match thread.spawn(move || {
            mark_big_stack();
            let f = slot_bg.lock().unwrap().take().expect("closure present");
            f()
        }) {
            Ok(h) => Self(Some(BackgroundInner::Running(h))),
            Err(_) => {
                let f = slot.lock().unwrap().take().expect("closure present");
                Self(Some(BackgroundInner::Done(f())))
            }
        }
    }

    pub fn wait(mut self) -> T {
        match self.0.take().expect("Background already waited") {
            BackgroundInner::Running(thread) => match thread.join() {
                Ok(result) => result,
                Err(payload) => resume_unwind(payload),
            },
            BackgroundInner::Done(result) => result,
        }
    }

    fn join_for_drop(&mut self) -> Result<(), Box<dyn Any + Send>> {
        if let Some(BackgroundInner::Running(thread)) = self.0.take() {
            thread.join().map(|_| ())
        } else {
            Ok(())
        }
    }
}

impl<T> Drop for Background<T> {
    fn drop(&mut self) {
        if let Some(BackgroundInner::Running(thread)) = self.0.take() {
            let _ = thread.join();
        }
    }
}

/// Files being written in the background. Waits for all of them when dropped.
#[derive(Default)]
pub struct Saves(Vec<Background<()>>);

impl Saves {
    pub fn start(&mut self, write: impl FnOnce() + Send + 'static) {
        self.0.push(Background::start(write));
    }
}

impl Drop for Saves {
    fn drop(&mut self) {
        let mut first_panic: Option<Box<dyn Any + Send>> = None;
        for mut bg in self.0.drain(..) {
            if let Err(payload) = bg.join_for_drop() {
                if first_panic.is_none() {
                    first_panic = Some(payload);
                }
            }
        }
        if let Some(payload) = first_panic {
            if !std::thread::panicking() {
                resume_unwind(payload);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn saves_drop_joins_all_handles_and_avoids_double_panic() {
        // Case 1: first task panics, second task finishes slightly later; Saves::drop must join
        // the second task before rethrowing the first panic.
        let second_done = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&second_done);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut saves = Saves::default();
            saves.start(|| panic!("first save failed"));
            saves.start(move || {
                std::thread::sleep(Duration::from_millis(20));
                flag.store(true, Ordering::Release);
            });
        }));
        assert!(res.is_err());
        assert!(second_done.load(Ordering::Acquire), "second save must be joined");

        // Case 2: dropping Saves while already unwinding must NOT double-panic/abort.
        let second_done2 = Arc::new(AtomicBool::new(false));
        let flag2 = Arc::clone(&second_done2);
        let res2 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut saves = Saves::default();
            saves.start(|| panic!("background panic during outer unwind"));
            saves.start(move || {
                std::thread::sleep(Duration::from_millis(10));
                flag2.store(true, Ordering::Release);
            });
            panic!("outer panic");
        }));
        assert!(res2.is_err());
        assert!(second_done2.load(Ordering::Acquire));
    }

    #[test]
    fn in_parallel_preserves_panic_payload() {
        let items: Vec<usize> = (0..16).collect();
        let res = std::panic::catch_unwind(|| {
            let _ = in_parallel(&items, |&i| {
                if i == 7 {
                    panic!("custom-parallel-payload-7");
                }
                i * 2
            });
        });
        let payload = res.expect_err("must propagate worker panic");
        let msg = payload
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(|s| s.as_str()));
        assert_eq!(msg, Some("custom-parallel-payload-7"));
    }
}
