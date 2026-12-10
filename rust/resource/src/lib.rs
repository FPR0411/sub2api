//! Shared byte-budget accounting for explicitly protected memory only.
//!
//! This is an admission/accounting primitive, not an allocator or a process RSS
//! measurement. Keep each reservation alive for the entire protected allocation.

#![forbid(unsafe_code)]

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Invalid byte-budget configuration. Errors contain no caller data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BudgetError {
    /// A budget must allow at least one byte.
    ZeroLimit,
}

impl fmt::Display for BudgetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("byte budget limit must be nonzero")
    }
}

impl std::error::Error for BudgetError {}

struct BudgetState {
    limit: usize,
    used: AtomicUsize,
}

/// A thread-safe byte limit shared by all clones of this handle.
///
/// Independent calls to [`ByteBudget::new`] create independent budgets.
#[derive(Clone)]
pub struct ByteBudget {
    inner: Arc<BudgetState>,
}

impl ByteBudget {
    /// Creates an initially empty budget, rejecting a zero limit.
    pub fn new(limit: usize) -> Result<Self, BudgetError> {
        if limit == 0 {
            return Err(BudgetError::ZeroLimit);
        }
        Ok(Self {
            inner: Arc::new(BudgetState {
                limit,
                used: AtomicUsize::new(0),
            }),
        })
    }

    /// Returns the immutable shared byte ceiling.
    pub fn limit(&self) -> usize {
        self.inner.limit
    }

    /// Returns an instantaneous usage snapshot; other threads can change it.
    pub fn used(&self) -> usize {
        self.inner.used.load(Ordering::Relaxed)
    }

    /// Atomically admits `bytes` if the resulting usage fits the budget.
    ///
    /// Refusal (including arithmetic overflow) leaves usage unchanged. A zero
    /// request always succeeds, including when the budget is completely full.
    /// This does not allocate the protected bytes. The guard must remain alive
    /// until the corresponding protected memory is no longer in use.
    pub fn try_reserve(&self, bytes: usize) -> Option<Reservation> {
        // Relaxed ordering is enough: this counter does not publish payloads;
        // admission relies only on the atomic's single modification order.
        let mut used = self.inner.used.load(Ordering::Relaxed);
        loop {
            let next = used.checked_add(bytes)?;
            if next > self.inner.limit {
                return None;
            }
            match self.inner.used.compare_exchange_weak(
                used,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Some(Reservation {
                        inner: Arc::clone(&self.inner),
                        bytes,
                    });
                }
                Err(actual) => used = actual,
            }
        }
    }
}

impl fmt::Debug for ByteBudget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("ByteBudget").finish_non_exhaustive()
    }
}

/// A non-cloneable reservation that immediately returns its bytes on drop.
///
/// It can outlive the creating handle and move to another thread. As with all
/// RAII guards, leaking it with `mem::forget` also leaks its budget accounting.
///
/// ```compile_fail
/// use sub2api_resource::ByteBudget;
/// let held = ByteBudget::new(8).unwrap().try_reserve(8).unwrap();
/// let duplicate = held.clone(); // A reservation must never be duplicated.
/// ```
#[must_use = "dropping a reservation immediately returns its bytes to the budget"]
pub struct Reservation {
    inner: Arc<BudgetState>,
    bytes: usize,
}

impl Reservation {
    /// Returns this reservation's immutable accounted size.
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

impl fmt::Debug for Reservation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Reservation")
            .finish_non_exhaustive()
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        // Each successful admission creates exactly one non-cloneable guard.
        // Its bytes therefore remain in used until this single subtraction.
        self.inner.used.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    #[test]
    fn reservation_reports_bytes_and_immediately_consumes_capacity() {
        let budget = ByteBudget::new(8).unwrap();
        let reservation = budget.try_reserve(5);
        assert!(
            reservation.is_some(),
            "a request within the byte limit must succeed"
        );
        let reservation = reservation.unwrap();
        assert_eq!(reservation.bytes(), 5);
        assert_eq!(budget.limit(), 8);
        assert_eq!(budget.used(), 5);
    }

    #[test]
    fn zero_limit_is_rejected_with_a_fixed_error() {
        assert_eq!(ByteBudget::new(0).err(), Some(BudgetError::ZeroLimit));
        assert_eq!(
            BudgetError::ZeroLimit.to_string(),
            "byte budget limit must be nonzero"
        );
    }

    #[test]
    fn cloned_handles_share_a_single_limit_and_usage() {
        let budget = ByteBudget::new(8).unwrap();
        let cloned = budget.clone();
        let held = budget.try_reserve(6).expect("initial reservation");
        assert_eq!(cloned.limit(), 8);
        assert_eq!(cloned.used(), 6);
        assert!(cloned.try_reserve(3).is_none());
        assert_eq!(budget.used(), 6, "a refusal must not consume capacity");
        let remainder = cloned.try_reserve(2).expect("remaining capacity");
        assert_eq!(budget.used(), 8);
        drop(held);
        assert_eq!(cloned.used(), 2);
        drop(remainder);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn dropping_reservations_immediately_restores_exact_capacity() {
        let budget = ByteBudget::new(10).unwrap();
        let first = budget.try_reserve(3).unwrap();
        let second = budget.try_reserve(7).unwrap();
        assert!(budget.try_reserve(1).is_none());
        drop(first);
        assert_eq!(budget.used(), 7);
        assert!(budget.try_reserve(4).is_none());
        let replacement = budget
            .try_reserve(3)
            .expect("drop restores capacity synchronously");
        drop(second);
        assert_eq!(budget.used(), 3);
        drop(replacement);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn zero_byte_reservations_are_allowed_even_when_full() {
        let budget = ByteBudget::new(1).unwrap();
        let empty = budget.try_reserve(0).expect("empty reservation");
        assert_eq!(empty.bytes(), 0);
        assert_eq!(budget.used(), 0);
        let full = budget.try_reserve(1).unwrap();
        let empty_when_full = budget.try_reserve(0).expect("zero bytes fit a full budget");
        assert_eq!(empty_when_full.bytes(), 0);
        drop(empty);
        drop(empty_when_full);
        assert_eq!(budget.used(), 1);
        drop(full);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn larger_than_limit_requests_do_not_change_usage() {
        let budget = ByteBudget::new(4).unwrap();
        assert!(budget.try_reserve(5).is_none());
        assert!(budget.try_reserve(usize::MAX).is_none());
        assert_eq!(budget.used(), 0);
        let exact = budget.try_reserve(4).expect("exact capacity must fit");
        assert!(budget.try_reserve(1).is_none());
        assert_eq!(budget.used(), 4);
        drop(exact);
    }

    #[test]
    fn usize_boundary_never_wraps_or_panics() {
        let budget = ByteBudget::new(usize::MAX).unwrap();
        let almost_full = budget.try_reserve(usize::MAX - 1).unwrap();
        assert!(budget.try_reserve(2).is_none(), "overflow must be refused");
        assert_eq!(budget.used(), usize::MAX - 1);
        let last = budget.try_reserve(1).unwrap();
        assert_eq!(budget.used(), usize::MAX);
        assert!(budget.try_reserve(usize::MAX).is_none());
        let empty = budget.try_reserve(0).unwrap();
        drop(empty);
        drop(almost_full);
        assert_eq!(budget.used(), 1);
        drop(last);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn reservation_can_outlive_its_original_handle_and_drop_on_another_thread() {
        let budget = ByteBudget::new(5).unwrap();
        let observer = budget.clone();
        let reservation = budget.try_reserve(5).unwrap();
        drop(budget);
        assert_eq!(observer.used(), 5);
        thread::spawn(move || drop(reservation)).join().unwrap();
        assert_eq!(observer.used(), 0);
        assert!(observer.try_reserve(5).is_some());
    }

    #[test]
    fn panic_unwinding_returns_the_reservation() {
        let budget = ByteBudget::new(3).unwrap();
        let held = budget
            .try_reserve(3)
            .expect("reservation must exist before testing unwind");
        let result = std::panic::catch_unwind(move || {
            let _reservation = held;
            panic!("exercise RAII unwind cleanup");
        });
        assert!(result.is_err());
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn separate_budgets_have_independent_usage() {
        let first = ByteBudget::new(2).unwrap();
        let second = ByteBudget::new(2).unwrap();
        let _held = first.try_reserve(2).unwrap();
        assert_eq!(second.used(), 0);
        assert!(second.try_reserve(2).is_some());
        assert_eq!(first.used(), 2);
    }

    #[test]
    fn debug_is_opaque_and_excludes_usage_and_internal_addresses() {
        let budget = ByteBudget::new(123_457).unwrap();
        let held = budget.try_reserve(123_456).unwrap();
        assert_eq!(format!("{budget:?}"), "ByteBudget { .. }");
        assert_eq!(format!("{held:?}"), "Reservation { .. }");
    }

    #[test]
    fn concurrent_reservations_never_exceed_limit_and_report_peak_usage() {
        const LIMIT: usize = 8;
        const WORKERS: usize = 32;
        let budget = ByteBudget::new(LIMIT).unwrap();
        let start = Barrier::new(WORKERS + 1);
        let reserved = Barrier::new(WORKERS + 1);
        let release = Barrier::new(WORKERS + 1);
        let peak = AtomicUsize::new(0);
        let successes = AtomicUsize::new(0);

        thread::scope(|scope| {
            for _ in 0..WORKERS {
                let budget = budget.clone();
                let (start, reserved, release, peak, successes) =
                    (&start, &reserved, &release, &peak, &successes);
                scope.spawn(move || {
                    start.wait();
                    let held = budget.try_reserve(1);
                    if held.is_some() {
                        successes.fetch_add(1, Ordering::SeqCst);
                    }
                    peak.fetch_max(budget.used(), Ordering::SeqCst);
                    reserved.wait();
                    release.wait();
                    drop(held);
                });
            }
            start.wait();
            reserved.wait();
            let used_at_peak = budget.used();
            let measured_peak = peak.load(Ordering::SeqCst);
            let successful_reservations = successes.load(Ordering::SeqCst);
            let overflow = budget.try_reserve(1);
            release.wait();
            assert_eq!(successful_reservations, LIMIT);
            assert_eq!(used_at_peak, LIMIT);
            assert_eq!(measured_peak, LIMIT);
            assert!(overflow.is_none(), "no capacity may be oversubscribed");
        });
        assert_eq!(
            budget.used(),
            0,
            "all workers have released their reservations"
        );
        assert!(budget.try_reserve(LIMIT).is_some());
    }

    #[test]
    fn repeated_concurrent_reserve_drop_keeps_usage_within_budget() {
        const LIMIT: usize = 64;
        const WORKERS: usize = 8;
        let budget = ByteBudget::new(LIMIT).unwrap();
        let start = Barrier::new(WORKERS);
        let peak = AtomicUsize::new(0);
        thread::scope(|scope| {
            for worker in 0..WORKERS {
                let budget = budget.clone();
                let (start, peak) = (&start, &peak);
                scope.spawn(move || {
                    start.wait();
                    for iteration in 0..2_000 {
                        let bytes = 1 + (worker + iteration) % 16;
                        let held = budget.try_reserve(bytes);
                        let used = budget.used();
                        assert!(used <= LIMIT, "observed usage exceeded byte limit");
                        peak.fetch_max(used, Ordering::SeqCst);
                        if let Some(held) = held {
                            assert_eq!(held.bytes(), bytes);
                            assert!(budget.used() >= bytes);
                            if iteration % 16 == 0 {
                                thread::yield_now();
                            }
                            drop(held);
                        }
                    }
                });
            }
        });
        assert!(peak.load(Ordering::SeqCst) > 0);
        assert!(peak.load(Ordering::SeqCst) <= LIMIT);
        assert_eq!(budget.used(), 0);
    }
}
