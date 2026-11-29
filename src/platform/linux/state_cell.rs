//! A Linux provider's state: one value a provider owns for the process's
//! life, reached only through a guard.
//!
//! [`StateCell::lock`] hands out one guard at a time across every thread of
//! the process: another thread asking waits until the guard is dropped, and
//! the thread that holds it asking again panics, naming the cell. So no two
//! live references to the value ever exist, and a guard is shared between
//! threads only where the value itself may be (`T: Sync`), as a
//! `std::sync::MutexGuard` is.

use crate::arch::atomic::{AtomicUsize, Ordering};
use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};

/// One provider value behind a guard.
pub struct StateCell<T> {
    name: &'static str,
    value: UnsafeCell<T>,
    /// The holding thread's [`thread_key`], or 0 when free.
    holder: AtomicUsize,
}

// SAFETY: the value is reached only through a `StateGuard`, of which
// `holder` admits one at a time across every thread (a compare-exchange
// from 0), so moving `T` between threads (`T: Send`) is all sharing the
// cell needs.
unsafe impl<T: Send> Sync for StateCell<T> {}

/// This thread's key: distinct for every live thread, never 0.
fn thread_key() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    thread_local! {
        static KEY: usize = NEXT.fetch_add(1, Ordering::Relaxed);
    }
    KEY.with(|k| *k)
}

impl<T> StateCell<T> {
    /// A cell named `name` (for the panic a re-entry raises) holding `value`.
    pub const fn new(name: &'static str, value: T) -> Self {
        Self {
            name,
            value: UnsafeCell::new(value),
            holder: AtomicUsize::new(0),
        }
    }

    /// The value, for as long as the guard lives. Waits while another
    /// thread holds it.
    ///
    /// # Panics
    /// When this thread already holds it.
    pub fn lock(&self) -> StateGuard<'_, T> {
        let me = thread_key();
        loop {
            match self
                .holder
                .compare_exchange(0, me, Ordering::Acquire, Ordering::Relaxed)
            {
                Ok(_) => {
                    return StateGuard {
                        cell: self,
                        _bound: PhantomData,
                    }
                }
                Err(h) if h == me => panic!(
                    "{}: taken again by the thread that holds it (a second live reference)",
                    self.name
                ),
                Err(_) => std::thread::yield_now(),
            }
        }
    }
}

/// The one live reference to a [`StateCell`]'s value.
pub struct StateGuard<'a, T> {
    cell: &'a StateCell<T>,
    /// Neither `Send` nor `Sync` of itself: a guard is released by the
    /// thread that took it, and shared only as `T` may be (below).
    _bound: PhantomData<*const ()>,
}

// SAFETY: a shared guard hands out only `&T` (`Deref`); sharing it across
// threads is sound exactly when sharing `&T` is.
unsafe impl<T: Sync> Sync for StateGuard<'_, T> {}

impl<T> Deref for StateGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: this guard is the cell's one holder (`lock`).
        unsafe { &*self.cell.value.get() }
    }
}

impl<T> DerefMut for StateGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: this guard is the cell's one holder (`lock`), and `&mut
        // self` makes this the guard's one borrow.
        unsafe { &mut *self.cell.value.get() }
    }
}

impl<T> Drop for StateGuard<'_, T> {
    fn drop(&mut self) {
        self.cell.holder.store(0, Ordering::Release);
    }
}
