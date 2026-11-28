//! The atomics `src/` names: `crate::arch::atomic::*` and nothing else.
//!
//! Where the processor has every width the kernel uses, this is the core
//! library's types. On Cortex-M it supplies what the processor lacks:
//!
//! - ARMv8-M (RP2350) has exclusive accesses up to 32 bits, so every type but
//!   `AtomicU64` is the core one, and `AtomicU64` is a 64-bit cell whose every
//!   operation runs inside [`super::critical::with`].
//! - ARMv6-M (RP2040) has plain aligned loads and stores and no
//!   read-modify-write, so every type keeps the core type's load and store and
//!   runs its read-modify-write operations inside the critical section.
//!
//! The critical section masks this core's interrupts and, where a second core
//! runs domains, takes the lock between the cores, so a shimmed operation is
//! atomic against this core's handlers and against the other core.

#[cfg(not(target_arch = "arm"))]
pub use core::sync::atomic::{
    AtomicBool, AtomicI16, AtomicI32, AtomicPtr, AtomicU16, AtomicU32, AtomicU64, AtomicU8,
    AtomicUsize,
};

pub use core::sync::atomic::{compiler_fence, fence, Ordering};

#[cfg(all(target_arch = "arm", target_has_atomic = "32"))]
pub use core::sync::atomic::{
    AtomicBool, AtomicI16, AtomicI32, AtomicPtr, AtomicU16, AtomicU32, AtomicU8, AtomicUsize,
};

#[cfg(target_arch = "arm")]
pub use shim::AtomicU64;

#[cfg(all(target_arch = "arm", not(target_has_atomic = "32")))]
pub use shim::{
    AtomicBool, AtomicI16, AtomicI32, AtomicPtr, AtomicU16, AtomicU32, AtomicU8, AtomicUsize,
};

#[cfg(target_arch = "arm")]
mod shim {
    use super::Ordering;
    use crate::arch::critical;
    use core::cell::UnsafeCell;

    /// The read-modify-write operations every integer type carries, given
    /// `load_raw`/`store_raw` that are atomic inside the critical section.
    macro_rules! int_rmw {
        ($t:ty) => {
            #[inline]
            pub fn swap(&self, v: $t, _o: Ordering) -> $t {
                self.update(|_| v)
            }
            #[inline]
            pub fn fetch_add(&self, v: $t, _o: Ordering) -> $t {
                self.update(|x| x.wrapping_add(v))
            }
            #[inline]
            pub fn fetch_sub(&self, v: $t, _o: Ordering) -> $t {
                self.update(|x| x.wrapping_sub(v))
            }
            #[inline]
            pub fn fetch_or(&self, v: $t, _o: Ordering) -> $t {
                self.update(|x| x | v)
            }
            #[inline]
            pub fn fetch_and(&self, v: $t, _o: Ordering) -> $t {
                self.update(|x| x & v)
            }
            #[inline]
            pub fn fetch_max(&self, v: $t, _o: Ordering) -> $t {
                self.update(|x| x.max(v))
            }
            #[inline]
            pub fn fetch_min(&self, v: $t, _o: Ordering) -> $t {
                self.update(|x| x.min(v))
            }
            #[inline]
            pub fn compare_exchange(
                &self,
                current: $t,
                new: $t,
                _s: Ordering,
                _f: Ordering,
            ) -> Result<$t, $t> {
                critical::with(|| {
                    let x = self.load_raw();
                    if x == current {
                        self.store_raw(new);
                        Ok(x)
                    } else {
                        Err(x)
                    }
                })
            }
            #[inline]
            pub fn compare_exchange_weak(
                &self,
                current: $t,
                new: $t,
                s: Ordering,
                f: Ordering,
            ) -> Result<$t, $t> {
                self.compare_exchange(current, new, s, f)
            }
            #[inline]
            fn update(&self, f: impl FnOnce($t) -> $t) -> $t {
                critical::with(|| {
                    let x = self.load_raw();
                    self.store_raw(f(x));
                    x
                })
            }
        };
    }

    /// `AtomicU64`: a 64-bit cell no Cortex-M accesses in one instruction, so
    /// even a load runs inside the critical section.
    #[repr(C, align(8))]
    pub struct AtomicU64 {
        v: UnsafeCell<u64>,
    }

    // SAFETY: every access to `v` goes through the critical section, which
    // excludes this core's handlers and the other core.
    unsafe impl Sync for AtomicU64 {}

    impl AtomicU64 {
        pub const fn new(v: u64) -> Self {
            Self {
                v: UnsafeCell::new(v),
            }
        }
        #[inline]
        fn load_raw(&self) -> u64 {
            // SAFETY: called inside the critical section (see `Sync`).
            unsafe { core::ptr::read_volatile(self.v.get()) }
        }
        #[inline]
        fn store_raw(&self, v: u64) {
            // SAFETY: called inside the critical section (see `Sync`).
            unsafe { core::ptr::write_volatile(self.v.get(), v) }
        }
        #[inline]
        pub fn load(&self, _o: Ordering) -> u64 {
            critical::with(|| self.load_raw())
        }
        #[inline]
        pub fn store(&self, v: u64, _o: Ordering) {
            critical::with(|| self.store_raw(v));
        }
        pub fn get_mut(&mut self) -> &mut u64 {
            self.v.get_mut()
        }
        pub fn into_inner(self) -> u64 {
            self.v.into_inner()
        }
        pub const fn as_ptr(&self) -> *mut u64 {
            self.v.get()
        }
        int_rmw!(u64);
    }

    impl Default for AtomicU64 {
        fn default() -> Self {
            Self::new(0)
        }
    }

    impl core::fmt::Debug for AtomicU64 {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            core::fmt::Debug::fmt(&self.load(Ordering::Relaxed), f)
        }
    }

    /// The core type's single-instruction load and store, with
    /// read-modify-write in the critical section: ARMv6-M.
    #[cfg(not(target_has_atomic = "32"))]
    macro_rules! narrow {
        ($name:ident, $t:ty, int) => {
            narrow!($name, $t);
            impl $name {
                int_rmw!($t);
            }
        };
        ($name:ident, $t:ty) => {
            #[repr(transparent)]
            pub struct $name(core::sync::atomic::$name);

            impl $name {
                pub const fn new(v: $t) -> Self {
                    Self(core::sync::atomic::$name::new(v))
                }
                #[inline]
                fn load_raw(&self) -> $t {
                    self.0.load(Ordering::Relaxed)
                }
                #[inline]
                fn store_raw(&self, v: $t) {
                    self.0.store(v, Ordering::Relaxed)
                }
                #[inline]
                pub fn load(&self, o: Ordering) -> $t {
                    self.0.load(o)
                }
                #[inline]
                pub fn store(&self, v: $t, o: Ordering) {
                    self.0.store(v, o)
                }
                pub fn get_mut(&mut self) -> &mut $t {
                    self.0.get_mut()
                }
                pub fn into_inner(self) -> $t {
                    self.0.into_inner()
                }
                pub const fn as_ptr(&self) -> *mut $t {
                    self.0.as_ptr()
                }
            }

            impl Default for $name {
                fn default() -> Self {
                    Self(core::sync::atomic::$name::new(Default::default()))
                }
            }

            impl core::fmt::Debug for $name {
                fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    core::fmt::Debug::fmt(&self.0, f)
                }
            }
        };
    }

    #[cfg(not(target_has_atomic = "32"))]
    narrow!(AtomicU8, u8, int);
    #[cfg(not(target_has_atomic = "32"))]
    narrow!(AtomicU16, u16, int);
    #[cfg(not(target_has_atomic = "32"))]
    narrow!(AtomicI16, i16, int);
    #[cfg(not(target_has_atomic = "32"))]
    narrow!(AtomicU32, u32, int);
    #[cfg(not(target_has_atomic = "32"))]
    narrow!(AtomicI32, i32, int);
    #[cfg(not(target_has_atomic = "32"))]
    narrow!(AtomicUsize, usize, int);
    #[cfg(not(target_has_atomic = "32"))]
    narrow!(AtomicBool, bool);

    #[cfg(not(target_has_atomic = "32"))]
    impl AtomicBool {
        #[inline]
        pub fn swap(&self, v: bool, _o: Ordering) -> bool {
            self.update(|_| v)
        }
        #[inline]
        pub fn fetch_or(&self, v: bool, _o: Ordering) -> bool {
            self.update(|x| x | v)
        }
        #[inline]
        pub fn fetch_and(&self, v: bool, _o: Ordering) -> bool {
            self.update(|x| x & v)
        }
        #[inline]
        pub fn compare_exchange(
            &self,
            current: bool,
            new: bool,
            _s: Ordering,
            _f: Ordering,
        ) -> Result<bool, bool> {
            critical::with(|| {
                let x = self.load_raw();
                if x == current {
                    self.store_raw(new);
                    Ok(x)
                } else {
                    Err(x)
                }
            })
        }
        #[inline]
        pub fn compare_exchange_weak(
            &self,
            current: bool,
            new: bool,
            s: Ordering,
            f: Ordering,
        ) -> Result<bool, bool> {
            self.compare_exchange(current, new, s, f)
        }
        #[inline]
        fn update(&self, f: impl FnOnce(bool) -> bool) -> bool {
            critical::with(|| {
                let x = self.load_raw();
                self.store_raw(f(x));
                x
            })
        }
    }

    /// `AtomicPtr` over the core type's load and store: ARMv6-M.
    #[cfg(not(target_has_atomic = "32"))]
    #[repr(transparent)]
    pub struct AtomicPtr<T>(core::sync::atomic::AtomicPtr<T>);

    #[cfg(not(target_has_atomic = "32"))]
    impl<T> AtomicPtr<T> {
        pub const fn new(p: *mut T) -> Self {
            Self(core::sync::atomic::AtomicPtr::new(p))
        }
        #[inline]
        pub fn load(&self, o: Ordering) -> *mut T {
            self.0.load(o)
        }
        #[inline]
        pub fn store(&self, p: *mut T, o: Ordering) {
            self.0.store(p, o)
        }
        pub fn get_mut(&mut self) -> &mut *mut T {
            self.0.get_mut()
        }
        pub fn into_inner(self) -> *mut T {
            self.0.into_inner()
        }
        #[inline]
        pub fn swap(&self, p: *mut T, _o: Ordering) -> *mut T {
            critical::with(|| {
                let x = self.0.load(Ordering::Relaxed);
                self.0.store(p, Ordering::Relaxed);
                x
            })
        }
        #[inline]
        pub fn compare_exchange(
            &self,
            current: *mut T,
            new: *mut T,
            _s: Ordering,
            _f: Ordering,
        ) -> Result<*mut T, *mut T> {
            critical::with(|| {
                let x = self.0.load(Ordering::Relaxed);
                if x == current {
                    self.0.store(new, Ordering::Relaxed);
                    Ok(x)
                } else {
                    Err(x)
                }
            })
        }
        #[inline]
        pub fn compare_exchange_weak(
            &self,
            current: *mut T,
            new: *mut T,
            s: Ordering,
            f: Ordering,
        ) -> Result<*mut T, *mut T> {
            self.compare_exchange(current, new, s, f)
        }
    }

    #[cfg(not(target_has_atomic = "32"))]
    impl<T> Default for AtomicPtr<T> {
        fn default() -> Self {
            Self::new(core::ptr::null_mut())
        }
    }
}
