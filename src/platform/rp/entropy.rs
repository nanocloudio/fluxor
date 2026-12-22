//! RP entropy sources and the kernel pool they seed.
//!
//! Every byte a caller draws comes from the kernel's random pool
//! (`kernel::security::rng::Pool`), never from a source directly, and the
//! pool is seeded at boot, before any module is constructed, so a draw from
//! `module_new` succeeds.
//!
//! - **RP2350** has a TRNG with continuous health tests. Boot seeds the pool
//!   from 64 TRNG bytes, and every draw stirs in 16 more; a block arrives in
//!   tens of microseconds, so a draw fits a step. A health-test failure is
//!   reported, never averaged away. Both cores may draw, so the TRNG is driven
//!   under the kernel's cross-core critical section.
//! - **RP2040** has no TRNG, only the ring oscillator's `RANDOMBIT`. Each
//!   sample is credited with 1/8 bit ([`ROSC_CREDIT_PER_BYTE`] per byte of
//!   eight), so the pool's 256-bit seed takes 2,048 samples. Boot takes them
//!   back to back at [`ROSC_MIN_SAMPLE_US`] (~21 ms, before the graph is
//!   built and outside any step); the domain loop then takes at most one a
//!   pass, at least that interval apart and in practice a tick (1 ms) apart,
//!   which reseeds the pool every 2,048 passes. The oscillator free-runs on
//!   its own ring, asynchronous to the crystal-derived system clock; 10 µs is
//!   many oscillator periods, so the phase each sample lands on carries the
//!   jitter accumulated since the last, and sampling no faster than that is
//!   what keeps consecutive bits from being the same oscillator state. Every
//!   raw bit passes the SP 800-90B Repetition Count and Adaptive Proportion
//!   Tests ([`RoscHealth`]) before it is conditioned; a failure stops the
//!   source for good, so a pool it has not seeded stays unseeded and a draw
//!   answers `RETRY`. The source declares itself
//!   [`Quality::ConditionedRosc`], not a hardware CSPRNG, because it is not
//!   one. An operator re-validating the source reads it raw
//!   (`diag::ENTROPY_RAW`, [`take_raw_samples`]): those samples share the pacing,
//!   and are never credited to the pool or absorbed into it.

/// How good the underlying entropy source is.
///
/// Declared, not assumed. A caller that needs a hardware CSPRNG can ask,
/// and on RP2040 the answer is no — which is the honest answer and the one
/// a raw source must be able to state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quality {
    /// A hardware TRNG with continuous health tests (RP2350).
    HardwareTrng,
    /// A ring oscillator, sampled at the rate the datasheet allows and
    /// conditioned through a hash. Adequate for seeding; **not** a hardware
    /// CSPRNG, and it must not be described as one.
    ConditionedRosc,
}

/// Minimum interval between `RANDOMBIT` samples, in microseconds.
///
/// The SDK's `PICO_RAND_MIN_ROSC_BIT_SAMPLE_TIME_US`. The ring oscillator
/// ticks only a few times per microsecond, so sampling faster than this
/// returns the same oscillator state more than once — which reads as a run
/// of identical bits and is not entropy at all.
pub const ROSC_MIN_SAMPLE_US: u64 = 10;

/// Entropy credited to one byte of ring-oscillator samples: 1/8 bit a
/// sample. The pool's 256-bit seed therefore takes 2,048 samples.
pub const ROSC_CREDIT_PER_BYTE: u32 = 1;

/// The min-entropy per raw sample the health tests are cut for, as the
/// denominator of 1/8.
pub const ROSC_MIN_ENTROPY_INV: u32 = 8;

/// The Repetition Count Test's cutoff (SP 800-90B §4.4.1): a run of this
/// many identical samples fails. `C = 1 + ⌈-log2(α) / H⌉` with `α = 2^-20`
/// and `H = 1/8`: `1 + 20·8 = 161`.
pub const RCT_CUTOFF: u32 = 1 + 20 * ROSC_MIN_ENTROPY_INV;

/// The Adaptive Proportion Test's window for a binary source (§4.4.2).
pub const APT_WINDOW: u32 = 1024;

/// The Adaptive Proportion Test's cutoff: a window in which the first
/// sample's value occurs this often fails. `1 + CRITBINOM(1024, 2^-H, 1-α)`
/// with `H = 1/8` (`2^-H` = 0.91700…) and `α = 2^-20`: the smallest `c` with
/// `P(Bin(1024, 0.917) ≥ c) ≤ 2^-20` is 979 (`P(X ≥ 979)` = 5.98e-7,
/// `P(X ≥ 978)` > 9.54e-7).
pub const APT_CUTOFF: u32 = 979;

/// The SP 800-90B continuous health tests on the raw `RANDOMBIT` stream:
/// the Repetition Count Test and the Adaptive Proportion Test, cut for
/// `H = 1/8` at `α = 2^-20`.
pub struct RoscHealth {
    rct_last: bool,
    rct_run: u32,
    apt_first: bool,
    apt_seen: u32,
    apt_count: u32,
}

impl RoscHealth {
    pub const fn new() -> Self {
        Self {
            rct_last: false,
            rct_run: 0,
            apt_first: false,
            apt_seen: 0,
            apt_count: 0,
        }
    }

    /// Test one raw sample: `false` when it fails either test.
    pub fn check(&mut self, bit: bool) -> bool {
        if self.rct_run > 0 && bit == self.rct_last {
            self.rct_run += 1;
        } else {
            self.rct_last = bit;
            self.rct_run = 1;
        }
        if self.apt_seen == 0 {
            self.apt_first = bit;
            self.apt_count = 0;
        }
        self.apt_seen += 1;
        if bit == self.apt_first {
            self.apt_count += 1;
        }
        let failed = self.rct_run >= RCT_CUTOFF || self.apt_count >= APT_CUTOFF;
        if self.apt_seen == APT_WINDOW {
            self.apt_seen = 0;
        }
        !failed
    }
}

impl Default for RoscHealth {
    fn default() -> Self {
        Self::new()
    }
}

/// The ring oscillator sampled at its pace: at most one bit every
/// [`ROSC_MIN_SAMPLE_US`], health-tested, eight to a byte. Offered on every
/// pass of a loop; it never waits. A health-test failure stops it for good.
pub struct RoscCollector {
    /// When the last sample was taken; `None` before the first.
    last_us: Option<u64>,
    acc: u8,
    bits: u8,
    health: RoscHealth,
    failures: u32,
}

impl RoscCollector {
    pub const fn new() -> Self {
        Self {
            last_us: None,
            acc: 0,
            bits: 0,
            health: RoscHealth::new(),
            failures: 0,
        }
    }

    /// Take a sample at `now_us` if the interval since the last one has
    /// passed and the source has not failed: `read` gives the bit, and is
    /// called only then. Returns the byte the sample completes.
    #[inline]
    pub fn offer(&mut self, now_us: u64, read: impl FnOnce() -> bool) -> Option<u8> {
        if self.failures != 0 {
            return None;
        }
        if let Some(last) = self.last_us {
            if now_us.wrapping_sub(last) < ROSC_MIN_SAMPLE_US {
                return None;
            }
        }
        self.last_us = Some(now_us);
        let bit = read();
        if !self.health.check(bit) {
            self.failures += 1;
            self.acc = 0;
            self.bits = 0;
            return None;
        }
        self.acc = (self.acc << 1) | u8::from(bit);
        self.bits += 1;
        if self.bits < 8 {
            return None;
        }
        self.bits = 0;
        Some(core::mem::take(&mut self.acc))
    }

    /// Whether a health test has failed: the source is stopped.
    pub fn failed(&self) -> bool {
        self.failures != 0
    }

    /// Take a raw sample for the operator's raw-noise read
    /// ([`take_raw_samples`]) at `now_us`, under the same pacing as
    /// [`offer`](Self::offer): `None` while the interval since the source's
    /// last sample, whoever took it, has not passed. Otherwise `read` gives
    /// the bit, the sample becomes the source's last, and the answer is the
    /// bit and the interval since the previous sample (`None` before the
    /// first). The bit touches neither the byte being assembled for the pool
    /// nor the health tests: it is never conditioned, credited or absorbed.
    #[inline]
    pub fn take_raw(
        &mut self,
        now_us: u64,
        read: impl FnOnce() -> bool,
    ) -> Option<(bool, Option<u64>)> {
        let interval = match self.last_us {
            Some(last) => {
                let since = now_us.wrapping_sub(last);
                if since < ROSC_MIN_SAMPLE_US {
                    return None;
                }
                Some(since)
            }
            None => None,
        };
        self.last_us = Some(now_us);
        Some((read(), interval))
    }
}

/// The most samples one raw-noise read takes: the registry's `data_max` for
/// `diag::ENTROPY_RAW`. At [`ROSC_MIN_SAMPLE_US`] apiece that is at least
/// 630 µs and, with the clock read between samples, well under a millisecond:
/// inside the 2 ms step deadline of the module that asks.
pub const RAW_SAMPLES_MAX: usize = 64;

/// One raw-noise read: up to [`RAW_SAMPLES_MAX`] samples into `out`, one a
/// byte (0 or 1), each taken through `collector` at `now()` once
/// [`ROSC_MIN_SAMPLE_US`] has passed since the source's last sample. Returns
/// the samples taken and the least and greatest interval before one of them
/// (0, 0 when none had a predecessor). Nothing reaches the pool.
pub fn take_raw_samples(
    collector: &mut RoscCollector,
    out: &mut [u8],
    mut now: impl FnMut() -> u64,
    mut read: impl FnMut() -> bool,
) -> (usize, u32, u32) {
    let n = out.len().min(RAW_SAMPLES_MAX);
    let (mut min, mut max) = (u32::MAX, 0u32);
    for slot in &mut out[..n] {
        let (bit, interval) = loop {
            if let Some(taken) = collector.take_raw(now(), &mut read) {
                break taken;
            }
            core::hint::spin_loop();
        };
        *slot = u8::from(bit);
        if let Some(us) = interval {
            let us = u32::try_from(us).unwrap_or(u32::MAX);
            min = min.min(us);
            max = max.max(us);
        }
    }
    if min == u32::MAX {
        min = 0;
    }
    (n, min, max)
}

impl Default for RoscCollector {
    fn default() -> Self {
        Self::new()
    }
}

/// Seed `pool` from a ring oscillator at boot: samples taken back to back at
/// their pace (`now` the microsecond clock, `read` one `RANDOMBIT`), each
/// byte conditioned in with [`ROSC_CREDIT_PER_BYTE`], until the pool is
/// seeded or the source fails its health test. Returns whether it seeded.
pub fn seed_from_rosc(
    pool: &crate::kernel::security::rng::Pool,
    collector: &mut RoscCollector,
    mut now: impl FnMut() -> u64,
    mut read: impl FnMut() -> bool,
) -> bool {
    while !pool.seeded() && !collector.failed() {
        if let Some(b) = collector.offer(now(), &mut read) {
            pool.absorb(&[b], ROSC_CREDIT_PER_BYTE);
        }
    }
    pool.seeded()
}

/// TRNG register offsets (RP2350). Host-testable.
pub mod trng_reg {
    /// Interrupt status: EHR valid, autocorrelation error, CRNGT error.
    pub const RNG_ISR: usize = 0x104;
    /// Interrupt clear.
    pub const RNG_ICR: usize = 0x108;
    /// Whether the entropy holding register has a full block.
    pub const TRNG_VALID: usize = 0x110;
    /// First of six entropy holding registers.
    pub const EHR_DATA0: usize = 0x114;
    /// Enable the random source.
    pub const RND_SOURCE_ENABLE: usize = 0x12c;
    /// Sample counter — how long to collect before a block is ready.
    pub const SAMPLE_CNT1: usize = 0x130;
    /// Interrupt mask.
    pub const RNG_IMR: usize = 0x100;

    /// Words in the entropy holding register: 192 bits.
    pub const EHR_WORDS: usize = 6;

    /// `RNG_ISR.EHR_VALID` — a block is ready.
    pub const ISR_EHR_VALID: u32 = 1 << 0;
    /// `RNG_ISR.AUTOCORR_ERR` — the autocorrelation health test failed.
    /// **This is a hard failure**: the source is producing correlated bits.
    pub const ISR_AUTOCORR_ERR: u32 = 1 << 1;
    /// `RNG_ISR.CRNGT_ERR` — the continuous RNG test failed: two successive
    /// blocks were identical.
    pub const ISR_CRNGT_ERR: u32 = 1 << 2;
    /// Every health-test error bit.
    pub const ISR_HEALTH_ERRORS: u32 = ISR_AUTOCORR_ERR | ISR_CRNGT_ERR;

    /// `RND_SOURCE_ENABLE.RND_SRC_EN`.
    pub const SRC_ENABLE: u32 = 1 << 0;

    /// Address of an EHR word.
    #[inline]
    pub const fn ehr(base: usize, word: usize) -> usize {
        base + EHR_DATA0 + word * 4
    }
}

#[cfg(feature = "rp")]
pub use rp::*;

#[cfg(feature = "rp")]
mod rp {
    #[cfg(not(feature = "chip-rp2040"))]
    use super::trng_reg;
    use super::Quality;
    use crate::kernel::security::rng::Pool;

    /// The kernel's random pool on this chip.
    static POOL: Pool = Pool::new();

    /// This platform's entropy quality.
    pub const fn quality() -> Quality {
        #[cfg(feature = "chip-rp2040")]
        {
            Quality::ConditionedRosc
        }
        #[cfg(not(feature = "chip-rp2040"))]
        {
            Quality::HardwareTrng
        }
    }

    /// Why an entropy request failed.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum EntropyError {
        /// A continuous health test failed. The source is producing
        /// correlated or repeated output and must not be used.
        HealthTestFailed,
        /// The source did not produce a block within its budget.
        Timeout,
    }

    /// The ring oscillator's collector: boot's, then the domain loop's and
    /// the raw-noise read's, which share its pacing.
    #[cfg(feature = "chip-rp2040")]
    static mut COLLECTOR: super::RoscCollector = super::RoscCollector::new();

    // The raw-noise read reaches the collector from a module step without a
    // lock, which is sound only where every step runs on the core whose loop
    // samples it.
    #[cfg(all(fluxor_raw_noise, feature = "smp"))]
    compile_error!("[kernel] raw_noise on a part that steps modules on a second core needs the collector locked");

    /// One `RANDOMBIT` sample offered to the collector, and the byte it
    /// completes conditioned into the pool. Logs a health-test failure once.
    ///
    /// # Safety
    /// The caller is the collector's only user: boot, then core 0's domain
    /// loop.
    #[cfg(feature = "chip-rp2040")]
    unsafe fn rosc_sample() {
        use crate::platform::chip::{ROSC_BASE, ROSC_RANDOMBIT_OFFSET};
        use crate::platform::rp::regs::read32;
        let now = crate::platform::rp::timer::now_us();
        // SAFETY: the caller's contract.
        let collector = unsafe { &mut *core::ptr::addr_of_mut!(COLLECTOR) };
        if collector.failed() {
            return;
        }
        let byte = collector.offer(now, || {
            let addr = ROSC_BASE as usize + ROSC_RANDOMBIT_OFFSET as usize;
            // SAFETY: the generated ROSC base and offset for this silicon;
            // RANDOMBIT is read-only.
            unsafe { read32(addr) & 1 != 0 }
        });
        if let Some(b) = byte {
            POOL.absorb(&[b], super::ROSC_CREDIT_PER_BYTE);
        }
        if collector.failed() {
            crate::error!(
                "[entropy] ring oscillator failed its health test; the source is stopped"
            );
        }
    }

    /// Seed the pool before any module is constructed: on RP2040, 2,048
    /// ring-oscillator samples taken back to back at their pace; on RP2350,
    /// 64 TRNG bytes. A source that fails leaves the pool unseeded, and every
    /// draw answers `RETRY` (RP2040) or `FAILED` (RP2350). Returns the
    /// microseconds it took.
    pub fn seed_at_boot() -> u64 {
        let t0 = crate::platform::rp::timer::now_us();
        #[cfg(feature = "chip-rp2040")]
        {
            use crate::platform::chip::{ROSC_BASE, ROSC_RANDOMBIT_OFFSET};
            use crate::platform::rp::regs::read32;
            let addr = ROSC_BASE as usize + ROSC_RANDOMBIT_OFFSET as usize;
            // SAFETY: boot, before the domain loop: the collector's only user.
            let collector = unsafe { &mut *core::ptr::addr_of_mut!(COLLECTOR) };
            let seeded =
                super::seed_from_rosc(&POOL, collector, crate::platform::rp::timer::now_us, || {
                    // SAFETY: the generated ROSC base and offset for this
                    // silicon; RANDOMBIT is read-only.
                    unsafe { read32(addr) & 1 != 0 }
                });
            if !seeded {
                crate::error!(
                    "[entropy] ring oscillator failed its health test; the pool is not seeded"
                );
            }
        }
        #[cfg(not(feature = "chip-rp2040"))]
        if let Err(e) = crate::arch::critical::with(trng_seed) {
            crate::error!("[entropy] TRNG did not seed the pool: {e:?}");
        }
        let took = crate::platform::rp::timer::now_us().wrapping_sub(t0);
        crate::info!("[entropy] pool seeded={} in {took} us", POOL.seeded());
        took
    }

    /// The pool after the switched core powered up again
    /// (`providers::KERNEL_PROVIDERS`): it lies in retained memory and
    /// stays seeded. RP2350's TRNG is configured on each draw, so its block
    /// coming up reset leaves nothing to restore; RP2040 has no state that
    /// powers the core off.
    #[cfg(not(feature = "chip-rp2040"))]
    pub fn warm_restore() {}

    /// One pass's share of the background collection: a `RANDOMBIT` sample
    /// if the interval since the last has passed, which reseeds the pool
    /// every 2,048. Core 0's domain loop calls it every pass. RP2350's draws
    /// stir in TRNG bytes instead, so this is empty there.
    #[inline]
    pub fn poll() {
        // SAFETY: core 0's domain loop, the collector's user after boot.
        #[cfg(feature = "chip-rp2040")]
        unsafe {
            rosc_sample()
        };
    }

    /// The raw-noise read behind `diag::ENTROPY_RAW`, on a silicon whose
    /// target declares a slow raw source (`[kernel] raw_noise`): up to
    /// [`RAW_SAMPLES_MAX`](super::RAW_SAMPLES_MAX) `RANDOMBIT` samples into
    /// `out`, paced with the domain loop's through the one collector, so no
    /// sample lands within `ROSC_MIN_SAMPLE_US` of another. Returns the
    /// samples taken and the least and greatest interval before one. The
    /// samples are never credited to the pool nor absorbed into it, so
    /// nothing disclosed here is seed material; and they pass no health
    /// test, so an operator can read a source the tests have stopped.
    #[cfg(fluxor_raw_noise)]
    pub fn raw_noise(out: &mut [u8]) -> (usize, u32, u32) {
        use crate::platform::chip::{ROSC_BASE, ROSC_RANDOMBIT_OFFSET};
        use crate::platform::rp::regs::read32;
        let addr = ROSC_BASE as usize + ROSC_RANDOMBIT_OFFSET as usize;
        // SAFETY: a module step on core 0, between the domain loop's
        // `poll`s: on a one-core part the collector's only user at this
        // moment.
        let collector = unsafe { &mut *core::ptr::addr_of_mut!(COLLECTOR) };
        super::take_raw_samples(collector, out, crate::platform::rp::timer::now_us, || {
            // SAFETY: the generated ROSC base and offset for this silicon;
            // RANDOMBIT is read-only.
            unsafe { read32(addr) & 1 != 0 }
        })
    }

    /// Fill `out` from the pool: 0, `RETRY` while it is not yet seeded, or
    /// `FAILED` when the source failed.
    pub fn fill(out: &mut [u8]) -> i32 {
        #[cfg(feature = "chip-rp2040")]
        {
            POOL.fill(out, &[])
        }
        #[cfg(not(feature = "chip-rp2040"))]
        {
            match crate::arch::critical::with(|| trng_fill(out)) {
                Ok(rc) => rc,
                Err(e) => {
                    crate::error!("[entropy] refusing to produce key material: {e:?}");
                    crate::kernel::sys::answer::FAILED
                }
            }
        }
    }

    /// Bytes of TRNG output the pool is seeded with, and stirred with per
    /// draw.
    #[cfg(not(feature = "chip-rp2040"))]
    const SEED_BYTES: usize = 64;
    #[cfg(not(feature = "chip-rp2040"))]
    const STIR_BYTES: usize = 16;

    /// Seed the pool from the TRNG if it is not yet. The caller holds the
    /// cross-core critical section: the TRNG is one block both cores reach.
    #[cfg(not(feature = "chip-rp2040"))]
    fn trng_seed() -> Result<(), EntropyError> {
        if !POOL.seeded() {
            let mut seed = [0u8; SEED_BYTES];
            let r = collect_raw(&mut seed);
            if r.is_ok() {
                POOL.seed(&[&seed], true);
            }
            seed.fill(0);
            r?;
        }
        Ok(())
    }

    /// Seed if need be, stir in fresh TRNG bytes, and draw. The caller holds
    /// the cross-core critical section.
    #[cfg(not(feature = "chip-rp2040"))]
    fn trng_fill(out: &mut [u8]) -> Result<i32, EntropyError> {
        trng_seed()?;
        let mut fresh = [0u8; STIR_BYTES];
        let r = collect_raw(&mut fresh);
        let rc = r.map(|()| POOL.fill(out, &fresh));
        fresh.fill(0);
        rc
    }

    /// Fill `out` with raw TRNG blocks, failing closed on a health-test
    /// failure or a block that never comes. The caller holds the cross-core
    /// critical section.
    #[cfg(not(feature = "chip-rp2040"))]
    fn collect_raw(out: &mut [u8]) -> Result<(), EntropyError> {
        use crate::platform::chip::TRNG_BASE;
        use crate::platform::rp::regs::{read32, wait_until, write32};

        const BLOCK_LIMIT: u32 = 1_000_000;
        let base = TRNG_BASE as usize;
        let mut filled = 0;

        // SAFETY: the generated TRNG base for this silicon.
        unsafe {
            // Mask the interrupt — the status register is polled, and an
            // unhandled TRNG interrupt would be an unowned IRQ.
            write32(base + trng_reg::RNG_IMR, u32::MAX);
            write32(base + trng_reg::RND_SOURCE_ENABLE, trng_reg::SRC_ENABLE);

            while filled < out.len() {
                if !wait_until(BLOCK_LIMIT, || read32(base + trng_reg::TRNG_VALID) & 1 != 0) {
                    write32(base + trng_reg::RND_SOURCE_ENABLE, 0);
                    return Err(EntropyError::Timeout);
                }

                // Health first, and fail closed. Averaging a failed health
                // test into the pool is how a broken source becomes
                // invisible — the output still looks random to anyone who
                // is not testing for it.
                let isr = read32(base + trng_reg::RNG_ISR);
                if isr & trng_reg::ISR_HEALTH_ERRORS != 0 {
                    write32(base + trng_reg::RNG_ICR, isr);
                    write32(base + trng_reg::RND_SOURCE_ENABLE, 0);
                    return Err(EntropyError::HealthTestFailed);
                }

                for word in 0..trng_reg::EHR_WORDS {
                    let v = read32(trng_reg::ehr(base, word)).to_le_bytes();
                    for b in v {
                        if filled < out.len() {
                            out[filled] = b;
                            filled += 1;
                        }
                    }
                }
                // Reading all six EHR words re-arms the source.
            }
            write32(base + trng_reg::RND_SOURCE_ENABLE, 0);
        }
        Ok(())
    }
}
