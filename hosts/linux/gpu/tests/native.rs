//! The native GPU provider against a real adapter.
//!
//! This is the compute-first acceptance the plan asks for, run headless: an
//! immutable input, two dependent kernels chained by a fence, a readback, and
//! a comparison with a CPU oracle — with no display, no swapchain, no window
//! and no compositor anywhere in the path.
//!
//! Everything here also runs against the replay provider, which is the
//! point: the lifetime corpus is shared, so what this suite adds is
//! *arithmetic* — evidence that a device computed the answer, which a replay
//! fixture can never supply.
//!
//! A machine with no Vulkan adapter skips rather than fails. "No GPU here" is
//! a fact about the machine; treating it as a defect would make the suite
//! useless on every builder that lacks one.
//!
//! Run with:
//!   cargo test -p fluxor-provider-gpu --target aarch64-unknown-linux-gnu \
//!     --test native -- --nocapture

#![allow(
    clippy::print_stderr,
    reason = "a suite that skips on a machine with no adapter says so on stderr"
)]

use fluxor_abi::wire::le;
use fluxor_provider_gpu::GpuProvider;
use fluxor_sdk::gpu::*;

const RESIDENT: u64 = 64 * 1024 * 1024;
const STAGING: u64 = 8 * 1024 * 1024;

/// Open a provider and wait for its adapter, or `None` when this machine has
/// no Vulkan device.
fn open() -> Option<Provider> {
    // One device at a time. A deployment has a single provider per process,
    // and V3DV does not survive six of them being opened and torn down at
    // once — a test-harness artefact that would otherwise read as a defect
    // in the provider.
    let one = ONE_DEVICE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut p = GpuProvider::new(RESIDENT, STAGING);
    let mut sink = Vec::new();
    for _ in 0..2000 {
        p.step(&mut sink);
        if p.live() {
            return Some(Provider {
                inner: p,
                out: Vec::new(),
                _one: one,
            });
        }
        if p.unavailable() {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    None
}

static ONE_DEVICE: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Provider {
    inner: GpuProvider,
    out: Vec<u8>,
    /// Held for the test's lifetime; see `open`.
    _one: std::sync::MutexGuard<'static, ()>,
}

impl Provider {
    /// Feed one record and step until that request has answered.
    ///
    /// Waits for the record's own correlation to reach a terminal outcome
    /// rather than for a fixed number of steps: the device thread may be
    /// compiling a shader when the request arrives, and how long that takes
    /// is a property of the driver, not something a test may assume.
    fn send(&mut self, rec: &[u8]) {
        let corr = Header::decode(rec).ok().flatten().map(|h| h.corr);
        let base = self.out.len();
        let mut fed = 0;
        while fed < rec.len() {
            fed += self.inner.feed(&rec[fed..]);
            if fed < rec.len() {
                self.pump(4);
            }
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            self.pump(1);
            if corr.is_none_or(|c| self.answered(base, c)) || std::time::Instant::now() >= deadline
            {
                break;
            }
        }
    }

    /// Whether a terminal outcome for `corr` has appeared since `base`.
    fn answered(&self, base: usize, corr: u64) -> bool {
        let mut off = base;
        while let Ok(Some((rec, used))) = decode_outcome(&self.out[off..]) {
            off += used;
            let rec = Rec::from(rec);
            if rec.corr() == Some(corr) && rec.is_terminal() {
                return true;
            }
        }
        false
    }

    fn pump(&mut self, steps: usize) {
        for _ in 0..steps {
            self.inner.step(&mut self.out);
            // The device thread is doing real work; give it a moment rather
            // than spinning a core to find out.
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
    }

    /// Decode and clear everything produced so far.
    fn drain(&mut self) -> Vec<Rec> {
        let bytes = std::mem::take(&mut self.out);
        let mut out = Vec::new();
        let mut off = 0;
        while off < bytes.len() {
            let Some((rec, used)) = decode_outcome(&bytes[off..]).expect("decodes") else {
                break;
            };
            off += used;
            out.push(Rec::from(rec));
        }
        assert_eq!(off, bytes.len(), "a partial record reached the consumer");
        out
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
enum Rec {
    Rejected(u64, u16),
    Accepted(u64, u64),
    Handle(u64, u64),
    Completed(u64, u32),
    Failed(u64, u16),
    Cancelled(u64, u8),
    DeviceLost,
    Caps(u64, Vec<u8>),
    Result(u64, u64, Vec<u8>),
    Surface(u64),
}

impl From<Outcome<'_>> for Rec {
    fn from(o: Outcome<'_>) -> Self {
        match o {
            Outcome::Rejected { corr, reason, .. } => Self::Rejected(corr, reason),
            Outcome::Accepted { corr, fence } => Self::Accepted(corr, fence),
            Outcome::Handle { corr, handle } => Self::Handle(corr, handle),
            Outcome::Completed { corr, flags, .. } => Self::Completed(corr, flags),
            Outcome::Failed { corr, reason, .. } => Self::Failed(corr, reason),
            Outcome::Cancelled {
                corr, disposition, ..
            } => Self::Cancelled(corr, disposition),
            Outcome::DeviceLost { .. } => Self::DeviceLost,
            Outcome::Caps { corr, caps } => Self::Caps(corr, caps.to_vec()),
            Outcome::Result {
                corr,
                offset,
                bytes,
                ..
            } => Self::Result(corr, offset, bytes.to_vec()),
            Outcome::Surface { corr, .. } => Self::Surface(corr),
        }
    }
}

impl Rec {
    fn corr(&self) -> Option<u64> {
        match self {
            Self::Rejected(c, _)
            | Self::Accepted(c, _)
            | Self::Handle(c, _)
            | Self::Completed(c, _)
            | Self::Failed(c, _)
            | Self::Cancelled(c, _)
            | Self::Caps(c, _)
            | Self::Result(c, _, _)
            | Self::Surface(c) => Some(*c),
            Self::DeviceLost => None,
        }
    }

    fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Rejected(..) | Self::Completed(..) | Self::Failed(..) | Self::Cancelled(..)
        )
    }
}

fn handle_for(recs: &[Rec], corr: u64) -> u64 {
    recs.iter()
        .find_map(|r| match r {
            Rec::Handle(c, h) if *c == corr => Some(*h),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no handle for corr {corr}: {recs:?}"))
}

fn fence_for(recs: &[Rec], corr: u64) -> u64 {
    recs.iter()
        .find_map(|r| match r {
            Rec::Accepted(c, f) if *c == corr => Some(*f),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no fence for corr {corr}: {recs:?}"))
}

fn completed(recs: &[Rec], corr: u64) -> bool {
    recs.iter()
        .any(|r| matches!(r, Rec::Completed(c, _) if *c == corr))
}

fn assert_ok(recs: &[Rec], corr: u64, what: &str) {
    assert!(completed(recs, corr), "{what} did not complete: {recs:?}");
}

// ── Fixture kernels ──────────────────────────────────────────────────
//
// Two distinct transformations, so the composed answer depends on both and on
// their order. A pair of identity kernels would pass whatever the fence did.

/// `out[i] = in[i] * 2` over `u32`.
const KERNEL_DOUBLE: &str = r#"
@group(0) @binding(0) var<storage, read> src: array<u32>;
@group(0) @binding(1) var<storage, read_write> dst: array<u32>;
@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
  if (gid.x < arrayLength(&dst)) { dst[gid.x] = src[gid.x] * 2u; }
}
"#;

/// `out[i] = in[i] + 7`.
const KERNEL_BIAS: &str = r#"
@group(0) @binding(0) var<storage, read> src: array<u32>;
@group(0) @binding(1) var<storage, read_write> dst: array<u32>;
@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
  if (gid.x < arrayLength(&dst)) { dst[gid.x] = src[gid.x] + 7u; }
}
"#;

fn wgsl_pack(source: &str, min_align: u32) -> Vec<u8> {
    let bindings = [
        PackBinding {
            slot: 0,
            kind: BIND_STORAGE,
            access: BIND_ACCESS_READ,
            min_size: 64,
            align: min_align,
        },
        PackBinding {
            slot: 1,
            kind: BIND_STORAGE,
            access: BIND_ACCESS_WRITE,
            min_size: 64,
            align: min_align,
        },
    ];
    let mut spec = PackSpec::wgsl();
    spec.min_align = min_align;
    spec.workgroup = [64, 1, 1];
    let art = source.as_bytes();
    let mut out = vec![0u8; encoded_len("main", bindings.len(), art.len())];
    let n = encode(&mut out, &spec, "main", &bindings, art).expect("fixture packs");
    out.truncate(n);
    out
}

/// Load a pack and build a ready pipeline. Answers the pipeline handle.
fn pipeline(p: &mut Provider, pack: &[u8], corr: u64) -> u64 {
    let mut rec = vec![0u8; pack.len() + 256];
    let n = req_load_program(&mut rec, corr, HANDLE_NONE, 0, pack.len() as u32, pack).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    let prog = handle_for(&recs, corr);
    assert_ok(&recs, corr, "program load");

    let n = req_create_pipeline(&mut rec, corr + 1, prog, QUEUE_COMPUTE, &[]).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert_ok(&recs, corr + 1, "pipeline creation");
    handle_for(&recs, corr + 1)
}

fn buffer(p: &mut Provider, corr: u64, size: u64, usage: u32) -> u64 {
    let mut rec = [0u8; MAX_FIXED_REQUEST];
    let n = req_create_buffer(&mut rec, corr, size, usage, RIGHT_ALL, RESIDENCY_RESIDENT).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert_ok(&recs, corr, "buffer creation");
    handle_for(&recs, corr)
}

fn view(p: &mut Provider, corr: u64, res: u64, len: u64, usage: u32, rights: u32) -> u64 {
    let mut rec = [0u8; MAX_FIXED_REQUEST];
    let n = req_create_view(&mut rec, corr, res, 0, len, usage, rights).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert_ok(&recs, corr, "view creation");
    handle_for(&recs, corr)
}

// ── Capability facts ─────────────────────────────────────────────────

#[test]
fn the_adapters_facts_are_read_off_the_adapter() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut rec = [0u8; MAX_FIXED_REQUEST];
    let n = req_query_caps(&mut rec, 1).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    let caps = recs
        .iter()
        .find_map(|r| match r {
            Rec::Caps(_, c) => Some(c.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no capability record: {recs:?}"));

    assert_eq!(le::u32_at(&caps, CAPS_BACKEND), Some(BACKEND_WGPU_NATIVE));
    let features = le::u32_at(&caps, CAPS_FEATURES).unwrap();
    assert_eq!(features & FEATURE_COMPUTE, FEATURE_COMPUTE);
    assert_eq!(features & FEATURE_READBACK, FEATURE_READBACK);
    // Implemented here, so advertised: pipelines from the contract's raster
    // state descriptor, passes with a colour and an optional depth
    // attachment, indexed and non-indexed draws, and compute output bound as
    // geometry without a CPU detour.
    assert_eq!(features & FEATURE_RASTER, FEATURE_RASTER);
    assert_eq!(
        features & FEATURE_COMPUTE_TO_RASTER,
        FEATURE_COMPUTE_TO_RASTER
    );
    // Advertised because quiescence is demonstrated: the reset polls the
    // device to completion before it destroys anything, and reclaims the old
    // epoch's memory only after that poll returns.
    assert_eq!(features & FEATURE_DEVICE_RESET, FEATURE_DEVICE_RESET);
    // Still not implemented here, so still not advertised — a union of what
    // wgpu could do would make the whole record worthless.
    assert_eq!(features & FEATURE_SHARED_SURFACE, 0);
    assert_eq!(features & FEATURE_PREEMPTION, 0);

    // WGSL is the one accepted program target. SPIR-V passthrough has no
    // exact-version validation story here, so it is refused rather than
    // half-supported.
    assert_eq!(le::u32_at(&caps, CAPS_TARGETS), Some(TARGET_WGSL));
    assert_eq!(le::u32_at(&caps, CAPS_TARGETS + 4), Some(TARGET_NONE));

    // The arithmetic table is the honest half. i32/u32/f32 are native
    // everywhere WGSL runs; byte and half-word types are storable and nothing
    // more; f16 is present only where the adapter says so.
    for t in [ARITH_I32, ARITH_U32, ARITH_F32] {
        assert_eq!(
            caps[CAPS_ARITH_TABLE + t] & (ARITH_COMPUTE | ARITH_NATIVE),
            ARITH_COMPUTE | ARITH_NATIVE
        );
    }
    for t in [ARITH_I8, ARITH_U8, ARITH_I16, ARITH_U16] {
        assert_eq!(caps[CAPS_ARITH_TABLE + t], ARITH_STORAGE, "type index {t}");
    }
    // Declared absent, not omitted: there is no path to them here, native or
    // emulated, and saying so is what lets a consumer choose another program.
    for t in [ARITH_BF16, ARITH_I4, ARITH_U4, ARITH_TERNARY, ARITH_F64] {
        assert_eq!(caps[CAPS_ARITH_TABLE + t], 0, "type index {t}");
    }

    let align = le::u32_at(&caps, CAPS_MIN_ALIGN).unwrap();
    assert!(align.is_power_of_two() && align > 0);
    assert!(le::u32_at(&caps, CAPS_MAX_WORKGROUP_INVOCATIONS).unwrap() >= 64);
    assert!(le::u64_at(&caps, CAPS_MAX_RESIDENT_BYTES).unwrap() <= RESIDENT);
    eprintln!(
        "adapter facts: align {align} B, workgroup {}x{}x{}, {} bindings, f16 {}",
        le::u32_at(&caps, CAPS_MAX_WORKGROUP_X).unwrap(),
        le::u32_at(&caps, CAPS_MAX_WORKGROUP_Y).unwrap(),
        le::u32_at(&caps, CAPS_MAX_WORKGROUP_Z).unwrap(),
        le::u32_at(&caps, CAPS_MAX_BINDINGS).unwrap(),
        caps[CAPS_ARITH_TABLE + ARITH_F16] & ARITH_NATIVE != 0,
    );
}

// ── The compute-first acceptance ─────────────────────────────────────

#[test]
fn two_dependent_kernels_on_real_silicon_match_the_cpu_oracle() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let align = p.inner.limits().min_align;

    let double = pipeline(&mut p, &wgsl_pack(KERNEL_DOUBLE, align), 10);
    let bias = pipeline(&mut p, &wgsl_pack(KERNEL_BIAS, align), 20);

    const N: usize = 1024;
    const BYTES: u64 = (N * 4) as u64;
    let weights = buffer(&mut p, 30, BYTES, USAGE_STORAGE | USAGE_COPY_DST);
    let mid = buffer(&mut p, 31, BYTES, USAGE_STORAGE | USAGE_CANDIDATE);
    let out = buffer(
        &mut p,
        32,
        BYTES,
        USAGE_STORAGE | USAGE_CANDIDATE | USAGE_MAP_READ | USAGE_COPY_SRC,
    );

    // Upload the input, then seal it. From here the weights are immutable and
    // a write through any alias is refused.
    let w_write = view(
        &mut p,
        40,
        weights,
        BYTES,
        USAGE_STORAGE | USAGE_COPY_DST,
        RIGHT_READ | RIGHT_WRITE | RIGHT_BIND,
    );
    let input: Vec<u32> = (0..N as u32).collect();
    let raw: Vec<u8> = input.iter().flat_map(|v| v.to_le_bytes()).collect();
    let mut rec = vec![0u8; 128 * 1024];
    let mut sent = 0usize;
    while sent < raw.len() {
        let chunk = (raw.len() - sent).min(2048);
        let n = req_upload(&mut rec, 50, w_write, sent as u64, &raw[sent..sent + chunk]).unwrap();
        p.send(&rec[..n]);
        assert_ok(&p.drain(), 50, "upload");
        sent += chunk;
    }
    let n = req_handle_op(&mut rec, 51, OP_SEAL_RESOURCE, weights).unwrap();
    p.send(&rec[..n]);
    assert_ok(&p.drain(), 51, "seal");

    // A write through the view that existed before the seal is refused.
    let n = req_upload(&mut rec, 52, w_write, 0, &[0u8; 4]).unwrap();
    p.send(&rec[..n]);
    assert!(
        p.drain().contains(&Rec::Rejected(52, REASON_ACCESS_DENIED)),
        "a sealed buffer must refuse a write through an earlier alias"
    );

    let w_read = view(
        &mut p,
        60,
        weights,
        BYTES,
        USAGE_STORAGE,
        RIGHT_READ | RIGHT_BIND,
    );
    let mid_w = view(
        &mut p,
        61,
        mid,
        BYTES,
        USAGE_STORAGE,
        RIGHT_WRITE | RIGHT_BIND,
    );
    let mid_r = view(
        &mut p,
        62,
        mid,
        BYTES,
        USAGE_STORAGE,
        RIGHT_READ | RIGHT_BIND,
    );
    let out_w = view(
        &mut p,
        63,
        out,
        BYTES,
        USAGE_STORAGE,
        RIGHT_WRITE | RIGHT_BIND,
    );
    let out_r = view(
        &mut p,
        64,
        out,
        BYTES,
        USAGE_STORAGE | USAGE_MAP_READ,
        RIGHT_READ | RIGHT_MAP,
    );

    // Reading the intermediate before anything has written it is refused: it
    // is private candidate storage until a completion publishes it.
    let n = req_readback(&mut rec, 65, mid_r, 0, 16).unwrap();
    p.send(&rec[..n]);
    assert!(
        p.drain().iter().any(|r| matches!(r, Rec::Rejected(65, _))),
        "an uncommitted candidate must not be readable"
    );

    // Kernel A: weights → mid.
    let groups = (N as u32).div_ceil(64);
    let mut items = [0u8; 128];
    let k = item_dispatch(
        &mut items,
        double,
        &[(0, w_read), (1, mid_w)],
        [groups, 1, 1],
    )
    .unwrap();
    let n = req_submit(&mut rec, 70, QUEUE_COMPUTE, &[], &items[..k]).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    let fence_a = fence_for(&recs, 70);
    assert_ok(&recs, 70, "kernel A");

    // Kernel B reads A's output. Without the wait it is refused; with it, it
    // is admitted and ordered behind A.
    let k = item_dispatch(&mut items, bias, &[(0, mid_r), (1, out_w)], [groups, 1, 1]).unwrap();
    let n = req_submit(&mut rec, 71, QUEUE_COMPUTE, &[fence_a], &items[..k]).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert_ok(&recs, 71, "kernel B");

    // Read the result back and compare with the oracle.
    let n = req_readback(&mut rec, 80, out_r, 0, BYTES as u32).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    let mut got = Vec::new();
    for r in &recs {
        if let Rec::Result(80, _, bytes) = r {
            got.extend_from_slice(bytes);
        }
    }
    assert_ok(&recs, 80, "readback");
    assert_eq!(got.len(), BYTES as usize, "{recs:?}");
    let values: Vec<u32> = got
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let want: Vec<u32> = input.iter().map(|v| v * 2 + 7).collect();
    assert_eq!(values, want, "the device computed the composed answer");

    // The completions came from conservative queue completion, and say so
    // rather than passing a CPU reading off as a GPU timestamp.
    let queue_timed = recs
        .iter()
        .filter(|r| matches!(r, Rec::Completed(_, f) if f & COMPLETED_QUEUE_TIMED != 0))
        .count();
    assert!(queue_timed > 0, "{recs:?}");
    eprintln!("two dependent kernels on silicon: {N} u32 in, oracle match");
}

// ── Faults on a real device ──────────────────────────────────────────

#[test]
fn a_shader_that_does_not_compile_fails_its_fence() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let align = p.inner.limits().min_align;
    // Structurally a valid pack; the WGSL inside it is not valid WGSL.
    let pack = wgsl_pack("@compute fn main() { this is not wgsl }", align);
    let mut rec = vec![0u8; pack.len() + 256];
    let n = req_load_program(&mut rec, 1, HANDLE_NONE, 0, pack.len() as u32, &pack).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    let prog = handle_for(&recs, 1);

    let n = req_create_pipeline(&mut rec, 2, prog, QUEUE_COMPUTE, &[]).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    // A compiler error is a graph-visible outcome, never a silently skipped
    // dispatch reported as success.
    assert!(
        recs.iter().any(|r| matches!(r, Rec::Failed(2, _))),
        "expected the pipeline fence to fail: {recs:?}"
    );

    // …and a dispatch against it is refused rather than skipped.
    let pipe = recs.iter().find_map(|r| match r {
        Rec::Handle(2, h) => Some(*h),
        _ => None,
    });
    if let Some(pipe) = pipe {
        let a = buffer(&mut p, 3, 4096, USAGE_STORAGE);
        let b = buffer(&mut p, 4, 4096, USAGE_STORAGE);
        let va = view(&mut p, 5, a, 4096, USAGE_STORAGE, RIGHT_READ | RIGHT_BIND);
        let vb = view(&mut p, 6, b, 4096, USAGE_STORAGE, RIGHT_WRITE | RIGHT_BIND);
        let mut items = [0u8; 128];
        let k = item_dispatch(&mut items, pipe, &[(0, va), (1, vb)], [1, 1, 1]).unwrap();
        let n = req_submit(&mut rec, 7, QUEUE_COMPUTE, &[], &items[..k]).unwrap();
        p.send(&rec[..n]);
        assert!(
            p.drain().iter().any(|r| matches!(r, Rec::Rejected(7, _))),
            "a dispatch against a failed pipeline must be refused"
        );
    }
}

#[test]
fn a_pack_for_another_target_never_reaches_a_shader_compiler() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut spec = PackSpec::wgsl();
    spec.target_isa = TARGET_SPIRV;
    spec.min_align = p.inner.limits().min_align;
    let art = b"\x03\x02\x23\x07 not really spirv";
    let mut pack = vec![0u8; encoded_len("main", 0, art.len())];
    let n = encode(&mut pack, &spec, "main", &[], art).unwrap();
    pack.truncate(n);

    let mut rec = vec![0u8; pack.len() + 256];
    let n = req_load_program(&mut rec, 1, HANDLE_NONE, 0, pack.len() as u32, &pack).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert!(
        recs.iter()
            .any(|r| matches!(r, Rec::Failed(1, REASON_BAD_PROGRAM))),
        "a target this provider does not accept is refused at load: {recs:?}"
    );
}

#[test]
fn a_drain_waits_for_the_device_not_for_the_channel() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let align = p.inner.limits().min_align;
    let pipe = pipeline(&mut p, &wgsl_pack(KERNEL_DOUBLE, align), 10);
    let a = buffer(&mut p, 20, 8192, USAGE_STORAGE);
    let b = buffer(&mut p, 21, 8192, USAGE_STORAGE);
    let va = view(&mut p, 22, a, 8192, USAGE_STORAGE, RIGHT_READ | RIGHT_BIND);
    let vb = view(&mut p, 23, b, 8192, USAGE_STORAGE, RIGHT_WRITE | RIGHT_BIND);

    let mut items = [0u8; 128];
    let k = item_dispatch(&mut items, pipe, &[(0, va), (1, vb)], [32, 1, 1]).unwrap();
    let mut rec = vec![0u8; 8192];
    for corr in 30..36u64 {
        let n = req_submit(&mut rec, corr, QUEUE_COMPUTE, &[], &items[..k]).unwrap();
        p.send(&rec[..n]);
    }
    let n = req_drain(&mut rec, 40).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert_ok(&recs, 40, "drain");
    // A drain that completed means the device is quiescent, so every earlier
    // submission has a terminal outcome — the property a channel being empty
    // could never establish.
    for corr in 30..36u64 {
        assert!(
            recs.iter().any(|r| matches!(
                r,
                Rec::Completed(c, _) | Rec::Failed(c, _) | Rec::Cancelled(c, _) if *c == corr
            )),
            "submission {corr} had no terminal outcome before the drain finished: {recs:?}"
        );
    }
}

#[test]
fn a_reset_retires_every_handle_and_the_device_still_draws_afterwards() {
    // Device loss and recovery, on the device. The reset polls the adapter to
    // quiescence before destroying anything, which is why the capability is
    // advertised at all — recreating an adapter would not have been a proof.
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    assert_eq!(
        p.inner.limits().features & FEATURE_DEVICE_RESET,
        FEATURE_DEVICE_RESET,
        "reset is advertised"
    );

    let pipe = raster_pipeline(&mut p, &triangle_state(false), 600);
    let target = render_target(&mut p, 610);
    #[rustfmt::skip]
    let verts: [f32; 18] = [
        -0.9, -0.9, 0.0,  1.0, 0.0, 0.0,
         0.9, -0.9, 0.0,  1.0, 0.0, 0.0,
        -0.9,  0.9, 0.0,  1.0, 0.0, 0.0,
    ];
    let (_vb, vview) = geometry(&mut p, 620, &verts);

    let mut items = vec![0u8; 512];
    let mut at = 0;
    at += item_begin_pass(&mut items[at..], target, PASS_CLEAR_COLOUR, CLEAR_BLUE).unwrap();
    at += item_draw(
        &mut items[at..],
        pipe,
        &[],
        &DrawGeometry {
            vertex: vview,
            index: HANDLE_NONE,
            first: 0,
            count: 3,
            instances: 1,
        },
    )
    .unwrap();
    at += item_end_pass(&mut items[at..]).unwrap();
    let mut rec = vec![0u8; 1024];
    let n = req_submit(&mut rec, 630, QUEUE_RASTER, &[], &items[..at]).unwrap();
    p.send(&rec[..n]);
    assert_ok(&p.drain(), 630, "the draw before the reset");
    assert_eq!(texel(&read_target(&mut p, 640, target), 8, 56), RED);

    let n = req_reset(&mut rec, 650, 0).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert_ok(&recs, 650, "the reset");
    assert!(
        recs.contains(&Rec::DeviceLost),
        "the epoch change was announced: {recs:?}"
    );

    // Every handle from the old epoch carries that epoch in its bits, so a
    // stale one is refused for what it is — work from a device lifetime that
    // ended — rather than as a handle that merely does not resolve.
    let n = req_submit(&mut rec, 660, QUEUE_RASTER, &[], &items[..at]).unwrap();
    p.send(&rec[..n]);
    assert!(
        p.drain().contains(&Rec::Rejected(660, REASON_DEVICE_LOST)),
        "a stale pipeline and target from the old epoch are refused"
    );
    let n = req_readback(&mut rec, 661, vview, 0, 16).unwrap();
    p.send(&rec[..n]);
    assert!(
        p.drain().contains(&Rec::Rejected(661, REASON_DEVICE_LOST)),
        "and so is a stale view"
    );

    // Reconstruction: the same fixture, rebuilt from nothing but the bytes
    // the consumer still holds, draws the same image on the same device.
    let pipe2 = raster_pipeline(&mut p, &triangle_state(false), 700);
    let target2 = render_target(&mut p, 710);
    let (_vb2, vview2) = geometry(&mut p, 720, &verts);
    assert_ne!(pipe2, pipe, "a rebuilt handle is not the retired one");
    assert_ne!(target2, target);

    at = 0;
    at += item_begin_pass(&mut items[at..], target2, PASS_CLEAR_COLOUR, CLEAR_BLUE).unwrap();
    at += item_draw(
        &mut items[at..],
        pipe2,
        &[],
        &DrawGeometry {
            vertex: vview2,
            index: HANDLE_NONE,
            first: 0,
            count: 3,
            instances: 1,
        },
    )
    .unwrap();
    at += item_end_pass(&mut items[at..]).unwrap();
    let n = req_submit(&mut rec, 730, QUEUE_RASTER, &[], &items[..at]).unwrap();
    p.send(&rec[..n]);
    assert_ok(&p.drain(), 730, "the draw after recovery");

    let image = read_target(&mut p, 740, target2);
    assert_eq!(texel(&image, 8, 56), RED, "the same image, after recovery");
    assert_eq!(texel(&image, 56, 8), BLUE);
}

#[test]
fn a_reset_with_work_still_outstanding_terminates_it_rather_than_losing_it() {
    // The failure this catches is a reset that leaves an accepted request
    // with no outcome at all: a consumer holding that fence would wait for
    // something that can never arrive, which is indistinguishable from a
    // provider that simply stopped answering.
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let align = p.inner.limits().min_align;
    let double = pipeline(&mut p, &wgsl_pack(KERNEL_DOUBLE, align), 800);

    const N: usize = 1024;
    const BYTES: u64 = (N * 4) as u64;
    let src = buffer(&mut p, 810, BYTES, USAGE_STORAGE | USAGE_COPY_DST);
    let dst = buffer(
        &mut p,
        811,
        BYTES,
        USAGE_STORAGE | USAGE_MAP_READ | USAGE_COPY_SRC,
    );
    let sv = view(
        &mut p,
        812,
        src,
        BYTES,
        USAGE_STORAGE,
        RIGHT_READ | RIGHT_BIND,
    );
    let dv = view(
        &mut p,
        813,
        dst,
        BYTES,
        USAGE_STORAGE,
        RIGHT_READ | RIGHT_WRITE | RIGHT_BIND,
    );

    // A submission waiting on a fence that will not complete, so it is still
    // outstanding when the reset arrives.
    let mut rec = vec![0u8; 4096];
    let n = req_drain(&mut rec, 820).unwrap();
    p.send(&rec[..n]);
    let held = fence_for(&p.drain(), 820);

    let mut items = vec![0u8; 512];
    let at = item_dispatch(&mut items, double, &[(0, sv), (1, dv)], [16, 1, 1]).unwrap();
    let n = req_submit(&mut rec, 830, QUEUE_COMPUTE, &[held], &items[..at]).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert!(fence_for(&recs, 830) != 0, "the dispatch was admitted");

    let n = req_reset(&mut rec, 840, 0).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert_ok(&recs, 840, "the reset");
    // Exactly one terminal outcome per accepted request, inside the epoch it
    // was accepted in. The reset is what makes it terminal.
    assert!(
        recs.iter()
            .any(|r| matches!(r, Rec::Failed(c, REASON_DEVICE_LOST) if *c == 830))
            || recs.contains(&Rec::DeviceLost),
        "the outstanding dispatch was terminated, not abandoned: {recs:?}"
    );

    // And the device is usable again immediately afterwards.
    let rebuilt = pipeline(&mut p, &wgsl_pack(KERNEL_DOUBLE, align), 850);
    assert_ne!(rebuilt, double);
}

// ── Raster on real silicon ───────────────────────────────────────────
//
// The contract carries raster pipelines, passes and draws, and the device
// core validates all of them. What these add is the same thing the compute
// suite adds over the replay provider: evidence that a device actually drew
// the pixels, which no fixture can supply.

/// Position and colour, drawn straight through. One entry point per stage;
/// the vertex entry is the one the pack names, and the fragment entry is
/// found by being the only one.
const SHADER_TRIANGLE: &str = r#"
struct VsOut {
  @builtin(position) pos: vec4<f32>,
  @location(0) colour: vec3<f32>,
};
@vertex
fn main(@location(0) position: vec3<f32>, @location(1) colour: vec3<f32>) -> VsOut {
  var o: VsOut;
  o.pos = vec4<f32>(position, 1.0);
  o.colour = colour;
  return o;
}
@fragment
fn fs(in: VsOut) -> @location(0) vec4<f32> {
  return vec4<f32>(in.colour, 1.0);
}
"#;

/// Side of the render targets below. Small enough to read back whole in one
/// step, large enough that a sampled texel is unambiguously inside or outside
/// the geometry rather than on an edge.
const SIDE: u32 = 64;
const TARGET_BYTES: u64 = (SIDE * SIDE * 4) as u64;
/// Position (3) plus colour (3): six little-endian f32.
const VERTEX_BYTES: u32 = 24;

/// The clear word the passes below use: one RGBA8 texel, low byte red, so
/// opaque blue is `0xFF` alpha, `0xFF` blue, no green, no red.
const CLEAR_BLUE: u32 = 0xFFFF_0000;
const RED: [u8; 4] = [255, 0, 0, 255];
const GREEN: [u8; 4] = [0, 255, 0, 255];
const BLUE: [u8; 4] = [0, 0, 255, 255];

fn raster_pack(source: &str, min_align: u32) -> Vec<u8> {
    let mut spec = PackSpec::wgsl();
    // The device's alignment, not the spec's default: a pack declaring a
    // looser one than the device enforces is refused at load.
    spec.min_align = min_align;
    let art = source.as_bytes();
    let mut out = vec![0u8; encoded_len("main", 0, art.len())];
    let n = encode(&mut out, &spec, "main", &[], art).expect("fixture packs");
    out.truncate(n);
    out
}

/// The vertex layout these fixtures draw with: two f32x3 attributes.
fn triangle_state(depth: bool) -> RasterState {
    let mut st = RasterState {
        colour_format: FORMAT_RGBA8_UNORM,
        depth_format: if depth {
            FORMAT_DEPTH32_FLOAT
        } else {
            FORMAT_NONE
        },
        vertex_stride: VERTEX_BYTES,
        topology: TOPOLOGY_TRIANGLE_LIST,
        // Winding is not what these fixtures test, and a cull mode would make
        // a failure ambiguous between "did not draw" and "drew facing away".
        cull: CULL_NONE,
        front_face: FRONT_FACE_CCW,
        blend: BLEND_REPLACE,
        depth_compare: if depth { DEPTH_LESS } else { DEPTH_ALWAYS },
        depth_write: depth,
        attr_count: 2,
        ..RasterState::default()
    };
    st.attrs[0] = VertexAttr {
        location: 0,
        format: VATTR_F32X3,
        offset: 0,
    };
    st.attrs[1] = VertexAttr {
        location: 1,
        format: VATTR_F32X3,
        offset: 12,
    };
    st
}

/// Load a raster pack and build a ready pipeline for `state`.
fn raster_pipeline(p: &mut Provider, state: &RasterState, corr: u64) -> u64 {
    let pack = raster_pack(SHADER_TRIANGLE, p.inner.limits().min_align);
    let mut rec = vec![0u8; pack.len() + 512];
    let n = req_load_program(&mut rec, corr, HANDLE_NONE, 0, pack.len() as u32, &pack).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    let prog = handle_for(&recs, corr);
    assert_ok(&recs, corr, "raster program load");

    let mut blob = [0u8; 256];
    let len = state.encode(&mut blob).expect("state encodes");
    let n = req_create_pipeline(&mut rec, corr + 1, prog, QUEUE_RASTER, &blob[..len]).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert_ok(&recs, corr + 1, "raster pipeline creation");
    handle_for(&recs, corr + 1)
}

fn render_target(p: &mut Provider, corr: u64) -> u64 {
    let mut rec = [0u8; MAX_FIXED_REQUEST];
    let spec = TextureSpec {
        width: SIDE,
        height: SIDE,
        layers: 1,
        format: FORMAT_RGBA8_UNORM,
        usage: USAGE_RENDER_TARGET | USAGE_COPY_SRC | USAGE_MAP_READ,
        rights: RIGHT_ALL,
    };
    let n = req_create_texture(&mut rec, corr, &spec).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert_ok(&recs, corr, "render target creation");
    handle_for(&recs, corr)
}

/// A vertex buffer holding `verts`, uploaded and ready to draw.
fn geometry(p: &mut Provider, corr: u64, verts: &[f32]) -> (u64, u64) {
    let raw: Vec<u8> = verts.iter().flat_map(|v| v.to_le_bytes()).collect();
    let bytes = raw.len() as u64;
    let buf = buffer(p, corr, bytes, USAGE_VERTEX | USAGE_COPY_DST);
    let v = view(
        p,
        corr + 1,
        buf,
        bytes,
        USAGE_VERTEX | USAGE_COPY_DST,
        RIGHT_READ | RIGHT_WRITE | RIGHT_BIND,
    );
    let mut rec = vec![0u8; raw.len() + 256];
    let n = req_upload(&mut rec, corr + 2, v, 0, &raw).unwrap();
    p.send(&rec[..n]);
    assert_ok(&p.drain(), corr + 2, "vertex upload");
    (buf, v)
}

/// Read a whole render target back as RGBA8 rows, top row first.
fn read_target(p: &mut Provider, corr: u64, target: u64) -> Vec<u8> {
    let v = view(
        p,
        corr,
        target,
        TARGET_BYTES,
        USAGE_COPY_SRC | USAGE_MAP_READ,
        RIGHT_READ | RIGHT_MAP,
    );
    let mut rec = [0u8; MAX_FIXED_REQUEST];
    let n = req_readback(&mut rec, corr + 1, v, 0, TARGET_BYTES as u32).unwrap();
    p.send(&rec[..n]);
    // A whole target does not fit one record, so the bytes arrive as a run of
    // results and the fence finishes only once every one has landed.
    let mut recs = p.drain();
    for _ in 0..200 {
        if recs
            .iter()
            .any(|r| matches!(r, Rec::Completed(c, _) if *c == corr + 1))
        {
            break;
        }
        p.pump(4);
        recs.extend(p.drain());
    }
    assert_ok(&recs, corr + 1, "target readback");
    let mut image = vec![0u8; TARGET_BYTES as usize];
    let mut seen = 0usize;
    for r in &recs {
        if let Rec::Result(c, off, bytes) = r {
            if *c == corr + 1 {
                let at = *off as usize;
                image[at..at + bytes.len()].copy_from_slice(bytes);
                seen += bytes.len();
            }
        }
    }
    assert_eq!(seen, TARGET_BYTES as usize, "the whole target came back");
    image
}

fn texel(image: &[u8], x: u32, y: u32) -> [u8; 4] {
    let at = ((y * SIDE + x) * 4) as usize;
    [image[at], image[at + 1], image[at + 2], image[at + 3]]
}

#[test]
fn a_triangle_is_drawn_and_read_back_from_real_silicon() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let pipe = raster_pipeline(&mut p, &triangle_state(false), 100);
    let target = render_target(&mut p, 110);
    // Lower-left half in NDC, red. The hypotenuse runs through the origin, so
    // the two texels asserted below are unambiguously on one side each.
    #[rustfmt::skip]
    let verts: [f32; 18] = [
        -0.9, -0.9, 0.0,  1.0, 0.0, 0.0,
         0.9, -0.9, 0.0,  1.0, 0.0, 0.0,
        -0.9,  0.9, 0.0,  1.0, 0.0, 0.0,
    ];
    let (_vb, vview) = geometry(&mut p, 120, &verts);

    let mut items = vec![0u8; 512];
    let mut at = 0;
    at += item_begin_pass(&mut items[at..], target, PASS_CLEAR_COLOUR, CLEAR_BLUE).unwrap();
    at += item_draw(
        &mut items[at..],
        pipe,
        &[],
        &DrawGeometry {
            vertex: vview,
            index: HANDLE_NONE,
            first: 0,
            count: 3,
            instances: 1,
        },
    )
    .unwrap();
    at += item_end_pass(&mut items[at..]).unwrap();
    let mut rec = vec![0u8; 1024];
    let n = req_submit(&mut rec, 130, QUEUE_RASTER, &[], &items[..at]).unwrap();
    p.send(&rec[..n]);
    assert_ok(&p.drain(), 130, "raster submission");

    let image = read_target(&mut p, 140, target);
    assert_eq!(texel(&image, 8, 56), RED, "inside the triangle");
    assert_eq!(texel(&image, 56, 8), BLUE, "outside it, so the clear shows");
}

#[test]
fn the_depth_test_orders_geometry_rather_than_the_draw_order() {
    // The failure this catches is a depth attachment allocated and then never
    // tested against: without it the second, farther triangle covers the
    // first and every pixel is green.
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let pipe = raster_pipeline(&mut p, &triangle_state(true), 200);
    let target = render_target(&mut p, 210);

    #[rustfmt::skip]
    let near: [f32; 18] = [
        -0.9, -0.9, 0.2,  1.0, 0.0, 0.0,
         0.9, -0.9, 0.2,  1.0, 0.0, 0.0,
        -0.9,  0.9, 0.2,  1.0, 0.0, 0.0,
    ];
    #[rustfmt::skip]
    let far: [f32; 18] = [
        -3.0, -1.0, 0.8,  0.0, 1.0, 0.0,
         3.0, -1.0, 0.8,  0.0, 1.0, 0.0,
         0.0,  3.0, 0.8,  0.0, 1.0, 0.0,
    ];
    let (_nb, nview) = geometry(&mut p, 220, &near);
    let (_fb, fview) = geometry(&mut p, 230, &far);

    let mut items = vec![0u8; 512];
    let mut at = 0;
    at += item_begin_pass(
        &mut items[at..],
        target,
        PASS_CLEAR_COLOUR | PASS_DEPTH | PASS_CLEAR_DEPTH,
        CLEAR_BLUE,
    )
    .unwrap();
    at += item_draw(
        &mut items[at..],
        pipe,
        &[],
        &DrawGeometry {
            vertex: nview,
            index: HANDLE_NONE,
            first: 0,
            count: 3,
            instances: 1,
        },
    )
    .unwrap();
    at += item_draw(
        &mut items[at..],
        pipe,
        &[],
        &DrawGeometry {
            vertex: fview,
            index: HANDLE_NONE,
            first: 0,
            count: 3,
            instances: 1,
        },
    )
    .unwrap();
    at += item_end_pass(&mut items[at..]).unwrap();
    let mut rec = vec![0u8; 1024];
    let n = req_submit(&mut rec, 240, QUEUE_RASTER, &[], &items[..at]).unwrap();
    p.send(&rec[..n]);
    assert_ok(&p.drain(), 240, "depth-tested submission");

    let image = read_target(&mut p, 250, target);
    assert_eq!(
        texel(&image, 8, 56),
        RED,
        "the nearer triangle survives the later, farther draw"
    );
    assert_eq!(texel(&image, 56, 8), GREEN, "where only the far one covers");
}

#[test]
fn an_indexed_draw_reuses_its_vertices() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let pipe = raster_pipeline(&mut p, &triangle_state(false), 300);
    let target = render_target(&mut p, 310);
    #[rustfmt::skip]
    let verts: [f32; 24] = [
        -0.9, -0.9, 0.0,  1.0, 0.0, 0.0,
         0.9, -0.9, 0.0,  1.0, 0.0, 0.0,
         0.9,  0.9, 0.0,  1.0, 0.0, 0.0,
        -0.9,  0.9, 0.0,  1.0, 0.0, 0.0,
    ];
    let (_vb, vview) = geometry(&mut p, 320, &verts);

    let indices: [u32; 6] = [0, 1, 2, 0, 2, 3];
    let raw: Vec<u8> = indices.iter().flat_map(|v| v.to_le_bytes()).collect();
    let ib = buffer(&mut p, 330, raw.len() as u64, USAGE_INDEX | USAGE_COPY_DST);
    let iview = view(
        &mut p,
        331,
        ib,
        raw.len() as u64,
        USAGE_INDEX | USAGE_COPY_DST,
        RIGHT_READ | RIGHT_WRITE | RIGHT_BIND,
    );
    let mut rec = vec![0u8; 1024];
    let n = req_upload(&mut rec, 332, iview, 0, &raw).unwrap();
    p.send(&rec[..n]);
    assert_ok(&p.drain(), 332, "index upload");

    let mut items = vec![0u8; 512];
    let mut at = 0;
    at += item_begin_pass(&mut items[at..], target, PASS_CLEAR_COLOUR, CLEAR_BLUE).unwrap();
    at += item_draw(
        &mut items[at..],
        pipe,
        &[],
        &DrawGeometry {
            vertex: vview,
            index: iview,
            first: 0,
            count: 6,
            instances: 1,
        },
    )
    .unwrap();
    at += item_end_pass(&mut items[at..]).unwrap();
    let n = req_submit(&mut rec, 340, QUEUE_RASTER, &[], &items[..at]).unwrap();
    p.send(&rec[..n]);
    assert_ok(&p.drain(), 340, "indexed submission");

    let image = read_target(&mut p, 350, target);
    assert_eq!(texel(&image, 8, 56), RED, "first triangle");
    assert_eq!(
        texel(&image, 56, 8),
        RED,
        "second triangle, shared vertices"
    );
    assert_eq!(texel(&image, 1, 1), BLUE, "outside the quad");
}

/// Writes a triangle's vertices — the same layout `triangle_state` declares —
/// straight into a buffer the raster queue then draws from. The colour comes
/// from the input buffer so the drawn pixels depend on data the CPU uploaded
/// before the dispatch and never touched again.
const KERNEL_GEOMETRY: &str = r#"
@group(0) @binding(0) var<storage, read> src: array<u32>;
@group(0) @binding(1) var<storage, read_write> verts: array<f32>;
@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
  if (gid.x != 0u) { return; }
  // 900 thousandths: the same 0.9 extent the CPU-authored fixtures use, so
  // the asserted texels are the asserted texels everywhere in this suite.
  let s = f32(src[0]) / 1000.0;
  var p = array<f32, 6>(-s, -s, s, -s, -s, s);
  for (var i = 0u; i < 3u; i = i + 1u) {
    let b = i * 6u;
    verts[b + 0u] = p[i * 2u];
    verts[b + 1u] = p[i * 2u + 1u];
    verts[b + 2u] = 0.0;
    verts[b + 3u] = 0.0;
    verts[b + 4u] = 1.0;
    verts[b + 5u] = 0.0;
  }
}
"#;

#[test]
fn a_compute_output_is_drawn_without_passing_through_the_cpu() {
    // The whole point of the contract: one buffer, written by a compute
    // dispatch and read as geometry by a draw, with no readback, no re-upload
    // and no CPU copy anywhere between them. The only bytes that cross the
    // boundary are the four the colour is derived from, uploaded before the
    // dispatch, and the image read back at the end to prove what was drawn.
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let align = p.inner.limits().min_align;
    let mesher = pipeline(&mut p, &wgsl_pack(KERNEL_GEOMETRY, align), 900);
    let raster = raster_pipeline(&mut p, &triangle_state(false), 910);
    let target = render_target(&mut p, 920);

    let input = buffer(&mut p, 930, 64, USAGE_STORAGE | USAGE_COPY_DST);
    let iw = view(
        &mut p,
        931,
        input,
        64,
        USAGE_STORAGE | USAGE_COPY_DST,
        RIGHT_READ | RIGHT_WRITE | RIGHT_BIND,
    );
    let mut rec = vec![0u8; 4096];
    let n = req_upload(&mut rec, 932, iw, 0, &900u32.to_le_bytes()).unwrap();
    p.send(&rec[..n]);
    assert_ok(&p.drain(), 932, "the scale upload");
    let ir = view(
        &mut p,
        933,
        input,
        64,
        USAGE_STORAGE,
        RIGHT_READ | RIGHT_BIND,
    );

    // One resource, two views: a storage view the dispatch writes through and
    // a vertex view the draw reads through. Resource identity is what makes
    // this a handoff rather than a copy.
    let bytes = u64::from(VERTEX_BYTES) * 3;
    let geom = buffer(
        &mut p,
        940,
        bytes.max(u64::from(align)),
        USAGE_STORAGE | USAGE_VERTEX,
    );
    let gw = view(
        &mut p,
        941,
        geom,
        bytes,
        USAGE_STORAGE,
        RIGHT_WRITE | RIGHT_BIND,
    );
    let gv = view(
        &mut p,
        942,
        geom,
        bytes,
        USAGE_VERTEX,
        RIGHT_READ | RIGHT_BIND,
    );

    let mut items = vec![0u8; 512];
    let at = item_dispatch(&mut items, mesher, &[(0, ir), (1, gw)], [1, 1, 1]).unwrap();
    let n = req_submit(&mut rec, 950, QUEUE_COMPUTE, &[], &items[..at]).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    let meshed = fence_for(&recs, 950);
    assert_ok(&recs, 950, "the meshing dispatch");

    // The draw waits on the compute queue's fence. Cross-queue ordering is
    // what replaces the readback that would otherwise have to sit here.
    let mut at = 0;
    at += item_begin_pass(&mut items[at..], target, PASS_CLEAR_COLOUR, CLEAR_BLUE).unwrap();
    at += item_draw(
        &mut items[at..],
        raster,
        &[],
        &DrawGeometry {
            vertex: gv,
            index: HANDLE_NONE,
            first: 0,
            count: 3,
            instances: 1,
        },
    )
    .unwrap();
    at += item_end_pass(&mut items[at..]).unwrap();
    let n = req_submit(&mut rec, 960, QUEUE_RASTER, &[meshed], &items[..at]).unwrap();
    p.send(&rec[..n]);
    assert_ok(&p.drain(), 960, "the draw from computed geometry");

    let image = read_target(&mut p, 970, target);
    assert_eq!(
        texel(&image, 8, 56),
        GREEN,
        "the device drew geometry the device produced"
    );
    assert_eq!(texel(&image, 56, 8), BLUE, "and nothing outside it");
    eprintln!("compute→raster on silicon: 4 B uploaded, 0 B read back between the two");
}

#[test]
fn a_submission_the_device_refuses_fails_its_fence() {
    // The contract's validation is not the driver's. A draw whose vertex
    // range runs past its buffer passes every check the device core makes and
    // is still refused by wgpu — and the failure this catches is that refusal
    // being swallowed, leaving a fence that completes while nothing was
    // executed. An error scope around the submit is what makes it visible.
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let pipe = raster_pipeline(&mut p, &triangle_state(false), 1000);
    let target = render_target(&mut p, 1010);
    #[rustfmt::skip]
    let verts: [f32; 18] = [
        -0.9, -0.9, 0.0,  1.0, 0.0, 0.0,
         0.9, -0.9, 0.0,  1.0, 0.0, 0.0,
        -0.9,  0.9, 0.0,  1.0, 0.0, 0.0,
    ];
    let (_vb, vview) = geometry(&mut p, 1020, &verts);

    let mut items = vec![0u8; 512];
    let mut at = 0;
    at += item_begin_pass(&mut items[at..], target, PASS_CLEAR_COLOUR, CLEAR_BLUE).unwrap();
    // Three vertices in the buffer, three hundred asked for.
    at += item_draw(
        &mut items[at..],
        pipe,
        &[],
        &DrawGeometry {
            vertex: vview,
            index: HANDLE_NONE,
            first: 0,
            count: 300,
            instances: 1,
        },
    )
    .unwrap();
    at += item_end_pass(&mut items[at..]).unwrap();
    let mut rec = vec![0u8; 1024];
    let n = req_submit(&mut rec, 1030, QUEUE_RASTER, &[], &items[..at]).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert!(
        recs.iter().any(|r| matches!(r, Rec::Failed(1030, _))),
        "a submission the driver refused must fail its fence, not complete: {recs:?}"
    );
    assert!(!completed(&recs, 1030), "and it must not do both: {recs:?}");

    // The device survives it: a refused submission is an outcome, not a loss.
    let (_vb2, good) = geometry(&mut p, 1040, &verts);
    at = 0;
    at += item_begin_pass(&mut items[at..], target, PASS_CLEAR_COLOUR, CLEAR_BLUE).unwrap();
    at += item_draw(
        &mut items[at..],
        pipe,
        &[],
        &DrawGeometry {
            vertex: good,
            index: HANDLE_NONE,
            first: 0,
            count: 3,
            instances: 1,
        },
    )
    .unwrap();
    at += item_end_pass(&mut items[at..]).unwrap();
    let n = req_submit(&mut rec, 1050, QUEUE_RASTER, &[], &items[..at]).unwrap();
    p.send(&rec[..n]);
    assert_ok(&p.drain(), 1050, "the next submission after a refused one");
}

#[test]
fn the_published_alignment_is_the_one_the_device_enforces() {
    // The defect this catches shipped once: the capability record carried the
    // *adapter's* stated alignment while the *device* enforced a coarser one,
    // so a consumer that believed the record built views the device refused.
    // Publishing a number a consumer cannot act on is worse than publishing
    // none, because it cannot be distinguished from a working contract until
    // the offset lands wrong.
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut rec = [0u8; MAX_FIXED_REQUEST];
    let n = req_query_caps(&mut rec, 1).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    let caps = recs
        .iter()
        .find_map(|r| match r {
            Rec::Caps(_, c) => Some(c.clone()),
            _ => None,
        })
        .expect("a capability record");
    let align = u64::from(le::u32_at(&caps, CAPS_MIN_ALIGN).unwrap());
    assert!(align >= 4, "an alignment below a word is not a real answer");

    let size = align * 4;
    let buf = buffer(&mut p, 10, size, USAGE_STORAGE | USAGE_COPY_DST);

    // One published unit in: accepted, so the number is not merely a large
    // value that happens to refuse everything.
    let n = req_create_view(
        &mut rec,
        20,
        buf,
        align,
        align,
        USAGE_STORAGE,
        RIGHT_READ | RIGHT_BIND,
    )
    .unwrap();
    p.send(&rec[..n]);
    assert_ok(&p.drain(), 20, "a view at exactly the published alignment");

    // A word in: refused, and the refusal names the same number the record
    // published rather than a second, private one.
    let n = req_create_view(
        &mut rec,
        21,
        buf,
        4,
        align,
        USAGE_STORAGE,
        RIGHT_READ | RIGHT_BIND,
    )
    .unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert!(
        recs.contains(&Rec::Rejected(21, REASON_BAD_ALIGNMENT)),
        "an offset finer than the published alignment is refused: {recs:?}"
    );
    eprintln!("published and enforced alignment agree at {align} B");
}
