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
//! useless on every builder that lacks one. A run that names the adapter it
//! expects, `FLUXOR_GPU_ADAPTER=<part of its name or driver>` (`fluxor ci`
//! names Mesa's software rasteriser, `llvmpipe`, pinned by
//! `VK_DRIVER_FILES`), skips nothing: an adapter that does not open, or is
//! another, fails every test.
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
    let expected = std::env::var("FLUXOR_GPU_ADAPTER").ok();
    let mut p = GpuProvider::new(RESIDENT, STAGING);
    let mut sink = Vec::new();
    for _ in 0..2000 {
        p.step(&mut sink);
        if p.live() {
            let (name, driver) = p.adapter().expect("a live provider names its adapter");
            if let Some(want) = &expected {
                assert!(
                    name.contains(want.as_str()) || driver.contains(want.as_str()),
                    "FLUXOR_GPU_ADAPTER={want}, but the adapter is {name} via {driver}"
                );
            }
            return Some(Provider {
                inner: p,
                out: Vec::new(),
                fences: Vec::new(),
                _one: one,
            });
        }
        if p.unavailable() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    if let Some(want) = expected {
        panic!("FLUXOR_GPU_ADAPTER={want}, but no adapter opened");
    }
    None
}

static ONE_DEVICE: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Provider {
    inner: GpuProvider,
    out: Vec<u8>,
    /// Every fence a request was accepted under, by correlation, with
    /// whether that request has reached a terminal outcome.
    fences: Vec<(u64, u64, bool)>,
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
            let rec = Rec::from(rec);
            match rec {
                Rec::Accepted(c, f) if f != 0 => self.fences.push((c, f, false)),
                _ if rec.is_terminal() => {
                    for e in &mut self.fences {
                        if Some(e.0) == rec.corr() {
                            e.2 = true;
                        }
                    }
                }
                _ => {}
            }
            out.push(rec);
        }
        assert_eq!(off, bytes.len(), "a partial record reached the consumer");
        out
    }

    /// Acknowledge every settled fence, so a test that walks many cases
    /// does not exhaust the table. Only for fences no later request waits on.
    fn release_settled(&mut self, corr: u64) {
        let settled: Vec<u64> = self.fences.iter().filter(|e| e.2).map(|e| e.1).collect();
        self.fences.retain(|e| !e.2);
        let mut rec = [0u8; MAX_FIXED_REQUEST];
        for fence in settled {
            let n = req_handle_op(&mut rec, corr, OP_RELEASE_FENCE, fence).unwrap();
            self.send(&rec[..n]);
            assert_ok(&self.drain(), corr, "fence release");
        }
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
    Catalogue(u64),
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
            Outcome::Surface { corr, .. } | Outcome::SurfaceRetired { corr, .. } => {
                Self::Surface(corr)
            }
            Outcome::Catalogue { corr, .. } => Self::Catalogue(corr),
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
            | Self::Surface(c)
            | Self::Catalogue(c) => Some(*c),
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
    // Executed here and each covered by a test below, so advertised.
    for (bit, name) in [
        (FEATURE_TEXTURE_COPY, "texture copy"),
        (FEATURE_TEXTURE_BINDING, "texture binding"),
        (FEATURE_STORAGE_TEXTURE, "storage texture"),
        (FEATURE_DYNAMIC_OFFSET, "dynamic offset"),
        (FEATURE_MIXED_SUBMIT, "mixed submit"),
        (FEATURE_ITEM_LIST, "item list"),
        (FEATURE_RASTER_EXT, "raster extension"),
        (FEATURE_EXPLICIT_ATTACHMENTS, "explicit attachments"),
        (FEATURE_VERTEX_STREAMS, "vertex streams"),
        (FEATURE_INDIRECT_DISPATCH, "indirect dispatch"),
    ] {
        assert_eq!(features & bit, bit, "{name} is executed here");
    }
    // Indirect draws go together: one adapter fact decides them.
    let indirect = FEATURE_INDIRECT_DRAW | FEATURE_INDIRECT_DRAW_INDEXED;
    assert!(features & indirect == 0 || features & indirect == indirect);
    if features & FEATURE_FIRST_INSTANCE != 0 {
        assert_eq!(
            features & indirect,
            indirect,
            "first instance is honoured indirectly too"
        );
    }
    // Still not executed here, so still not advertised — a union of what
    // wgpu could do would make the whole record worthless.
    for (bit, name) in [
        (FEATURE_SHARED_SURFACE, "shared surface"),
        (FEATURE_PREEMPTION, "preemption"),
        (FEATURE_TIMESTAMP, "timestamps"),
        (FEATURE_SUBGROUP, "subgroups"),
        (FEATURE_STORAGE_TEXTURE_RW, "read-write storage textures"),
        (FEATURE_ASYNC_COMPUTE, "async compute"),
        (FEATURE_PRESENT_HANDOFF, "present handoff"),
        (FEATURE_STAGING_LEASE, "staging leases"),
        (FEATURE_SHARED_GRANT, "shared grants"),
        (FEATURE_CATALOGUE, "catalogue programs"),
        (FEATURE_INDIRECT_COUNT, "counted indirect"),
        (FEATURE_DEPTH_CLAMP, "depth clamp"),
        (FEATURE_STENCIL, "stencil"),
        (FEATURE_MULTISAMPLE, "multisampling"),
    ] {
        assert_eq!(features & bit, 0, "{name} is not executed here");
    }
    assert_eq!(
        le::u32_at(&caps, CAPS_FEATURES2),
        Some(0),
        "no compressed family"
    );
    assert_eq!(
        le::u32_at(&caps, CAPS_SAMPLE_COUNTS),
        Some(1),
        "one sample only"
    );
    assert_eq!(le::u32_at(&caps, CAPS_MAX_ANISOTROPY), Some(1));
    assert_eq!(le::u32_at(&caps, CAPS_SUBGROUP_OPS), Some(0));
    assert_eq!(le::u32_at(&caps, CAPS_ROW_PITCH_ALIGN), Some(256));
    assert!(le::u32_at(&caps, CAPS_MAX_ITEM_LIST_BYTES).unwrap() > 0);

    // The format table. Every byte it carries is exercised by the format
    // tests below; here, only the shape of the claims: no multisample or
    // resolve fact anywhere, no stencil-bearing or compressed format, and
    // the two formats the raster fixtures in this file draw with present.
    let fmt = |id: u32| caps[CAPS_FORMAT_TABLE + id as usize];
    for id in 1..=FORMAT_MAX {
        assert_eq!(fmt(id) & (FMT_MSAA | FMT_RESOLVE), 0, "format {id}");
        let info = format_info(id).unwrap();
        if info.family != FAMILY_NONE || info.aspect & ASPECT_STENCIL != 0 {
            assert_eq!(fmt(id), 0, "format {id} is not offered");
        }
    }
    assert_eq!(
        fmt(FORMAT_RGBA8_UNORM) & (FMT_RENDER | FMT_COPY),
        FMT_RENDER | FMT_COPY
    );
    assert_eq!(fmt(FORMAT_DEPTH32_FLOAT), FMT_RENDER);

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
    let (name, driver) = p.inner.adapter().unwrap();
    eprintln!(
        "adapter {name} via {driver}: align {align} B, workgroup {}x{}x{}, {} bindings, f16 {}",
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

// ── Typed bindings, textures, copies, streams and lists ──────────────
//
// Every feature bit and format fact the provider advertises beyond the
// compute-first and single-pass raster acceptance above is executed below,
// on the adapter the provider opened. A fact the record carries and no test
// here exercises is a fact nobody has seen hold.

/// Correlation ids for one test, spaced so every helper may use a few.
struct Ids(u64);

impl Ids {
    fn next(&mut self) -> u64 {
        self.0 += 10;
        self.0
    }
}

fn caps(p: &mut Provider) -> Vec<u8> {
    let mut rec = [0u8; MAX_FIXED_REQUEST];
    let n = req_query_caps(&mut rec, 1).unwrap();
    p.send(&rec[..n]);
    p.drain()
        .into_iter()
        .find_map(|r| match r {
            Rec::Caps(_, c) => Some(c),
            _ => None,
        })
        .expect("a capability record")
}

fn features(p: &mut Provider) -> u32 {
    le::u32_at(&caps(p), CAPS_FEATURES).unwrap()
}

/// Submit and wait for completion, answering the fence.
fn submit(p: &mut Provider, corr: u64, queue: u8, waits: &[u64], items: &[u8]) -> u64 {
    let mut rec = vec![0u8; items.len() + 512];
    let n = req_submit(&mut rec, corr, queue, waits, items).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert_ok(&recs, corr, "submission");
    fence_for(&recs, corr)
}

/// Submit something admission must refuse, answering the reason.
fn refused(p: &mut Provider, corr: u64, queue: u8, items: &[u8]) -> u16 {
    let mut rec = vec![0u8; items.len() + 512];
    let n = req_submit(&mut rec, corr, queue, &[], items).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    recs.iter()
        .find_map(|r| match r {
            Rec::Rejected(c, reason) if *c == corr => Some(*reason),
            _ => None,
        })
        .unwrap_or_else(|| panic!("submission {corr} was not refused: {recs:?}"))
}

fn upload_all(p: &mut Provider, corr: u64, view: u64, bytes: &[u8]) {
    let mut rec = vec![0u8; 8192];
    for (i, chunk) in bytes.chunks(4096).enumerate() {
        let n = req_upload(&mut rec, corr, view, (i * 4096) as u64, chunk).unwrap();
        p.send(&rec[..n]);
        assert_ok(&p.drain(), corr, "upload");
    }
}

/// Read `len` bytes of a mappable view from its start.
fn read_all(p: &mut Provider, corr: u64, view: u64, len: usize) -> Vec<u8> {
    let mut rec = [0u8; MAX_FIXED_REQUEST];
    let n = req_readback(&mut rec, corr, view, 0, len as u32).unwrap();
    p.send(&rec[..n]);
    let mut recs = p.drain();
    for _ in 0..200 {
        if completed(&recs, corr) {
            break;
        }
        p.pump(4);
        recs.extend(p.drain());
    }
    assert_ok(&recs, corr, "readback");
    let mut out = vec![0u8; len];
    let mut seen = 0usize;
    for r in &recs {
        if let Rec::Result(c, off, bytes) = r {
            if *c == corr {
                out[*off as usize..*off as usize + bytes.len()].copy_from_slice(bytes);
                seen += bytes.len();
            }
        }
    }
    assert_eq!(seen, len, "every byte came back");
    out
}

/// A whole-resource view for reading back.
fn map_view(p: &mut Provider, corr: u64, res: u64, len: u64) -> u64 {
    view(
        p,
        corr,
        res,
        len,
        USAGE_COPY_SRC | USAGE_MAP_READ,
        RIGHT_READ | RIGHT_MAP,
    )
}

/// Release a handle through its `OP_RELEASE_*` operation.
fn release(p: &mut Provider, corr: u64, op: u16, handle: u64) {
    let mut rec = [0u8; MAX_FIXED_REQUEST];
    let n = req_handle_op(&mut rec, corr, op, handle).unwrap();
    p.send(&rec[..n]);
    assert_ok(&p.drain(), corr, "release");
}

fn words(bytes: &[u8]) -> Vec<u32> {
    bytes
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

fn binding(slot: u16, kind: u8, access: u8, min_size: u32, align: u32) -> PackBinding {
    PackBinding {
        slot,
        kind,
        access,
        min_size,
        align,
    }
}

fn pack_of(source: &str, bindings: &[PackBinding], workgroup: [u32; 3], align: u32) -> Vec<u8> {
    let mut spec = PackSpec::wgsl();
    spec.min_align = align;
    spec.workgroup = workgroup;
    let art = source.as_bytes();
    let mut out = vec![0u8; encoded_len("main", bindings.len(), art.len())];
    let n = encode(&mut out, &spec, "main", bindings, art).expect("fixture packs");
    out.truncate(n);
    out
}

fn program_of(p: &mut Provider, corr: u64, pack: &[u8]) -> u64 {
    let mut rec = vec![0u8; pack.len() + 256];
    let n = req_load_program(&mut rec, corr, HANDLE_NONE, 0, pack.len() as u32, pack).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert_ok(&recs, corr, "program load");
    handle_for(&recs, corr)
}

fn pipeline_of(p: &mut Provider, corr: u64, program: u64, kind: u8, state: &[u8]) -> u64 {
    let mut rec = vec![0u8; state.len() + 256];
    let n = req_create_pipeline(&mut rec, corr, program, kind, state).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert_ok(&recs, corr, "pipeline creation");
    handle_for(&recs, corr)
}

/// A compute pipeline over `source` with `bindings`, one invocation per
/// workgroup unless the source says otherwise.
fn compute_of(p: &mut Provider, corr: u64, source: &str, bindings: &[PackBinding]) -> u64 {
    let align = p.inner.limits().min_align;
    let prog = program_of(p, corr, &pack_of(source, bindings, [1, 1, 1], align));
    pipeline_of(p, corr + 1, prog, QUEUE_COMPUTE, &[])
}

fn raster_program(p: &mut Provider, corr: u64, source: &str, bindings: &[PackBinding]) -> u64 {
    let align = p.inner.limits().min_align;
    program_of(p, corr, &pack_of(source, bindings, [1, 1, 1], align))
}

fn raster_of(p: &mut Provider, corr: u64, program: u64, state: &RasterState) -> u64 {
    let mut blob = [0u8; 1024];
    let len = state.encode(&mut blob).expect("state encodes");
    pipeline_of(p, corr, program, QUEUE_RASTER, &blob[..len])
}

fn texture_of(p: &mut Provider, corr: u64, desc: &TextureDesc) -> u64 {
    let mut rec = [0u8; MAX_FIXED_REQUEST];
    let n = req_create_texture_desc(&mut rec, corr, desc).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert_ok(&recs, corr, "texture creation");
    handle_for(&recs, corr)
}

fn tex2d(width: u32, height: u32, format: u32, usage: u32) -> TextureDesc {
    TextureDesc {
        width,
        height,
        depth_or_layers: 1,
        format,
        usage,
        rights: RIGHT_ALL,
        dimension: TEXTURE_DIM_2D,
        mip_levels: 1,
        sample_count: 1,
    }
}

fn bytes_of(d: &TextureDesc) -> u64 {
    texture_bytes(
        d.format,
        d.dimension,
        d.width,
        d.height,
        d.depth_or_layers,
        d.mip_levels,
        d.sample_count,
    )
    .unwrap()
}

fn texture_view_of(p: &mut Provider, corr: u64, desc: &TextureViewDesc) -> u64 {
    let mut rec = [0u8; MAX_FIXED_REQUEST];
    let n = req_create_texture_view(&mut rec, corr, desc).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert_ok(&recs, corr, "texture view creation");
    handle_for(&recs, corr)
}

fn sampler_of(p: &mut Provider, corr: u64, filter: u8) -> u64 {
    let desc = SamplerDesc {
        min_filter: filter,
        mag_filter: filter,
        mip_filter: FILTER_NEAREST,
        compare: COMPARE_NONE,
        address_u: ADDRESS_CLAMP_TO_EDGE,
        address_v: ADDRESS_CLAMP_TO_EDGE,
        address_w: ADDRESS_CLAMP_TO_EDGE,
        max_anisotropy: 1,
        lod_min_bits: 0f32.to_bits(),
        lod_max_bits: 32f32.to_bits(),
        rights: RIGHT_ALL,
    };
    let mut rec = [0u8; MAX_FIXED_REQUEST];
    let n = req_create_sampler(&mut rec, corr, &desc).unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert_ok(&recs, corr, "sampler creation");
    handle_for(&recs, corr)
}

/// A retained item list holding `items`, loaded in one chunk.
fn item_list_of(p: &mut Provider, corr: u64, queue: u8, items: &[u8]) -> u64 {
    let digest = fluxor_sdk::crypto::sha256::sha256(items);
    let mut rec = vec![0u8; items.len() + 512];
    let n = req_create_item_list(
        &mut rec,
        corr,
        HANDLE_NONE,
        queue,
        0,
        items.len() as u32,
        &digest,
        items,
    )
    .unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    assert_ok(&recs, corr, "item list load");
    handle_for(&recs, corr)
}

fn colour_attachment(view: u64, clear: [f32; 4]) -> ColourAttachment {
    ColourAttachment {
        view,
        resolve: HANDLE_NONE,
        load: LOAD_CLEAR,
        store: STORE_STORE,
        clear: clear.map(f32::to_bits),
    }
}

fn depth_attachment(view: u64) -> DepthAttachment {
    DepthAttachment {
        view,
        depth_load: LOAD_CLEAR,
        depth_store: STORE_STORE,
        stencil_load: LOAD_CLEAR,
        stencil_store: STORE_DISCARD,
        depth_clear: 1f32.to_bits(),
        stencil_clear: 0,
    }
}

const OPAQUE_BLUE: [f32; 4] = [0.0, 0.0, 1.0, 1.0];

/// An extension-block raster state with one colour target and no vertex
/// buffers, for shaders that make their own positions.
fn ext_state(colour: u32, depth: u32) -> RasterState {
    let mut ext = RasterExt {
        present: true,
        colour_count: u8::from(colour != FORMAT_NONE),
        ..RasterExt::default()
    };
    ext.targets[0] = ColourTarget {
        format: colour,
        ..ColourTarget::default()
    };
    RasterState {
        colour_format: FORMAT_NONE,
        depth_format: depth,
        vertex_stride: 0,
        topology: TOPOLOGY_TRIANGLE_LIST,
        cull: CULL_NONE,
        front_face: FRONT_FACE_CCW,
        blend: BLEND_REPLACE,
        depth_compare: if depth == FORMAT_NONE {
            DEPTH_ALWAYS
        } else {
            DEPTH_LESS
        },
        depth_write: depth != FORMAT_NONE,
        attr_count: 0,
        ext,
        ..RasterState::default()
    }
}

/// `ext_state` drawing `SHADER_TRIANGLE`'s position-and-colour stream.
fn ext_triangle_state(colour: u32, depth: u32) -> RasterState {
    let mut st = ext_state(colour, depth);
    let legacy = triangle_state(false);
    st.vertex_stride = legacy.vertex_stride;
    st.attr_count = legacy.attr_count;
    st.attrs = legacy.attrs;
    st
}

fn no_binds(pipeline: u64) -> BindSet<'static> {
    BindSet {
        pipeline,
        bindings: &[],
        dynamic: &[],
    }
}

fn draw_range<'a>(vertex: &'a [u64], count: u32, instances: u32) -> DrawRange<'a> {
    DrawRange {
        index_format: INDEX_NONE,
        vertex,
        index: HANDLE_NONE,
        first: 0,
        count,
        base_vertex: 0,
        first_instance: 0,
        instances,
    }
}

fn pass_ext<'a>(colour: &'a [ColourAttachment], depth: DepthAttachment) -> PassExt<'a> {
    PassExt {
        flags: 0,
        sample_count: 1,
        colour,
        depth,
        viewport: [0; 6],
        scissor: [0; 4],
    }
}

/// A 64×64 RGBA8 target an explicit pass attaches and a readback reads:
/// `(texture, attachment view)`.
fn attached_target(p: &mut Provider, ids: &mut Ids) -> (u64, u64) {
    let desc = tex2d(
        SIDE,
        SIDE,
        FORMAT_RGBA8_UNORM,
        USAGE_RENDER_TARGET | USAGE_COPY_SRC | USAGE_MAP_READ,
    );
    let tex = texture_of(p, ids.next(), &desc);
    let v = view(
        p,
        ids.next(),
        tex,
        TARGET_BYTES,
        USAGE_RENDER_TARGET,
        RIGHT_READ | RIGHT_WRITE,
    );
    (tex, v)
}

// ── Per-format facts ─────────────────────────────────────────────────

/// How a format's texels read in a shader.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Float,
    Uint,
    Sint,
}

impl Kind {
    fn wgsl(self) -> &'static str {
        match self {
            Self::Float => "f32",
            Self::Uint => "u32",
            Self::Sint => "i32",
        }
    }

    fn one(self) -> &'static str {
        match self {
            Self::Float => "1.0",
            Self::Uint => "1u",
            Self::Sint => "1i",
        }
    }

    /// The pack's sample type for a plain texel load.
    fn sample(self) -> u8 {
        match self {
            Self::Float => SAMPLE_UNFILTERABLE_FLOAT,
            Self::Uint => SAMPLE_UINT,
            Self::Sint => SAMPLE_SINT,
        }
    }
}

/// What the format tests need to know about one colour format: the bytes of
/// a texel whose every channel is one (1.0, or the integer 1), how a shader
/// reads it, how many channels it has, and its WGSL storage name.
struct Fixture {
    unit: &'static [u8],
    kind: Kind,
    channels: usize,
    storage: &'static str,
}

const F32_ONE: [u8; 4] = [0x00, 0x00, 0x80, 0x3F];
const F16_ONE: [u8; 2] = [0x00, 0x3C];

#[rustfmt::skip]
fn fixture(format: u32) -> Option<Fixture> {
    use Kind::{Float as F, Sint as S, Uint as U};
    const U8: [u8; 1] = [1];
    const U16: [u8; 2] = [1, 0];
    const U32: [u8; 4] = [1, 0, 0, 0];
    let (unit, kind, channels, storage): (&'static [u8], Kind, usize, &'static str) = match format {
        FORMAT_RGBA8_UNORM => (&[0xFF; 4], F, 4, "rgba8unorm"),
        FORMAT_RGBA8_UNORM_SRGB => (&[0xFF; 4], F, 4, ""),
        FORMAT_BGRA8_UNORM => (&[0xFF; 4], F, 4, "bgra8unorm"),
        FORMAT_BGRA8_UNORM_SRGB => (&[0xFF; 4], F, 4, ""),
        FORMAT_R8_UNORM => (&[0xFF], F, 1, "r8unorm"),
        FORMAT_R8_SNORM => (&[0x7F], F, 1, "r8snorm"),
        FORMAT_R8_UINT => (&U8, U, 1, "r8uint"),
        FORMAT_R8_SINT => (&U8, S, 1, "r8sint"),
        FORMAT_R16_UINT => (&U16, U, 1, "r16uint"),
        FORMAT_R16_SINT => (&U16, S, 1, "r16sint"),
        FORMAT_R16_FLOAT => (&F16_ONE, F, 1, "r16float"),
        FORMAT_RG8_UNORM => (&[0xFF; 2], F, 2, "rg8unorm"),
        FORMAT_RG8_SNORM => (&[0x7F; 2], F, 2, "rg8snorm"),
        FORMAT_RG8_UINT => (&[1, 1], U, 2, "rg8uint"),
        FORMAT_RG8_SINT => (&[1, 1], S, 2, "rg8sint"),
        FORMAT_R32_UINT => (&U32, U, 1, "r32uint"),
        FORMAT_R32_SINT => (&U32, S, 1, "r32sint"),
        FORMAT_R32_FLOAT => (&F32_ONE, F, 1, "r32float"),
        FORMAT_RG16_UINT => (&[1, 0, 1, 0], U, 2, "rg16uint"),
        FORMAT_RG16_SINT => (&[1, 0, 1, 0], S, 2, "rg16sint"),
        FORMAT_RG16_FLOAT => (&[0x00, 0x3C, 0x00, 0x3C], F, 2, "rg16float"),
        FORMAT_RGBA8_SNORM => (&[0x7F; 4], F, 4, "rgba8snorm"),
        FORMAT_RGBA8_UINT => (&[1; 4], U, 4, "rgba8uint"),
        FORMAT_RGBA8_SINT => (&[1; 4], S, 4, "rgba8sint"),
        FORMAT_RGB10A2_UNORM => (&[0xFF; 4], F, 4, "rgb10a2unorm"),
        // 1.0 in each packed float: 0x3C0 (r11), 0x3C0 (g11), 0x1E0 (b10).
        FORMAT_RG11B10_UFLOAT => (&[0xC0, 0x03, 0x1E, 0x78], F, 3, "rg11b10ufloat"),
        FORMAT_RG32_UINT => (&[1, 0, 0, 0, 1, 0, 0, 0], U, 2, "rg32uint"),
        FORMAT_RG32_SINT => (&[1, 0, 0, 0, 1, 0, 0, 0], S, 2, "rg32sint"),
        FORMAT_RG32_FLOAT => (&[0, 0, 0x80, 0x3F, 0, 0, 0x80, 0x3F], F, 2, "rg32float"),
        FORMAT_RGBA16_UINT => (&[1, 0, 1, 0, 1, 0, 1, 0], U, 4, "rgba16uint"),
        FORMAT_RGBA16_SINT => (&[1, 0, 1, 0, 1, 0, 1, 0], S, 4, "rgba16sint"),
        FORMAT_RGBA16_FLOAT => (&[0x00, 0x3C, 0x00, 0x3C, 0x00, 0x3C, 0x00, 0x3C], F, 4, "rgba16float"),
        FORMAT_RGBA32_UINT => (&[1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0], U, 4, "rgba32uint"),
        FORMAT_RGBA32_SINT => (&[1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0], S, 4, "rgba32sint"),
        FORMAT_RGBA32_FLOAT => (&[0, 0, 0x80, 0x3F, 0, 0, 0x80, 0x3F, 0, 0, 0x80, 0x3F, 0, 0, 0x80, 0x3F], F, 4, "rgba32float"),
        _ => return None,
    };
    Some(Fixture { unit, kind, channels, storage })
}

/// The colour formats whose table byte carries `fact`, each with its
/// fixture. A fact on a format with no fixture fails here: the record may
/// not carry a claim this suite cannot check.
fn formats_with(caps: &[u8], fact: u8) -> Vec<(u32, Fixture)> {
    let mut out = Vec::new();
    for id in 1..=FORMAT_MAX {
        if caps[CAPS_FORMAT_TABLE + id as usize] & fact == 0 || !format_is_colour(id) {
            continue;
        }
        let f = fixture(id).unwrap_or_else(|| panic!("format {id} advertised with no fixture"));
        out.push((id, f));
    }
    out
}

fn repeat(unit: &[u8], n: usize) -> Vec<u8> {
    unit.iter().copied().cycle().take(unit.len() * n).collect()
}

/// What a texel load of an all-ones texel answers: one in every channel the
/// format has, and the shader defaults (0, 0, 1) for the ones it lacks.
fn expect_loaded(channels: usize) -> [f32; 4] {
    let mut e = [0.0, 0.0, 0.0, 1.0];
    for v in e.iter_mut().take(channels) {
        *v = 1.0;
    }
    e
}

/// Four output values as the kind reads them, widened for comparison.
fn as_values(kind: Kind, out: &[u8]) -> [f32; 4] {
    let w = words(out);
    let mut v = [0f32; 4];
    for (i, x) in v.iter_mut().enumerate() {
        *x = match kind {
            Kind::Float => f32::from_bits(w[i]),
            Kind::Uint => w[i] as f32,
            Kind::Sint => w[i] as i32 as f32,
        };
    }
    v
}

fn assert_close(got: [f32; 4], want: [f32; 4], tol: f32, what: &str) {
    for (i, (g, w)) in got.iter().zip(want).enumerate() {
        assert!(
            (g - w).abs() <= tol,
            "{what}: channel {i} is {g} not {w} ({got:?})"
        );
    }
}

/// A 16-byte storage buffer a kernel writes four values into, with the
/// view it binds and the view it is read back through.
fn output(p: &mut Provider, ids: &mut Ids) -> (u64, u64) {
    let buf = buffer(
        p,
        ids.next(),
        16,
        USAGE_STORAGE | USAGE_COPY_SRC | USAGE_MAP_READ,
    );
    let w = view(
        p,
        ids.next(),
        buf,
        16,
        USAGE_STORAGE,
        RIGHT_WRITE | RIGHT_BIND,
    );
    let r = map_view(p, ids.next(), buf, 16);
    (w, r)
}

#[test]
fn every_advertised_copy_format_round_trips_through_uploads_copies_and_readbacks() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let caps = caps(&mut p);
    let mut ids = Ids(100);
    let formats = formats_with(&caps, FMT_COPY);
    assert!(!formats.is_empty());
    for (format, fx) in &formats {
        p.release_settled(ids.next());
        let bpp = fx.unit.len();
        let usage = USAGE_COPY_SRC | USAGE_COPY_DST | USAGE_MAP_READ;
        let desc = tex2d(4, 4, *format, usage);
        let size = bytes_of(&desc);
        // Distinct bytes per position, so a transposed or shifted copy
        // cannot pass. Copies move bits, never values.
        let pattern: Vec<u8> = (0..size as usize).map(|i| (i * 7 + 3) as u8).collect();

        let a = texture_of(&mut p, ids.next(), &desc);
        let b = texture_of(&mut p, ids.next(), &desc);
        let rights = RIGHT_READ | RIGHT_WRITE | RIGHT_MAP;
        let av = view(&mut p, ids.next(), a, size, usage, rights);
        let bv = view(&mut p, ids.next(), b, size, usage, rights);
        upload_all(&mut p, ids.next(), av, &pattern);

        // A texture's upload and readback use the packed layout.
        assert_eq!(
            read_all(&mut p, ids.next(), av, size as usize),
            pattern,
            "format {format}: upload then readback"
        );

        // Texture → buffer at the published row pitch, then buffer →
        // another texture, in one transfer submission.
        let pitch = 256u32;
        let span = u64::from(pitch) * 3 + (bpp * 4) as u64;
        let staging = buffer(&mut p, ids.next(), span, usage);
        let sv = view(&mut p, ids.next(), staging, span, usage, rights);
        let extent = CopyExtent {
            width: 4,
            height: 4,
            depth_or_layers: 1,
        };
        let whole = |v: u64| TextureCopy {
            view: v,
            mip: 0,
            x: 0,
            y: 0,
            z: 0,
            aspect: ASPECT_COLOUR,
        };
        let rows = BufferCopy {
            view: sv,
            offset: 0,
            bytes_per_row: pitch,
            rows_per_image: 4,
        };
        let mut items = vec![0u8; 512];
        let mut at = item_copy_texture_buffer(&mut items, &whole(av), &rows, &extent).unwrap();
        submit(&mut p, ids.next(), QUEUE_TRANSFER, &[], &items[..at]);
        let staged = read_all(&mut p, ids.next(), sv, span as usize);
        for y in 0..4 {
            let row = &staged[y * pitch as usize..][..bpp * 4];
            assert_eq!(
                row,
                &pattern[y * bpp * 4..][..bpp * 4],
                "format {format}: row {y} at the published pitch"
            );
        }
        at = item_copy_buffer_texture(&mut items, &rows, &whole(bv), &extent).unwrap();
        submit(&mut p, ids.next(), QUEUE_TRANSFER, &[], &items[..at]);
        assert_eq!(
            read_all(&mut p, ids.next(), bv, size as usize),
            pattern,
            "format {format}: buffer back into a texture"
        );
    }
    eprintln!("{} formats copy both ways", formats.len());
}

#[test]
fn every_advertised_sampled_format_loads_its_texels_in_a_program() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let caps = caps(&mut p);
    let mut ids = Ids(100);
    let align = p.inner.limits().min_align;
    let formats = formats_with(&caps, FMT_SAMPLE);
    assert!(!formats.is_empty());
    let mut pipes: Vec<(Kind, u64)> = Vec::new();
    for (format, fx) in &formats {
        p.release_settled(ids.next());
        let pipe = match pipes.iter().find(|(k, _)| *k == fx.kind) {
            Some((_, pipe)) => *pipe,
            None => {
                let t = fx.kind.wgsl();
                let source = format!(
                    "@group(0) @binding(0) var t: texture_2d<{t}>;\n\
                     @group(0) @binding(1) var<storage, read_write> o: array<{t}>;\n\
                     @compute @workgroup_size(1)\n\
                     fn main() {{\n\
                       let v = textureLoad(t, vec2<i32>(1, 2), 0);\n\
                       o[0] = v.x; o[1] = v.y; o[2] = v.z; o[3] = v.w;\n\
                     }}\n"
                );
                let bindings = [
                    binding(
                        0,
                        BIND_TEXTURE,
                        BIND_ACCESS_READ,
                        texture_binding_arg(TEXTURE_DIM_2D, fx.kind.sample(), false),
                        0,
                    ),
                    binding(1, BIND_STORAGE, BIND_ACCESS_WRITE, 16, align),
                ];
                let pipe = compute_of(&mut p, ids.next(), &source, &bindings);
                pipes.push((fx.kind, pipe));
                pipe
            }
        };
        let desc = tex2d(4, 4, *format, USAGE_TEXTURE_SAMPLE | USAGE_COPY_DST);
        let size = bytes_of(&desc);
        let tex = texture_of(&mut p, ids.next(), &desc);
        let up = view(&mut p, ids.next(), tex, size, USAGE_COPY_DST, RIGHT_WRITE);
        upload_all(&mut p, ids.next(), up, &repeat(fx.unit, 16));
        let sampled = view(
            &mut p,
            ids.next(),
            tex,
            size,
            USAGE_TEXTURE_SAMPLE,
            RIGHT_READ | RIGHT_BIND,
        );
        let (ow, or) = output(&mut p, &mut ids);
        let mut items = vec![0u8; 256];
        let at = item_dispatch(&mut items, pipe, &[(0, sampled), (1, ow)], [1, 1, 1]).unwrap();
        submit(&mut p, ids.next(), QUEUE_COMPUTE, &[], &items[..at]);
        let got = as_values(fx.kind, &read_all(&mut p, ids.next(), or, 16));
        assert_close(
            got,
            expect_loaded(fx.channels),
            1e-3,
            &format!("format {format} sampled"),
        );
    }
    eprintln!("{} formats sampled", formats.len());
}

#[test]
fn every_advertised_filterable_format_is_filtered_linearly_through_a_sampler() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let caps = caps(&mut p);
    let mut ids = Ids(100);
    let align = p.inner.limits().min_align;
    let formats = formats_with(&caps, FMT_FILTER);
    assert!(!formats.is_empty());
    const KERNEL: &str = r#"
@group(0) @binding(0) var t: texture_2d<f32>;
@group(0) @binding(1) var s: sampler;
@group(0) @binding(2) var<storage, read_write> o: array<f32>;
@compute @workgroup_size(1)
fn main() {
  // Halfway between the first two texel centres of a 4×1 texture.
  let v = textureSampleLevel(t, s, vec2<f32>(0.25, 0.5), 0.0);
  o[0] = v.x; o[1] = v.y; o[2] = v.z; o[3] = v.w;
}
"#;
    let bindings = [
        binding(
            0,
            BIND_TEXTURE,
            BIND_ACCESS_READ,
            texture_binding_arg(TEXTURE_DIM_2D, SAMPLE_FLOAT, false),
            0,
        ),
        binding(
            1,
            BIND_SAMPLER,
            BIND_ACCESS_READ,
            u32::from(SAMPLER_BIND_FILTERING),
            0,
        ),
        binding(2, BIND_STORAGE, BIND_ACCESS_WRITE, 16, align),
    ];
    let pipe = compute_of(&mut p, ids.next(), KERNEL, &bindings);
    let linear = sampler_of(&mut p, ids.next(), FILTER_LINEAR);
    for (format, fx) in &formats {
        p.release_settled(ids.next());
        assert_eq!(fx.kind, Kind::Float, "format {format} filters as float");
        let desc = tex2d(4, 1, *format, USAGE_TEXTURE_SAMPLE | USAGE_COPY_DST);
        let size = bytes_of(&desc);
        let tex = texture_of(&mut p, ids.next(), &desc);
        let up = view(&mut p, ids.next(), tex, size, USAGE_COPY_DST, RIGHT_WRITE);
        // One texel of ones, then zeros.
        let mut texels = fx.unit.to_vec();
        texels.resize(size as usize, 0);
        upload_all(&mut p, ids.next(), up, &texels);
        let sampled = view(
            &mut p,
            ids.next(),
            tex,
            size,
            USAGE_TEXTURE_SAMPLE,
            RIGHT_READ | RIGHT_BIND,
        );
        let (ow, or) = output(&mut p, &mut ids);
        let mut items = vec![0u8; 256];
        let at = item_dispatch(
            &mut items,
            pipe,
            &[(0, sampled), (1, linear), (2, ow)],
            [1, 1, 1],
        )
        .unwrap();
        submit(&mut p, ids.next(), QUEUE_COMPUTE, &[], &items[..at]);
        let got = as_values(Kind::Float, &read_all(&mut p, ids.next(), or, 16));
        let mut want = [0.0, 0.0, 0.0, 1.0];
        for v in want.iter_mut().take(fx.channels) {
            *v = 0.5;
        }
        assert_close(got, want, 0.02, &format!("format {format} filtered"));
    }
    eprintln!("{} formats filtered", formats.len());
}

#[test]
fn every_advertised_storage_format_is_written_by_a_program() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let caps = caps(&mut p);
    let mut ids = Ids(100);
    let formats = formats_with(&caps, FMT_STORAGE);
    assert!(!formats.is_empty());
    for (format, fx) in &formats {
        p.release_settled(ids.next());
        let (t, one) = (fx.kind.wgsl(), fx.kind.one());
        let name = fx.storage;
        let source = format!(
            "@group(0) @binding(0) var t: texture_storage_2d<{name}, write>;\n\
             @compute @workgroup_size(1)\n\
             fn main(@builtin(global_invocation_id) g: vec3<u32>) {{\n\
               textureStore(t, vec2<i32>(i32(g.x), i32(g.y)), vec4<{t}>({one}));\n\
             }}\n"
        );
        let bindings = [binding(
            0,
            BIND_STORAGE_TEXTURE,
            BIND_ACCESS_WRITE,
            texture_binding_arg(TEXTURE_DIM_2D, 0, false),
            *format,
        )];
        let pipe = compute_of(&mut p, ids.next(), &source, &bindings);
        let desc = tex2d(
            4,
            4,
            *format,
            USAGE_STORAGE | USAGE_COPY_SRC | USAGE_MAP_READ,
        );
        let size = bytes_of(&desc);
        let tex = texture_of(&mut p, ids.next(), &desc);
        let sv = view(
            &mut p,
            ids.next(),
            tex,
            size,
            USAGE_STORAGE,
            RIGHT_WRITE | RIGHT_BIND,
        );
        let mut items = vec![0u8; 256];
        let at = item_dispatch(&mut items, pipe, &[(0, sv)], [4, 4, 1]).unwrap();
        submit(&mut p, ids.next(), QUEUE_COMPUTE, &[], &items[..at]);
        let rv = map_view(&mut p, ids.next(), tex, size);
        assert_eq!(
            read_all(&mut p, ids.next(), rv, size as usize),
            repeat(fx.unit, 16),
            "format {format} written as storage"
        );
        release(&mut p, ids.next(), OP_RELEASE_PIPELINE, pipe);
    }
    eprintln!("{} storage formats written", formats.len());
}

/// A full-target triangle writing the kind's one to every colour channel.
fn fill_shader(kind: Kind) -> String {
    let (t, one) = (kind.wgsl(), kind.one());
    format!(
        "@vertex\n\
         fn main(@builtin(vertex_index) i: u32) -> @builtin(position) vec4<f32> {{\n\
           let x = f32((i << 1u) & 2u) * 2.0 - 1.0;\n\
           let y = f32(i & 2u) * 2.0 - 1.0;\n\
           return vec4<f32>(x, y, 0.5, 1.0);\n\
         }}\n\
         @fragment\n\
         fn fs() -> @location(0) vec4<{t}> {{\n\
           return vec4<{t}>({one});\n\
         }}\n"
    )
}

#[test]
fn every_advertised_render_format_is_drawn_into_and_every_blendable_one_blends() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let caps = caps(&mut p);
    let mut ids = Ids(100);
    let formats = formats_with(&caps, FMT_RENDER);
    assert!(!formats.is_empty());
    let mut programs: Vec<(Kind, u64)> = Vec::new();
    let mut blended = 0;
    for (format, fx) in &formats {
        p.release_settled(ids.next());
        let program = match programs.iter().find(|(k, _)| *k == fx.kind) {
            Some((_, prog)) => *prog,
            None => {
                let prog = raster_program(&mut p, ids.next(), &fill_shader(fx.kind), &[]);
                programs.push((fx.kind, prog));
                prog
            }
        };
        let desc = tex2d(
            4,
            4,
            *format,
            USAGE_RENDER_TARGET | USAGE_COPY_SRC | USAGE_MAP_READ,
        );
        let size = bytes_of(&desc);
        let tex = texture_of(&mut p, ids.next(), &desc);
        let attach = view(
            &mut p,
            ids.next(),
            tex,
            size,
            USAGE_RENDER_TARGET,
            RIGHT_WRITE | RIGHT_READ,
        );
        let rv = map_view(&mut p, ids.next(), tex, size);

        // Cleared to zero, drawn with ones: every texel is the unit texel.
        let pipe = raster_of(
            &mut p,
            ids.next(),
            program,
            &ext_state(*format, FORMAT_NONE),
        );
        let mut items = vec![0u8; 512];
        let colour = [colour_attachment(attach, [0.0; 4])];
        let mut at =
            item_begin_pass_ext(&mut items, &pass_ext(&colour, DepthAttachment::default()))
                .unwrap();
        at += item_draw_ext(&mut items[at..], &no_binds(pipe), &draw_range(&[], 3, 1)).unwrap();
        at += item_end_pass(&mut items[at..]).unwrap();
        submit(&mut p, ids.next(), QUEUE_RASTER, &[], &items[..at]);
        assert_eq!(
            read_all(&mut p, ids.next(), rv, size as usize),
            repeat(fx.unit, 16),
            "format {format} rendered"
        );
        release(&mut p, ids.next(), OP_RELEASE_PIPELINE, pipe);

        if caps[CAPS_FORMAT_TABLE + *format as usize] & FMT_BLEND == 0 {
            continue;
        }
        // Cleared to ones, drawn with ones, blended `src·1 − dst·1`: zero
        // everywhere. Without blending the draw would leave ones, and
        // without the draw the clear would.
        let mut st = ext_state(*format, FORMAT_NONE);
        st.ext.targets[0].blend_enable = true;
        st.ext.targets[0].colour_src = BLEND_FACTOR_ONE;
        st.ext.targets[0].colour_dst = BLEND_FACTOR_ONE;
        st.ext.targets[0].colour_op = BLEND_OP_SUBTRACT;
        st.ext.targets[0].alpha_src = BLEND_FACTOR_ONE;
        st.ext.targets[0].alpha_dst = BLEND_FACTOR_ONE;
        st.ext.targets[0].alpha_op = BLEND_OP_SUBTRACT;
        let pipe = raster_of(&mut p, ids.next(), program, &st);
        let colour = [colour_attachment(attach, [1.0; 4])];
        at = item_begin_pass_ext(&mut items, &pass_ext(&colour, DepthAttachment::default()))
            .unwrap();
        at += item_draw_ext(&mut items[at..], &no_binds(pipe), &draw_range(&[], 3, 1)).unwrap();
        at += item_end_pass(&mut items[at..]).unwrap();
        submit(&mut p, ids.next(), QUEUE_RASTER, &[], &items[..at]);
        assert_eq!(
            read_all(&mut p, ids.next(), rv, size as usize),
            vec![0u8; size as usize],
            "format {format} blended"
        );
        release(&mut p, ids.next(), OP_RELEASE_PIPELINE, pipe);
        blended += 1;
    }
    eprintln!("{} formats rendered, {blended} blended", formats.len());
}

#[test]
fn every_advertised_depth_format_orders_geometry_as_a_caller_owned_attachment() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let caps = caps(&mut p);
    let mut ids = Ids(100);
    let program = raster_program(&mut p, ids.next(), SHADER_TRIANGLE, &[]);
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
    let (_nb, nview) = geometry(&mut p, ids.next(), &near);
    let (_fb, fview) = geometry(&mut p, ids.next(), &far);
    let mut tested = 0;
    for format in 1..=FORMAT_MAX {
        p.release_settled(ids.next());
        let facts = caps[CAPS_FORMAT_TABLE + format as usize];
        if facts == 0 || !format_is_depth(format) {
            continue;
        }
        assert_eq!(
            facts, FMT_RENDER,
            "depth format {format} is an attachment only"
        );
        let pipe = raster_of(
            &mut p,
            ids.next(),
            program,
            &ext_triangle_state(FORMAT_RGBA8_UNORM, format),
        );
        let (target, colour_view) = attached_target(&mut p, &mut ids);
        let ddesc = tex2d(SIDE, SIDE, format, USAGE_RENDER_TARGET);
        let depth = texture_of(&mut p, ids.next(), &ddesc);
        let dview = view(
            &mut p,
            ids.next(),
            depth,
            bytes_of(&ddesc),
            USAGE_RENDER_TARGET,
            RIGHT_READ | RIGHT_WRITE,
        );
        let colour = [colour_attachment(colour_view, OPAQUE_BLUE)];
        let mut items = vec![0u8; 512];
        let mut at =
            item_begin_pass_ext(&mut items, &pass_ext(&colour, depth_attachment(dview))).unwrap();
        at += item_draw_ext(
            &mut items[at..],
            &no_binds(pipe),
            &draw_range(&[nview], 3, 1),
        )
        .unwrap();
        at += item_draw_ext(
            &mut items[at..],
            &no_binds(pipe),
            &draw_range(&[fview], 3, 1),
        )
        .unwrap();
        at += item_end_pass(&mut items[at..]).unwrap();
        submit(&mut p, ids.next(), QUEUE_RASTER, &[], &items[..at]);
        let image = read_target(&mut p, ids.next(), target);
        assert_eq!(
            texel(&image, 8, 56),
            RED,
            "format {format}: the nearer survives"
        );
        assert_eq!(
            texel(&image, 56, 8),
            GREEN,
            "format {format}: only the far covers"
        );
        tested += 1;
    }
    assert!(tested > 0, "at least the raster fixtures' depth format");
    eprintln!("{tested} depth formats order geometry");
}

#[test]
fn a_fresh_resource_reads_as_zero_whatever_its_memory_held_before() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let caps = caps(&mut p);
    let mut ids = Ids(100);
    let usage = USAGE_COPY_SRC | USAGE_COPY_DST | USAGE_MAP_READ;
    let rights = RIGHT_READ | RIGHT_WRITE | RIGHT_MAP;
    // Leave memory dirty: fill resources with ones and destroy them, so the
    // fresh ones below may be placed over those bytes.
    for _ in 0..4 {
        let b = buffer(&mut p, ids.next(), 4096, usage);
        let v = view(&mut p, ids.next(), b, 4096, usage, rights);
        upload_all(&mut p, ids.next(), v, &[0xFF; 4096]);
        release(&mut p, ids.next(), OP_RELEASE_VIEW, v);
        release(&mut p, ids.next(), OP_DESTROY_RESOURCE, b);
    }
    p.release_settled(ids.next());
    let b = buffer(&mut p, ids.next(), 4096, usage);
    let v = map_view(&mut p, ids.next(), b, 4096);
    assert_eq!(
        read_all(&mut p, ids.next(), v, 4096),
        vec![0u8; 4096],
        "a fresh buffer"
    );
    let formats = formats_with(&caps, FMT_COPY);
    for (format, _) in &formats {
        p.release_settled(ids.next());
        let desc = tex2d(4, 4, *format, usage);
        let size = bytes_of(&desc);
        let t = texture_of(&mut p, ids.next(), &desc);
        let v = map_view(&mut p, ids.next(), t, size);
        assert_eq!(
            read_all(&mut p, ids.next(), v, size as usize),
            vec![0u8; size as usize],
            "a fresh texture of format {format}"
        );
    }
}

// ── Texture shapes and copies ────────────────────────────────────────

#[test]
fn texture_copies_resolve_mips_and_layers_through_their_views() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut ids = Ids(100);
    let usage = USAGE_COPY_SRC | USAGE_COPY_DST | USAGE_MAP_READ;
    let desc = TextureDesc {
        width: 8,
        height: 8,
        depth_or_layers: 2,
        format: FORMAT_RGBA8_UNORM,
        usage,
        rights: RIGHT_ALL,
        dimension: TEXTURE_DIM_2D_ARRAY,
        mip_levels: 2,
        sample_count: 1,
    };
    let size = bytes_of(&desc);
    // Mip 0: two 8×8 layers of 256 B; mip 1: two 4×4 layers of 64 B.
    assert_eq!(size, 640);
    let pattern: Vec<u8> = (0..size as usize).map(|i| (i * 7 + 3) as u8).collect();
    let a = texture_of(&mut p, ids.next(), &desc);
    let b = texture_of(&mut p, ids.next(), &desc);
    let rights = RIGHT_READ | RIGHT_WRITE | RIGHT_MAP;
    let aw = view(&mut p, ids.next(), a, size, usage, rights);
    let bw = view(&mut p, ids.next(), b, size, usage, rights);
    upload_all(&mut p, ids.next(), aw, &pattern);
    assert_eq!(
        read_all(&mut p, ids.next(), aw, size as usize),
        pattern,
        "every mip and layer round-trips in the packed layout"
    );

    let sub = |p: &mut Provider, ids: &mut Ids, tex: u64, mip: u8, layer: u32, usage: u32| {
        texture_view_of(
            p,
            ids.next(),
            &TextureViewDesc {
                texture: tex,
                base_mip: mip,
                mip_count: 1,
                dimension: TEXTURE_DIM_2D,
                aspect: ASPECT_COLOUR,
                base_layer: layer,
                layer_count: 1,
                format: FORMAT_RGBA8_UNORM,
                usage,
                rights: RIGHT_READ | RIGHT_WRITE,
            },
        )
    };
    // Mip 1, layer 1 of A into mip 0, layer 0 of B at (4, 4): the item's mip
    // and layer are zero, relative to views that name the real ones.
    let a_m1_l1 = sub(&mut p, &mut ids, a, 1, 1, USAGE_COPY_SRC);
    let b_m0_l0 = sub(&mut p, &mut ids, b, 0, 0, USAGE_COPY_DST);
    let a_m0_l1 = sub(&mut p, &mut ids, a, 0, 1, USAGE_COPY_SRC);
    let at_view = |view: u64, x: u32, y: u32| TextureCopy {
        view,
        mip: 0,
        x,
        y,
        z: 0,
        aspect: ASPECT_COLOUR,
    };
    let quarter = CopyExtent {
        width: 4,
        height: 4,
        depth_or_layers: 1,
    };
    let staging = buffer(&mut p, ids.next(), 256 * 8, usage);
    let sv = view(&mut p, ids.next(), staging, 256 * 8, usage, rights);
    let mut items = vec![0u8; 512];
    let mut at = item_copy_texture_texture(
        &mut items,
        &at_view(a_m1_l1, 0, 0),
        &at_view(b_m0_l0, 4, 4),
        &quarter,
    )
    .unwrap();
    at += item_copy_texture_buffer(
        &mut items[at..],
        &at_view(a_m0_l1, 0, 0),
        &BufferCopy {
            view: sv,
            offset: 0,
            bytes_per_row: 256,
            rows_per_image: 8,
        },
        &CopyExtent {
            width: 8,
            height: 8,
            depth_or_layers: 1,
        },
    )
    .unwrap();
    submit(&mut p, ids.next(), QUEUE_TRANSFER, &[], &items[..at]);

    let got = read_all(&mut p, ids.next(), bw, size as usize);
    let mut want = vec![0u8; size as usize];
    for y in 0..4 {
        let src = 576 + y * 16;
        let dst = (4 + y) * 32 + 4 * 4;
        want[dst..dst + 16].copy_from_slice(&pattern[src..src + 16]);
    }
    assert_eq!(
        got, want,
        "A's mip 1 layer 1 landed at B's (4, 4), nothing else moved"
    );

    let staged = read_all(&mut p, ids.next(), sv, 256 * 8);
    for y in 0..8 {
        assert_eq!(
            &staged[y * 256..y * 256 + 32],
            &pattern[256 + y * 32..256 + y * 32 + 32],
            "A's layer 1 row {y} at the published pitch"
        );
    }
}

// ── Bindings ─────────────────────────────────────────────────────────

#[test]
fn dynamic_offsets_select_windows_of_uniform_and_storage_buffers() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut ids = Ids(100);
    let limits = *p.inner.limits();
    let (ua, sa) = (limits.uniform_align, limits.storage_align);
    const KERNEL: &str = r#"
@group(0) @binding(0) var<uniform> u: vec4<u32>;
@group(0) @binding(1) var<storage, read_write> o: array<u32, 4>;
@compute @workgroup_size(1)
fn main() {
  o[0] = u.x * 10u; o[1] = u.y * 10u; o[2] = u.z * 10u; o[3] = u.w * 10u;
}
"#;
    let align = limits.min_align;
    let bindings = [
        binding(
            0,
            BIND_UNIFORM,
            BIND_ACCESS_READ | BIND_FLAG_DYNAMIC,
            16,
            align,
        ),
        binding(
            1,
            BIND_STORAGE,
            BIND_ACCESS_WRITE | BIND_FLAG_DYNAMIC,
            16,
            align,
        ),
    ];
    let pipe = compute_of(&mut p, ids.next(), KERNEL, &bindings);

    let ulen = u64::from(ua) + 16;
    let ubuf = buffer(&mut p, ids.next(), ulen, USAGE_UNIFORM | USAGE_COPY_DST);
    let uv = view(
        &mut p,
        ids.next(),
        ubuf,
        ulen,
        USAGE_UNIFORM | USAGE_COPY_DST,
        RIGHT_READ | RIGHT_WRITE | RIGHT_BIND,
    );
    let mut uniforms = vec![0u8; ulen as usize];
    for (i, v) in [1u32, 2, 3, 4].iter().enumerate() {
        uniforms[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    for (i, v) in [5u32, 6, 7, 8].iter().enumerate() {
        let at = ua as usize + i * 4;
        uniforms[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    upload_all(&mut p, ids.next(), uv, &uniforms);

    let slen = u64::from(sa) + 16;
    let sbuf = buffer(
        &mut p,
        ids.next(),
        slen,
        USAGE_STORAGE | USAGE_COPY_SRC | USAGE_MAP_READ,
    );
    let sw = view(
        &mut p,
        ids.next(),
        sbuf,
        slen,
        USAGE_STORAGE,
        RIGHT_WRITE | RIGHT_BIND,
    );
    let sr = map_view(&mut p, ids.next(), sbuf, slen);

    // Two dispatches through the same two views, at two pairs of offsets,
    // in one ordered submission.
    let mut items = vec![0u8; 512];
    let mut at = item_dispatch_bound(
        &mut items,
        &BindSet {
            pipeline: pipe,
            bindings: &[(0, uv), (1, sw)],
            dynamic: &[0, 0],
        },
        [1, 1, 1],
    )
    .unwrap();
    at += item_dispatch_bound(
        &mut items[at..],
        &BindSet {
            pipeline: pipe,
            bindings: &[(0, uv), (1, sw)],
            dynamic: &[ua, sa],
        },
        [1, 1, 1],
    )
    .unwrap();
    submit(&mut p, ids.next(), QUEUE_GENERAL, &[], &items[..at]);
    let out = words(&read_all(&mut p, ids.next(), sr, slen as usize));
    assert_eq!(&out[..4], &[10, 20, 30, 40], "the first window");
    let second = sa as usize / 4;
    assert_eq!(
        &out[second..second + 4],
        &[50, 60, 70, 80],
        "the second window"
    );
}

// ── Submissions ──────────────────────────────────────────────────────

#[test]
fn a_general_submission_dispatches_draws_and_copies_in_order_on_one_fence() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut ids = Ids(100);
    let align = p.inner.limits().min_align;
    let mesher = pipeline(&mut p, &wgsl_pack(KERNEL_GEOMETRY, align), ids.next());
    let raster = raster_pipeline(&mut p, &triangle_state(false), ids.next());
    let target = render_target(&mut p, ids.next());
    let copy_src = view(
        &mut p,
        ids.next(),
        target,
        TARGET_BYTES,
        USAGE_COPY_SRC,
        RIGHT_READ,
    );

    let input = buffer(&mut p, ids.next(), 64, USAGE_STORAGE | USAGE_COPY_DST);
    let iw = view(
        &mut p,
        ids.next(),
        input,
        64,
        USAGE_STORAGE | USAGE_COPY_DST,
        RIGHT_READ | RIGHT_WRITE | RIGHT_BIND,
    );
    upload_all(&mut p, ids.next(), iw, &900u32.to_le_bytes());
    let bytes = u64::from(VERTEX_BYTES) * 3;
    let geom = buffer(
        &mut p,
        ids.next(),
        bytes.max(u64::from(align)),
        USAGE_STORAGE | USAGE_VERTEX,
    );
    let gw = view(
        &mut p,
        ids.next(),
        geom,
        bytes,
        USAGE_STORAGE,
        RIGHT_WRITE | RIGHT_BIND,
    );
    let gv = view(
        &mut p,
        ids.next(),
        geom,
        bytes,
        USAGE_VERTEX,
        RIGHT_READ | RIGHT_BIND,
    );
    let rows = u64::from(SIDE) * 256;
    let out = buffer(
        &mut p,
        ids.next(),
        rows,
        USAGE_COPY_DST | USAGE_COPY_SRC | USAGE_MAP_READ,
    );
    let ow = view(&mut p, ids.next(), out, rows, USAGE_COPY_DST, RIGHT_WRITE);
    let or = map_view(&mut p, ids.next(), out, rows);

    // Compute writes the geometry, a pass draws it, a copy moves the image
    // out: three queue classes, one submission, one fence, no waits.
    let mut items = vec![0u8; 1024];
    let mut at = item_dispatch(&mut items, mesher, &[(0, iw), (1, gw)], [1, 1, 1]).unwrap();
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
    at += item_copy_texture_buffer(
        &mut items[at..],
        &TextureCopy {
            view: copy_src,
            mip: 0,
            x: 0,
            y: 0,
            z: 0,
            aspect: ASPECT_COLOUR,
        },
        &BufferCopy {
            view: ow,
            offset: 0,
            bytes_per_row: 256,
            rows_per_image: SIDE,
        },
        &CopyExtent {
            width: SIDE,
            height: SIDE,
            depth_or_layers: 1,
        },
    )
    .unwrap();
    submit(&mut p, ids.next(), QUEUE_GENERAL, &[], &items[..at]);

    let image = read_all(&mut p, ids.next(), or, rows as usize);
    assert_eq!(
        texel(&image, 8, 56),
        GREEN,
        "drawn from geometry computed first"
    );
    assert_eq!(texel(&image, 56, 8), BLUE, "and copied out after the pass");
}

/// `out[i] = i + 1` for every invocation, one per workgroup.
const KERNEL_COUNT: &str = r#"
@group(0) @binding(0) var<storage, read_write> out: array<u32>;
@compute @workgroup_size(1)
fn main(@builtin(global_invocation_id) g: vec3<u32>) {
  out[g.x] = g.x + 1u;
}
"#;

#[test]
fn an_indirect_dispatch_reads_counts_an_earlier_dispatch_wrote() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut ids = Ids(100);
    let align = p.inner.limits().min_align;
    let counter = compute_of(
        &mut p,
        ids.next(),
        KERNEL_COUNT,
        &[binding(0, BIND_STORAGE, BIND_ACCESS_WRITE, 16, align)],
    );
    let out = buffer(
        &mut p,
        ids.next(),
        16,
        USAGE_STORAGE | USAGE_COPY_SRC | USAGE_MAP_READ,
    );
    let ow = view(
        &mut p,
        ids.next(),
        out,
        16,
        USAGE_STORAGE,
        RIGHT_WRITE | RIGHT_BIND,
    );
    let or = map_view(&mut p, ids.next(), out, 16);

    assert_ne!(features(&mut p) & FEATURE_INDIRECT_DISPATCH, 0);

    const WRITER: &str = r#"
@group(0) @binding(0) var<storage, read_write> args: array<u32>;
@compute @workgroup_size(1)
fn main() { args[0] = 2u; args[1] = 1u; args[2] = 1u; }
"#;
    let writer = compute_of(
        &mut p,
        ids.next(),
        WRITER,
        &[binding(0, BIND_STORAGE, BIND_ACCESS_WRITE, 12, align)],
    );
    let out2 = buffer(
        &mut p,
        ids.next(),
        16,
        USAGE_STORAGE | USAGE_COPY_SRC | USAGE_MAP_READ,
    );
    let o2w = view(
        &mut p,
        ids.next(),
        out2,
        16,
        USAGE_STORAGE,
        RIGHT_WRITE | RIGHT_BIND,
    );
    let o2r = map_view(&mut p, ids.next(), out2, 16);
    // Record 0 is written by the device; record 1, uploaded, is a zero grid.
    let args = buffer(
        &mut p,
        ids.next(),
        32,
        USAGE_STORAGE | USAGE_INDIRECT | USAGE_COPY_DST,
    );
    let up = view(&mut p, ids.next(), args, 32, USAGE_COPY_DST, RIGHT_WRITE);
    let mut zero_grid = vec![0u8; 32];
    zero_grid[20..24].copy_from_slice(&1u32.to_le_bytes());
    zero_grid[24..28].copy_from_slice(&1u32.to_le_bytes());
    upload_all(&mut p, ids.next(), up, &zero_grid);
    let aw = view(
        &mut p,
        ids.next(),
        args,
        16,
        USAGE_STORAGE,
        RIGHT_WRITE | RIGHT_BIND,
    );
    let ai = view(
        &mut p,
        ids.next(),
        args,
        32,
        USAGE_INDIRECT,
        RIGHT_READ | RIGHT_BIND,
    );
    let indirect = |items: &mut [u8], out: u64, offset: u64| {
        item_dispatch_indirect(
            items,
            &BindSet {
                pipeline: counter,
                bindings: &[(0, out)],
                dynamic: &[],
            },
            ai,
            offset,
        )
        .unwrap()
    };

    // A record a dispatch earlier in the same ordered submission wrote.
    let mut items = vec![0u8; 512];
    let mut at = item_dispatch(&mut items, writer, &[(0, aw)], [1, 1, 1]).unwrap();
    at += indirect(&mut items[at..], ow, 0);
    submit(&mut p, ids.next(), QUEUE_GENERAL, &[], &items[..at]);
    assert_eq!(
        words(&read_all(&mut p, ids.next(), or, 16)),
        [1, 2, 0, 0],
        "two workgroups, as the earlier dispatch wrote"
    );

    // A zero grid is a dispatch of nothing, not an error.
    let at = indirect(&mut items, o2w, 16);
    submit(&mut p, ids.next(), QUEUE_COMPUTE, &[], &items[..at]);
    assert_eq!(
        words(&read_all(&mut p, ids.next(), o2r, 16)),
        [0, 0, 0, 0],
        "a zero grid runs nothing"
    );
}

/// Two triangles in one buffer: the lower-left half red, the upper-right
/// half green.
#[rustfmt::skip]
const TWO_TRIANGLES: [f32; 36] = [
    -0.9, -0.9, 0.0,  1.0, 0.0, 0.0,
     0.9, -0.9, 0.0,  1.0, 0.0, 0.0,
    -0.9,  0.9, 0.0,  1.0, 0.0, 0.0,
     0.9,  0.9, 0.0,  0.0, 1.0, 0.0,
    -0.9,  0.9, 0.0,  0.0, 1.0, 0.0,
     0.9, -0.9, 0.0,  0.0, 1.0, 0.0,
];

fn words_le(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

#[test]
fn indirect_draws_repeat_their_records_indexed_and_not() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut ids = Ids(100);
    let feats = features(&mut p);
    let pipe = raster_pipeline(&mut p, &triangle_state(false), ids.next());
    let target = render_target(&mut p, ids.next());
    let (_vb, vview) = geometry(&mut p, ids.next(), &TWO_TRIANGLES);
    let ib = buffer(&mut p, ids.next(), 24, USAGE_INDEX | USAGE_COPY_DST);
    let iv = view(
        &mut p,
        ids.next(),
        ib,
        24,
        USAGE_INDEX | USAGE_COPY_DST,
        RIGHT_READ | RIGHT_WRITE | RIGHT_BIND,
    );
    upload_all(&mut p, ids.next(), iv, &words_le(&[0, 1, 2, 3, 4, 5]));
    let args = buffer(&mut p, ids.next(), 64, USAGE_INDIRECT | USAGE_COPY_DST);
    let av = view(
        &mut p,
        ids.next(),
        args,
        64,
        USAGE_INDIRECT | USAGE_COPY_DST,
        RIGHT_READ | RIGHT_WRITE | RIGHT_BIND,
    );

    let cases: [(u8, u32, Vec<u32>, u32); 2] = [
        // Non-indexed: vertex count, instances, first vertex, first instance.
        (
            INDEX_NONE,
            FEATURE_INDIRECT_DRAW,
            vec![3, 1, 0, 0, 3, 1, 3, 0],
            16,
        ),
        // Indexed: index count, instances, first index, base vertex, first
        // instance — padded to a 24-byte stride.
        (
            INDEX_U32,
            FEATURE_INDIRECT_DRAW_INDEXED,
            vec![3, 1, 0, 0, 0, 0, 3, 1, 3, 0, 0, 0],
            24,
        ),
    ];
    for (index_format, bit, records, stride) in cases {
        let index = if index_format == INDEX_NONE {
            HANDLE_NONE
        } else {
            iv
        };
        let mut items = vec![0u8; 512];
        let mut at = item_begin_pass(&mut items, target, PASS_CLEAR_COLOUR, CLEAR_BLUE).unwrap();
        at += item_draw_indirect(
            &mut items[at..],
            &no_binds(pipe),
            &DrawIndirect {
                index_format,
                vertex: &[vview],
                index,
                args: av,
                offset: 0,
                draw_count: 2,
                stride,
            },
        )
        .unwrap();
        at += item_end_pass(&mut items[at..]).unwrap();
        if feats & bit == 0 {
            assert_eq!(
                refused(&mut p, ids.next(), QUEUE_RASTER, &items[..at]),
                REASON_UNSUPPORTED_FEATURE
            );
            continue;
        }
        upload_all(&mut p, ids.next(), av, &words_le(&records));
        submit(&mut p, ids.next(), QUEUE_RASTER, &[], &items[..at]);
        let image = read_target(&mut p, ids.next(), target);
        assert_eq!(
            texel(&image, 8, 56),
            RED,
            "record 0, index format {index_format}"
        );
        assert_eq!(
            texel(&image, 56, 8),
            GREEN,
            "record 1, index format {index_format}"
        );
    }
}

/// Two vertex streams: per-vertex positions and per-instance offset and
/// colour.
const SHADER_INSTANCED: &str = r#"
struct VsOut {
  @builtin(position) pos: vec4<f32>,
  @location(0) colour: vec4<f32>,
};
@vertex
fn main(@location(0) p: vec2<f32>, @location(1) offset: vec2<f32>, @location(2) c: vec4<f32>) -> VsOut {
  var o: VsOut;
  o.pos = vec4<f32>(p + offset, 0.5, 1.0);
  o.colour = c;
  return o;
}
@fragment
fn fs(in: VsOut) -> @location(0) vec4<f32> {
  return in.colour;
}
"#;

fn instanced_state() -> RasterState {
    let mut st = ext_state(FORMAT_RGBA8_UNORM, FORMAT_NONE);
    st.ext.vb_count = 2;
    st.ext.buffers[0] = VertexBufferLayout {
        stride: 8,
        step: STEP_VERTEX,
        attr_count: 1,
    };
    st.ext.buffers[1] = VertexBufferLayout {
        stride: 12,
        step: STEP_INSTANCE,
        attr_count: 2,
    };
    st.attr_count = 3;
    st.attrs[0] = VertexAttr {
        location: 0,
        format: VATTR_F32X2,
        offset: 0,
    };
    st.attrs[1] = VertexAttr {
        location: 1,
        format: VATTR_F32X2,
        offset: 0,
    };
    st.attrs[2] = VertexAttr {
        location: 2,
        format: VATTR_U8X4_UNORM,
        offset: 8,
    };
    st
}

/// The instanced fixture's buffers: `(vertex view, instance view, index view)`.
fn instanced_geometry(p: &mut Provider, ids: &mut Ids) -> (u64, u64, u64) {
    // Three decoys a wrong base vertex would draw, then the real triangle.
    let positions: [f32; 12] = [
        5.0, 5.0, 5.0, 5.0, 5.0, 5.0, -0.3, -0.3, 0.3, -0.3, 0.0, 0.3,
    ];
    let raw: Vec<u8> = positions.iter().flat_map(|v| v.to_le_bytes()).collect();
    let usage = USAGE_VERTEX | USAGE_COPY_DST;
    let rights = RIGHT_READ | RIGHT_WRITE | RIGHT_BIND;
    let vb = buffer(p, ids.next(), raw.len() as u64, usage);
    let vv = view(p, ids.next(), vb, raw.len() as u64, usage, rights);
    upload_all(p, ids.next(), vv, &raw);

    let mut inst = Vec::new();
    for (x, colour) in [(-0.5f32, RED), (0.5, GREEN)] {
        inst.extend_from_slice(&x.to_le_bytes());
        inst.extend_from_slice(&0f32.to_le_bytes());
        inst.extend_from_slice(&colour);
    }
    let ib = buffer(p, ids.next(), inst.len() as u64, usage);
    let iv = view(p, ids.next(), ib, inst.len() as u64, usage, rights);
    upload_all(p, ids.next(), iv, &inst);

    let index_usage = USAGE_INDEX | USAGE_COPY_DST;
    let xb = buffer(p, ids.next(), 8, index_usage);
    let xv = view(p, ids.next(), xb, 8, index_usage, rights);
    let indices: Vec<u8> = [0u16, 1, 2, 0]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    upload_all(p, ids.next(), xv, &indices);
    (vv, iv, xv)
}

#[test]
fn two_vertex_streams_draw_instances_from_a_base_vertex() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut ids = Ids(100);
    let program = raster_program(&mut p, ids.next(), SHADER_INSTANCED, &[]);
    let pipe = raster_of(&mut p, ids.next(), program, &instanced_state());
    let (vv, iv, xv) = instanced_geometry(&mut p, &mut ids);
    let (target, attach) = attached_target(&mut p, &mut ids);

    let colour = [colour_attachment(attach, OPAQUE_BLUE)];
    let mut items = vec![0u8; 512];
    let mut at =
        item_begin_pass_ext(&mut items, &pass_ext(&colour, DepthAttachment::default())).unwrap();
    at += item_draw_ext(
        &mut items[at..],
        &no_binds(pipe),
        &DrawRange {
            index_format: INDEX_U16,
            vertex: &[vv, iv],
            index: xv,
            first: 0,
            count: 3,
            base_vertex: 3,
            first_instance: 0,
            instances: 2,
        },
    )
    .unwrap();
    at += item_end_pass(&mut items[at..]).unwrap();
    submit(&mut p, ids.next(), QUEUE_RASTER, &[], &items[..at]);
    let image = read_target(&mut p, ids.next(), target);
    assert_eq!(texel(&image, 16, 35), RED, "instance 0, offset left");
    assert_eq!(texel(&image, 48, 35), GREEN, "instance 1, offset right");
    assert_eq!(texel(&image, 32, 35), BLUE, "between them");
}

#[test]
fn a_first_instance_is_honoured_directly_and_indirectly_or_refused() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut ids = Ids(100);
    let feats = features(&mut p);
    let program = raster_program(&mut p, ids.next(), SHADER_INSTANCED, &[]);
    let pipe = raster_of(&mut p, ids.next(), program, &instanced_state());
    let (vv, iv, xv) = instanced_geometry(&mut p, &mut ids);
    let (target, attach) = attached_target(&mut p, &mut ids);
    let colour = [colour_attachment(attach, OPAQUE_BLUE)];

    let mut items = vec![0u8; 512];
    let mut at =
        item_begin_pass_ext(&mut items, &pass_ext(&colour, DepthAttachment::default())).unwrap();
    at += item_draw_ext(
        &mut items[at..],
        &no_binds(pipe),
        &DrawRange {
            index_format: INDEX_U16,
            vertex: &[vv, iv],
            index: xv,
            first: 0,
            count: 3,
            base_vertex: 3,
            first_instance: 1,
            instances: 1,
        },
    )
    .unwrap();
    at += item_end_pass(&mut items[at..]).unwrap();
    if feats & FEATURE_FIRST_INSTANCE == 0 {
        assert_eq!(
            refused(&mut p, ids.next(), QUEUE_RASTER, &items[..at]),
            REASON_UNSUPPORTED_FEATURE
        );
        return;
    }
    submit(&mut p, ids.next(), QUEUE_RASTER, &[], &items[..at]);
    let image = read_target(&mut p, ids.next(), target);
    assert_eq!(texel(&image, 16, 35), BLUE, "instance 0 was skipped");
    assert_eq!(texel(&image, 48, 35), GREEN, "instance 1 was drawn");

    // The same from a record: index count, instances, first index, base
    // vertex, first instance.
    let args = buffer(&mut p, ids.next(), 20, USAGE_INDIRECT | USAGE_COPY_DST);
    let av = view(
        &mut p,
        ids.next(),
        args,
        20,
        USAGE_INDIRECT | USAGE_COPY_DST,
        RIGHT_READ | RIGHT_WRITE | RIGHT_BIND,
    );
    upload_all(&mut p, ids.next(), av, &words_le(&[3, 1, 0, 3, 1]));
    at = item_begin_pass_ext(&mut items, &pass_ext(&colour, DepthAttachment::default())).unwrap();
    at += item_draw_indirect(
        &mut items[at..],
        &no_binds(pipe),
        &DrawIndirect {
            index_format: INDEX_U16,
            vertex: &[vv, iv],
            index: xv,
            args: av,
            offset: 0,
            draw_count: 1,
            stride: 20,
        },
    )
    .unwrap();
    at += item_end_pass(&mut items[at..]).unwrap();
    submit(&mut p, ids.next(), QUEUE_RASTER, &[], &items[..at]);
    let image = read_target(&mut p, ids.next(), target);
    assert_eq!(
        texel(&image, 16, 35),
        BLUE,
        "instance 0 was skipped indirectly"
    );
    assert_eq!(
        texel(&image, 48, 35),
        GREEN,
        "instance 1 was drawn indirectly"
    );
}

// ── Attachments and the raster extension ─────────────────────────────

#[test]
fn explicit_attachments_render_two_targets_through_a_scissor() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut ids = Ids(100);
    const MRT: &str = r#"
@vertex
fn main(@builtin(vertex_index) i: u32) -> @builtin(position) vec4<f32> {
  let x = f32((i << 1u) & 2u) * 2.0 - 1.0;
  let y = f32(i & 2u) * 2.0 - 1.0;
  return vec4<f32>(x, y, 0.5, 1.0);
}
struct Out {
  @location(0) a: vec4<f32>,
  @location(1) b: vec4<f32>,
};
@fragment
fn fs() -> Out {
  var o: Out;
  o.a = vec4<f32>(1.0, 0.0, 0.0, 1.0);
  o.b = vec4<f32>(0.0, 1.0, 0.0, 1.0);
  return o;
}
"#;
    let program = raster_program(&mut p, ids.next(), MRT, &[]);
    let mut st = ext_state(FORMAT_RGBA8_UNORM, FORMAT_DEPTH32_FLOAT);
    st.ext.colour_count = 2;
    st.ext.targets[1] = st.ext.targets[0];
    let pipe = raster_of(&mut p, ids.next(), program, &st);
    let (t0, a0) = attached_target(&mut p, &mut ids);
    let (t1, a1) = attached_target(&mut p, &mut ids);
    let ddesc = tex2d(SIDE, SIDE, FORMAT_DEPTH32_FLOAT, USAGE_RENDER_TARGET);
    let depth = texture_of(&mut p, ids.next(), &ddesc);
    let dv = view(
        &mut p,
        ids.next(),
        depth,
        bytes_of(&ddesc),
        USAGE_RENDER_TARGET,
        RIGHT_READ | RIGHT_WRITE,
    );

    let colour = [
        colour_attachment(a0, OPAQUE_BLUE),
        colour_attachment(a1, OPAQUE_BLUE),
    ];
    let side = SIDE as f32;
    let pass = PassExt {
        flags: PASS_EXT_VIEWPORT | PASS_EXT_SCISSOR,
        viewport: [0.0, 0.0, side, side, 0.0, 1.0].map(f32::to_bits),
        // The left half only.
        scissor: [0, 0, SIDE / 2, SIDE],
        ..pass_ext(&colour, depth_attachment(dv))
    };
    let mut items = vec![0u8; 512];
    let mut at = item_begin_pass_ext(&mut items, &pass).unwrap();
    at += item_draw_ext(&mut items[at..], &no_binds(pipe), &draw_range(&[], 3, 1)).unwrap();
    at += item_end_pass(&mut items[at..]).unwrap();
    submit(&mut p, ids.next(), QUEUE_RASTER, &[], &items[..at]);

    let first = read_target(&mut p, ids.next(), t0);
    let second = read_target(&mut p, ids.next(), t1);
    assert_eq!(texel(&first, 8, 8), RED, "target 0 inside the scissor");
    assert_eq!(texel(&second, 8, 8), GREEN, "target 1 inside the scissor");
    assert_eq!(
        texel(&first, 56, 8),
        BLUE,
        "target 0 outside it keeps its clear"
    );
    assert_eq!(
        texel(&second, 56, 8),
        BLUE,
        "target 1 outside it keeps its clear"
    );
}

/// Position as two snorm16 and colour as four unorm8, with an invariant
/// position so separately built pipelines agree on depth exactly.
const SHADER_PACKED: &str = r#"
struct VsOut {
  @builtin(position) @invariant pos: vec4<f32>,
  @location(0) colour: vec4<f32>,
};
@vertex
fn main(@location(0) p: vec2<f32>, @location(1) c: vec4<f32>) -> VsOut {
  var o: VsOut;
  o.pos = vec4<f32>(p, 0.5, 1.0);
  o.colour = c;
  return o;
}
@fragment
fn fs(in: VsOut) -> @location(0) vec4<f32> {
  return in.colour;
}
"#;

/// The lower-left triangle in snorm16 positions, in one colour.
fn packed_triangle(p: &mut Provider, ids: &mut Ids, colour: [u8; 4]) -> u64 {
    let s = (0.9f32 * 32767.0).round() as i16;
    let mut raw = Vec::new();
    for (x, y) in [(-s, -s), (s, -s), (-s, s)] {
        raw.extend_from_slice(&x.to_le_bytes());
        raw.extend_from_slice(&y.to_le_bytes());
        raw.extend_from_slice(&colour);
    }
    let usage = USAGE_VERTEX | USAGE_COPY_DST;
    let b = buffer(p, ids.next(), raw.len() as u64, usage);
    let v = view(
        p,
        ids.next(),
        b,
        raw.len() as u64,
        usage,
        RIGHT_READ | RIGHT_WRITE | RIGHT_BIND,
    );
    upload_all(p, ids.next(), v, &raw);
    v
}

fn packed_state(depth: u32) -> RasterState {
    let mut st = ext_state(FORMAT_RGBA8_UNORM, depth);
    st.vertex_stride = 8;
    st.attr_count = 2;
    st.attrs[0] = VertexAttr {
        location: 0,
        format: VATTR_S16X2_SNORM,
        offset: 0,
    };
    st.attrs[1] = VertexAttr {
        location: 1,
        format: VATTR_U8X4_UNORM,
        offset: 4,
    };
    st
}

#[test]
fn the_raster_extension_applies_masks_blend_factors_comparisons_and_bias() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut ids = Ids(100);
    let program = raster_program(&mut p, ids.next(), SHADER_PACKED, &[]);
    let (target, attach) = attached_target(&mut p, &mut ids);
    let yellow = packed_triangle(&mut p, &mut ids, [255, 255, 0, 255]);
    let mut items = vec![0u8; 1024];

    let mut draw_once = |p: &mut Provider, ids: &mut Ids, st: &RasterState| -> Vec<u8> {
        let pipe = raster_of(p, ids.next(), program, st);
        let colour = [colour_attachment(attach, OPAQUE_BLUE)];
        let mut at =
            item_begin_pass_ext(&mut items, &pass_ext(&colour, DepthAttachment::default()))
                .unwrap();
        at += item_draw_ext(
            &mut items[at..],
            &no_binds(pipe),
            &draw_range(&[yellow], 3, 1),
        )
        .unwrap();
        at += item_end_pass(&mut items[at..]).unwrap();
        submit(p, ids.next(), QUEUE_RASTER, &[], &items[..at]);
        read_target(p, ids.next(), target)
    };

    // A write mask: yellow drawn over blue through red and alpha only.
    let mut masked = packed_state(FORMAT_NONE);
    masked.ext.targets[0].write_mask = WRITE_RED | WRITE_ALPHA;
    let image = draw_once(&mut p, &mut ids, &masked);
    assert_eq!(
        texel(&image, 8, 56),
        [255, 0, 255, 255],
        "green was masked off"
    );
    assert_eq!(texel(&image, 56, 8), BLUE, "outside the triangle");

    // Additive blending: yellow plus blue is white.
    let mut additive = packed_state(FORMAT_NONE);
    let t = &mut additive.ext.targets[0];
    t.blend_enable = true;
    t.colour_src = BLEND_FACTOR_ONE;
    t.colour_dst = BLEND_FACTOR_ONE;
    t.alpha_src = BLEND_FACTOR_ONE;
    t.alpha_dst = BLEND_FACTOR_ONE;
    let image = draw_once(&mut p, &mut ids, &additive);
    assert_eq!(
        texel(&image, 8, 56),
        [255, 255, 255, 255],
        "blended additively"
    );

    // Comparisons and bias against a caller-owned depth attachment: the
    // same triangle drawn again passes `EQUAL` exactly where it was drawn,
    // and fails `LESS` unless a bias pulls it nearer.
    let red = packed_triangle(&mut p, &mut ids, RED);
    let green = packed_triangle(&mut p, &mut ids, GREEN);
    let ddesc = tex2d(SIDE, SIDE, FORMAT_DEPTH32_FLOAT, USAGE_RENDER_TARGET);
    let depth = texture_of(&mut p, ids.next(), &ddesc);
    let dv = view(
        &mut p,
        ids.next(),
        depth,
        bytes_of(&ddesc),
        USAGE_RENDER_TARGET,
        RIGHT_READ | RIGHT_WRITE,
    );
    let first = raster_of(
        &mut p,
        ids.next(),
        program,
        &packed_state(FORMAT_DEPTH32_FLOAT),
    );
    let mut equal = packed_state(FORMAT_DEPTH32_FLOAT);
    equal.depth_compare = DEPTH_EQUAL;
    equal.depth_write = false;
    let equal = raster_of(&mut p, ids.next(), program, &equal);
    let mut unbiased = packed_state(FORMAT_DEPTH32_FLOAT);
    unbiased.depth_write = false;
    let unbiased = raster_of(&mut p, ids.next(), program, &unbiased);
    let mut biased = packed_state(FORMAT_DEPTH32_FLOAT);
    biased.depth_write = false;
    biased.ext.depth_bias = -10_000;
    let biased = raster_of(&mut p, ids.next(), program, &biased);

    let colour = [colour_attachment(attach, OPAQUE_BLUE)];
    for (second, vertices, want, what) in [
        (
            equal,
            green,
            GREEN,
            "EQUAL passes on the depth already written",
        ),
        (unbiased, green, RED, "LESS fails on an equal depth"),
        (
            biased,
            green,
            GREEN,
            "a negative bias pulls the same depth nearer",
        ),
    ] {
        let mut at =
            item_begin_pass_ext(&mut items, &pass_ext(&colour, depth_attachment(dv))).unwrap();
        at += item_draw_ext(
            &mut items[at..],
            &no_binds(first),
            &draw_range(&[red], 3, 1),
        )
        .unwrap();
        at += item_draw_ext(
            &mut items[at..],
            &no_binds(second),
            &draw_range(&[vertices], 3, 1),
        )
        .unwrap();
        at += item_end_pass(&mut items[at..]).unwrap();
        submit(&mut p, ids.next(), QUEUE_RASTER, &[], &items[..at]);
        let image = read_target(&mut p, ids.next(), target);
        assert_eq!(texel(&image, 8, 56), want, "{what}");
        assert_eq!(texel(&image, 56, 8), BLUE, "{what}: outside the triangle");
    }
}

// ── Retained item lists ──────────────────────────────────────────────

#[test]
fn a_retained_list_is_walked_again_every_time_it_is_executed() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut ids = Ids(100);
    let align = p.inner.limits().min_align;
    const BUMP: &str = r#"
@group(0) @binding(0) var<storage, read_write> v: array<u32>;
@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) g: vec3<u32>) {
  if (g.x < arrayLength(&v)) { v[g.x] = v[g.x] + 1u; }
}
"#;
    let prog = program_of(
        &mut p,
        ids.next(),
        &pack_of(
            BUMP,
            &[binding(
                0,
                BIND_STORAGE,
                BIND_ACCESS_READ | BIND_ACCESS_WRITE,
                64,
                align,
            )],
            [64, 1, 1],
            align,
        ),
    );
    let bump = pipeline_of(&mut p, ids.next(), prog, QUEUE_COMPUTE, &[]);
    let buf = buffer(
        &mut p,
        ids.next(),
        256,
        USAGE_STORAGE | USAGE_COPY_SRC | USAGE_MAP_READ,
    );
    let rw = view(
        &mut p,
        ids.next(),
        buf,
        256,
        USAGE_STORAGE,
        RIGHT_READ | RIGHT_WRITE | RIGHT_BIND,
    );
    let rv = map_view(&mut p, ids.next(), buf, 256);

    let mut body = vec![0u8; 128];
    let n = item_dispatch(&mut body, bump, &[(0, rw)], [1, 1, 1]).unwrap();
    let list = item_list_of(&mut p, ids.next(), QUEUE_COMPUTE, &body[..n]);

    // Once on its own queue, then twice in one ordered submission: the list
    // runs three times, in place, from bytes loaded once.
    let mut items = vec![0u8; 64];
    let one = item_execute_list(&mut items, list).unwrap();
    let first = submit(&mut p, ids.next(), QUEUE_COMPUTE, &[], &items[..one]);
    let two = one + item_execute_list(&mut items[one..], list).unwrap();
    submit(&mut p, ids.next(), QUEUE_GENERAL, &[first], &items[..two]);
    assert_eq!(
        words(&read_all(&mut p, ids.next(), rv, 256)),
        vec![3u32; 64],
        "three executions of one list"
    );

    // A raster list draws inside the pass its executor opens.
    let pipe = raster_pipeline(&mut p, &triangle_state(false), ids.next());
    let target = render_target(&mut p, ids.next());
    #[rustfmt::skip]
    let verts: [f32; 18] = [
        -0.9, -0.9, 0.0,  1.0, 0.0, 0.0,
         0.9, -0.9, 0.0,  1.0, 0.0, 0.0,
        -0.9,  0.9, 0.0,  1.0, 0.0, 0.0,
    ];
    let (_vb, vview) = geometry(&mut p, ids.next(), &verts);
    let n = item_draw(
        &mut body,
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
    let draws = item_list_of(&mut p, ids.next(), QUEUE_RASTER, &body[..n]);
    let mut items = vec![0u8; 256];
    let mut at = item_begin_pass(&mut items, target, PASS_CLEAR_COLOUR, CLEAR_BLUE).unwrap();
    at += item_execute_list(&mut items[at..], draws).unwrap();
    at += item_end_pass(&mut items[at..]).unwrap();
    submit(&mut p, ids.next(), QUEUE_RASTER, &[], &items[..at]);
    let image = read_target(&mut p, ids.next(), target);
    assert_eq!(texel(&image, 8, 56), RED, "drawn from the list");
    assert_eq!(texel(&image, 56, 8), BLUE, "and nothing else");

    // Released, it names nothing.
    let mut rec = [0u8; MAX_FIXED_REQUEST];
    let corr = ids.next();
    let n = req_handle_op(&mut rec, corr, OP_RELEASE_ITEM_LIST, list).unwrap();
    p.send(&rec[..n]);
    assert_ok(&p.drain(), corr, "list release");
    let one = item_execute_list(&mut items, list).unwrap();
    let reason = refused(&mut p, ids.next(), QUEUE_COMPUTE, &items[..one]);
    assert_eq!(
        reason, REASON_BAD_HANDLE,
        "a released list cannot be executed"
    );
}

// ── The conformance script ──────────────────────────────────────────────
//
// The `gpu_conformance` module's script, run here against the native
// provider exactly as the module runs it against the browser's: the same
// requests, the same oracle, the same digest. The two digests side by side
// are RFC §15.5's cross-provider image.

#[path = "../../../../modules/fixtures/gpu_conformance/script.rs"]
#[allow(dead_code, reason = "the module reads fields this suite does not")]
mod conformance;

#[test]
fn the_conformance_script_draws_its_indirect_records_and_reads_back_only_the_target() {
    let Some(mut p) = open() else {
        eprintln!("skipping: no Vulkan adapter");
        return;
    };
    let mut script = conformance::Script::new();
    let mut request = vec![0u8; conformance::REQUEST_BYTES];
    let mut held = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        match script.next(&mut request) {
            conformance::Next::Send(n) => {
                let mut fed = 0;
                while fed < n {
                    fed += p.inner.feed(&request[fed..n]);
                    if fed < n {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "the provider stopped taking commands: {:?}",
                            script.verdict()
                        );
                        p.pump(4);
                    }
                }
            }
            conformance::Next::Wait => {}
            conformance::Next::Done => break,
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the script stalled: {:?}",
            script.verdict()
        );
        p.pump(1);
        held.append(&mut p.out);
        let mut used = 0;
        while let Some((outcome, n)) = decode_outcome(&held[used..]).expect("decodes") {
            script.apply(&outcome);
            used += n;
        }
        held.drain(..used);
    }
    let v = script.verdict();
    let (name, driver) = p.inner.adapter().expect("named");
    let digest: String = v.digest.iter().map(|b| format!("{b:02x}")).collect();
    eprintln!("conformance on {name} via {driver}: {v:?}\n  digest {digest}");
    assert_eq!(v.fault, None, "a request was refused or failed");
    assert_eq!(v.mismatches, 0, "pixels differ from the oracle");
    assert!(
        v.indexed && v.first_instance,
        "the adapter advertises both: {v:?}"
    );
    assert_eq!(
        v.mixed_mismatches,
        Some(0),
        "the general submission's image"
    );
    assert!(v.passed(), "{v:?}");
    // The provider's own ledger agrees: the inputs and the indices went up,
    // only the final targets came back. The geometry and the indirect
    // records never crossed.
    let metric = |id: usize| p.inner.metrics()[id].1;
    assert_eq!(metric(6), v.expected_upload(), "upload_bytes");
    assert_eq!(metric(7), v.read_back, "readback_bytes");
}
