# Fluxor Module Architecture

Core architecture and runtime principles for the module graph.

## Table of Contents

1. [Principles](#principles)
2. [Module Interface Contract](#module-interface-contract)
3. [Ports and Content Contracts](#ports-and-content-contracts)
4. [Runtime and Memory Safety Invariants](#runtime-and-memory-safety-invariants)
5. [Operational Conventions](#operational-conventions)
6. [Runtime Graph Model](#runtime-graph-model)

---

## Principles

These principles codify the runtime contracts that keep the async, poll-based
graph stable under backpressure and real-time constraints.

### 1) Progress is defined by successful external effects

**Rule:** A module must only advance its internal timeline/state when it has
successfully committed the corresponding output (or consumed the corresponding
input).

- Sources (sequencer): time advances only when the current value has been
  delivered.
- Sinks (I2S): audio time advances only when a buffer has been accepted/pushed.

**Rationale:** Prevents drift when channels backpressure or DMA is busy.

**Pattern:** Keep an explicit `delivered_*` marker and gate all "advance" logic
on it.

---

### 2) Output messages must be atomic at the channel layer

**Rule:** Every edge has a declared message unit (frame size). Modules must
never rely on multi-call assembly of one message unless the channel guarantees
atomicity.

- Control edges should use fixed-size messages (prefer 32-bit or 64-bit).
- Audio edges should use fixed-size frames (typically 4 bytes per stereo sample).

**Rationale:** Partial writes/reads introduce variable delivery time which
becomes timing jitter.

**Do:**
- Use 4-byte control messages (`u32`) instead of 2-byte (`u16`) if the channel
  implementation is word-based.
- If partials are possible, implement a full message reassembly buffer and do
  not advance time while assembling.

**Don't:**
- Send 2 bytes and "hope" they arrive together.

---

### 3) Timebase selection: control-rate timing must not depend on call frequency

**Rule:** Any module that schedules events must compute time deltas from a
monotonic clock, not from "number of steps" or "assumed poll rate".

**Rationale:** A module is stepped when something it waits on changes, not
at a rate: how often it steps varies with load, traffic and logging.

**Preferred:**
- `micros()` monotonic if available.
- Otherwise `millis()` with careful quantisation handling and jitter mitigation.

**Design note:** If you only have `millis()`, treat 1 ms as your minimum
scheduling quantum and avoid patterns that amplify that jitter (partial message
delivery, heavy logging).

---

### 4) Timer start is anchored to event commitment

**Rule:** If an event's duration is defined as "N ms after value X is delivered",
the timer must be initialised at the moment X is delivered, not at module
creation and not at the next `module_step`.

**Rationale:** Prevents "first event too long" and start-up skew.

**Pattern:** On first successful write, set `timing_init = 1`, set `last_tick =
now`, clear accumulators.

---

### 5) Explicit backpressure contract

**Rule:** Every module must define and obey its backpressure policy:
- Source modules: must not generate faster than downstream can accept.
- Transform modules: must not consume input unless they can eventually emit
  output (or they must buffer internally).
- Sink modules: must handle starvation deterministically (e.g., write silence)
  and record it.

**Rationale:** Prevents hidden buffering, drift, and audio artefacts.

**Examples:**
- Sequencer: if output is blocked, do not advance note time.
- Oscillator: if output is blocked, do not advance phase (or restore and
  advance only for frames actually written).

---

### 6) "Audio time" and "control time" must be decoupled

**Rule:** Control updates must not be delivered via the same mechanisms that can
be delayed by audio streaming pressure unless you explicitly accept jitter.

**Rationale:** If control messages share a congested channel with audio frames,
note changes will wobble.

**Recommendation:**
- Separate control and audio channels.
- Keep control messages small and atomic.
- Prefer latest-wins semantics for control (see next rule).

---

### 7) Control edges should be latest-wins, not queue-accurate

**Rule:** Frequency/parameter controls should generally be treated as state
(latest value), not events (every value must be processed).

**Rationale:** If control changes queue up, you get delayed parameter jumps.

**Implementation options:**
- Channel overwrites (single-slot mailbox).
- Drain loop: read all available control messages each step, keep only the most
  recent.

**Control contract (no mailbox channels):**
- Controls flow over normal pipe channels.
- Each control consumer must drain all pending control messages each step and
  apply only the most recent value.
- Producers should emit atomic-sized control messages (prefer `u32`) to avoid
  partial delivery and reassembly.

---

### 8) Logging must be treated as a real-time hazard

**Rule:** Logging inside `module_step` must be rate-limited and never on the hot
path for audio/control scheduling.

**Rationale:** Logging changes timing, increases contention, and creates jitter
that looks like "mysterious audio bugs".

**Policy:**
- Compile-time feature gate, or
- Throttle to ≥100 ms, or
- Log only transitions (starve events, partial writes, state changes).

---

### 9) Memory ordering around DMA and shared buffers is mandatory

**Rule:** If the producer writes a buffer and then signals/pushes it to DMA via
syscalls, it must issue the appropriate fence before the syscall that makes the
buffer visible to DMA.

**Rationale:** Prevents "identical but distorted" style bugs from stale cache or
reordering.

**Pattern:** `compiler_fence(SeqCst)` (or stronger platform fence if needed)
immediately before push.

---

### 10) Define module "step semantics" precisely

**Rule:** `module_step` must satisfy:
- Non-blocking: bounded work per call.
- Deterministic: no unbounded loops over variable input unless capped.
- Idempotent under retry: if an output write partially succeeds, the retry must
  produce identical remaining bytes and correct timeline progression.

**Rationale:** Makes composition safe and prevents phase/time corruption.

**Burst stepping:** Returning `2` (Burst) requests immediate re-step within the
same pass. The scheduler bounds the burst by a time deadline (the module's
declared burst deadline, or the step deadline times a fixed multiplier) and by
the domain budget, so each individual burst step must still satisfy all the
rules above; Burst does not relax the bounded work contract. It is a scheduling
hint for compute-heavy modules that can productively do multiple chunks per
pass (see [../guides/compute_heavy_modules.md](../guides/compute_heavy_modules.md)).

---

### 11) Observability is part of the module contract

**Rule:** Modules must expose enough runtime signal to diagnose flow and timing
issues without intrusive debug changes.

**Minimum expectation:**
- initialisation and error transitions are visible
- drop/starvation/backpressure counters are available where relevant
- periodic status reporting is optional but supported

**Rationale:** Async pipeline failures are often timing-sensitive and require
low-overhead operational visibility.

---

### 12) Capability boundaries must remain explicit

**Rule:** Foundation modules remain hardware-agnostic; driver modules may
use bus primitives, but both must keep syscall and port contracts explicit.

**Rationale:** This preserves portability of the foundation layer while
allowing hardware-specific driver modules to remain isolated and composable.

---

## Module Interface Contract

Source: `src/kernel/module/loader.rs`, `tools/src/modules.rs`

Modules are isolated runtime units with a stable kernel boundary.

### Lifecycle Shape

Each dynamic module follows this lifecycle:

1. The manifest states the instance's footprint (`module_facts!` at the
   crate root; the packer writes it into the signed manifest), so the loader
   reserves state without running module code.
2. `module_init(syscalls)`, the runtime's, is called once; a module declares
   none of its own.
3. `module_new(...)` binds channels, parses params, and initialises module state.
4. `module_step(state)` advances the state machine cooperatively.
5. Teardown comes with a graph rebuild, or with the release of the
   module's owner.

This contract keeps modules loadable, relocatable, and independent of
board-specific firmware code.

### Binary and Loader Contract

The runtime loader enforces a concrete module binary contract:

- Table magic: `FXMT`; module magic: `FXMD`
- Module ABI version must match loader expectation
- Exports are entry points only, the registry's `entry_point` list,
  resolved by FNV-1a hash: `module_new` and `module_step` (required),
  `module_init`, `module_pipeline_refill`, `module_post_tick_flush`,
  `module_drain`, `module_isr_entry`, `module_provider_dispatch` and
  `module_provider_selector`. `module.ld` keeps exactly these.
- Every static fact is in the signed manifest, never asked of the module:
  state, stack and arena bytes (`module_facts!`), the contracts it provides
  (`provider_contracts`), and the facts carried as header flag bits
  (`mailbox_safe`, `in_place_writer`, `deferred_ready`,
  `observes_owner_release`, `samples_pool`, plus `DRAIN` / `ISR` for the
  entry points it defines). A module whose manifest states no state size is
  refused at load.
- The header (`abi::wire::fmod::header`, 56 bytes of named fields) carries
  the module's ABI version and dataflow role, the code, data, export,
  schema and manifest sizes, the flag byte (below), and the type name
- Parameter schema and manifest payloads are embedded in the `.fmod` image
- The manifest section (`FXMF`) carries a SHA-256 integrity hash over
  code+data, an Ed25519 signature over that hash, and the signer's
  public-key fingerprint. The loader recomputes the hash at admission
  time and rejects any module whose bytes drift from the manifest
  (`IntegrityMismatch`); on an image with a signing root, a bad
  signature is rejected (`SignatureInvalid`) and an unsigned module runs
  gated or not at all. `fluxor modules sign` produces signed manifests; see
  [security.md](security.md) for the trust chain and
  [network_boot.md](network_boot.md) for the deployment-time use of the
  same signing key.

#### Header flags

The header's flag byte (`abi::wire::fmod::header::flag`, byte 7) carries
the module facts the kernel reads without asking the module. The packer
sets each from the manifest, or from the entry point being present:

| Bit | Fact | Meaning |
|-----|------|---------|
| 0 | `mailbox_safe` | Consumes from mailbox channels safely |
| 1 | `in_place_writer` | Transforms a mailbox record in place (`ACQUIRE_INPLACE`) |
| 2 | `deferred_ready` | Needs init time before its downstream runs |
| 3 | `DRAIN` | Exports `module_drain` (live reconfigure) |
| 4 | `ISR` | Exports `module_isr_entry` (`irq` mode) |
| 5 | `WASM_PAYLOAD` | The body is a wasm payload |
| 6 | `observes_owner_release` | A provider told when a consumer's owner is released ([reconfigure.md](reconfigure.md#releasing-an-owners-resources)) |
| 7 | `samples_pool` | A provider the resource ledger asks for a pool's in-use figure ([reconfigure.md](reconfigure.md#reporting-a-pool-the-provider-serves)) |

#### Position-independent data

A module image is placed at a load-time address, the loader applies no
relocations, and the image is mapped read-only and shared by every instance
of the module. So the image may contain no absolute address, and nothing in
it may be written.

**Read-only data without addresses works in every shape.** A `const` array, a
`const` slice (`pub const T: &[u8] = &[...]`), and a `static` — small or many
pages long, of bytes or of words, `pub` at the crate root or private — all
land in `.rodata` and are reached PC-relative (`adrp` plus page offset on
aarch64, a PC-relative literal on thumb, a fixed linear-memory offset on
wasm32). The packer keeps every module's code page-aligned and `.rodata` at
its linked offset from `.text`, so the `adrp` pair resolves at any load
address. Choose between `static` and `const` on Rust's terms (one copy with an
address versus a value inlined at each use), not on the loader's.

That holds because of how `fluxor modules build` compiles a module:
`--crate-type=staticlib -C relocation-model=pie` (`ropi` on Thumb). A module
is a leaf whose only exports are its `#[no_mangle]` entry points, and
`staticlib` makes every other item internal; `pie` makes even those entry
points non-preemptible. On Thumb, `pie` still leaves a function of another
crate (an SDK helper a generic SDK function calls from inside the module)
reachable through a GOT when LLVM calls it through a register, which it
does at `opt-level=z`; `ropi` reaches code and read-only data PC-relative
whoever defines them, so no call goes that way. A module, native or wasm,
compiles as one codegen unit (`-C codegen-units=1`), as the SDK rlibs do, so
its code does not depend on how rustc partitions the crate.
A `lib` built under `pic` would export every `pub` item reachable from the
crate root as preemptible, so code would reach each `pub static` through a
GOT entry: a link-time address the loader never relocates, in a `.got` the
packer does not carry. The read would fault, or, where the linker happened
to relax that particular access, work, so the defect would come and go with
instruction scheduling.

What is not safe is data that *contains* an address: a `const` array of
`&[u8]` or function pointers, and a `static` holding a reference — including a
single `&str`. Each reads a wrong address at run time, on every target.

A `match` that returns literals (`&str`, `&[u8]`, a `fn` pointer) is not
such data: LLVM would lower a dense one to a lookup table of the arms'
addresses — on 32-bit Arm at every optimisation level, on aarch64 at
`opt_level = "z"` — so `fluxor modules build` compiles every PIC module and
the crates it links with that conversion off
(`-C llvm-args=-switch-to-lookup=false`, `modules_build::PIC_LLVM_ARGS`).
The switch stays a switch: a jump table of PC-relative offsets or a run of
compares, with each arm forming its address in code. A module may name its
`[build] opt_level = "z"` for the size and keep such a `match`
(`modules/fixtures/switch_probe` holds that on every PIC ABI).

Hold tables of names in a `name_table!` (`crates/fluxor-rt/src/names.rs`):
the strings are one run of bytes with integer end offsets, built at compile
time, so the only address in play is the table's own. What the build still
refuses is named by symbol and section (`absolute pointers in TABLE in
.rodata.TABLE`).

**Writable statics are not supported, by design.** `static mut`, a static
with interior mutability (`AtomicU32`, `Cell`, `UnsafeCell`), and a
zero-initialised one (`.bss`, which the module linker script discards) have
nowhere to live: the image is read-only and one copy serves every instance.
Mutable state goes in the state block the kernel allocates from the
manifest's state size (`module_facts!`) and hands to every entry point.

`fluxor modules build` enforces all of this, in a lenient build as in a
strict one (each is an artefact that reads a wrong address, not a style
warning). Reading the object it compiled, it refuses, naming each offence:

- a section carrying an absolute relocation (a stored address, or an
  instruction pair that builds one from immediates);
- a symbol the code reaches through a GOT entry — with the build's flags only
  a static exported by name (`#[no_mangle]`, `#[export_name]`) that is not a
  table of bytes, for which rustc drops the local marking; drop the
  attribute from data the module reads;
- a writable static the code reaches, as above.

Two absolute-relocation shapes are exempt, recognised from the object's
structure rather than from a name, so neither can hide a table that code
reads:

- a data section nothing in the object references — a retention static,
  kept alive by the linker script and never loaded by code;
- a section that is exactly one `core::panic::Location` — one pointer at
  offset 0 to a `.rs` path of the length the next word states, then the
  line and column. Code passes it to the panic call, but its pointer is read
  only by a panic already under way.

A table code reads is reached by a relocation from that code and is never
exactly one `Location`, whatever it is named and whatever its strings end
in.

As a backstop for an ELF linked by any other route, packing refuses a linked
module holding an allocated section the image does not carry (anything but
`.text`, `.rodata`, `.data`, `.param_schema` — a `.got` above all).

#### Image size

`crates/fluxor-rt/module.ld` links a module's `.text`, `.rodata`, `.data` and
`.param_schema` into one region, whose length is the ABI's: `thumbv6m`,
`thumbv8m` and `aarch64` share the script, and `fluxor modules build`
defines its `LENGTH` (`--defsym=__fluxor_module_image_length=…`,
`modules_build::module_image_region_bytes`) as the largest
`MAX_MODULE_CODE_SIZE` (`src/kernel/config.rs`) of any target of the
catalog that loads the ABI — 1 MiB on aarch64 and thumbv8m, 384 KiB on
thumbv6m, whose one die is the RP2040. Code and read-only data draw on the
same region, so the room for tables is what the module's code, and the SDK
code it links, leave.

The region is what some runtime of the ABI can load, not an addressing
limit of any target. An image that fits links whatever its mix of code and
data; one that does not is refused by `fluxor modules build`, which names
the module, its size against the region, and where data of that size goes:

```text
module 'glyph_atlas': its image (code and constant data) is 1054344 B, 5768 B past the 1024 KiB (1048576 B) module image region, the most one module may link. ...
```

A module directory that carries its own `module.ld` is linked with that
script in place of the runtime's, and so with that script's region (the
symbol above, or a literal of its own).

Past the link, the loader refuses a module whose code segment (`.text` and
`.rodata` as packed) is over the target's `MAX_MODULE_CODE_SIZE`; `fluxor
build` refuses the same module first, on every target with a kernel
(`check_code_ceiling`), so a module within its ABI's region and past one
target's ceiling is refused at pack, for that target, by name.

Large data does not belong in the image. Every byte of it is linked into
each build of the module, hashed at admission, and the same for every
instance. A table, a model, a font or a compiled script that approaches the
region goes in a **program** instead (see [Programs](#programs)): the graph
names the file on the instance (`program:` / `programs:`), the packer places
it page-aligned in the node image beside the modules, and the module asks
`PROGRAM_INFO` where it is and reads it in place — no copy into module
state, no share of the image region, and a different file per instance if the
graph says so. Where `PROGRAM_INFO` answers address 0 (wasm), the module
reads the same bytes through `PROGRAM_READ`.

#### What a module cannot link

A module links against the module runtime (`crates/fluxor-rt/src/intrinsics.rs`) and no
other: no `core` panic machinery, no soft-float library, no
`compiler_builtins`. The runtime provides `memcpy`, `memmove`, `memset`,
`memcmp`; on 32-bit Arm the `__aeabi_*` integer division, 64-bit shift and
multiply, and `__clzsi2`; on AArch64 the 128-bit division helpers
(`__udivti3`, `__umodti3`, `__divti3`, `__modti3`); and the trap every
panic a module can reach ends in. Anything else the compiler reaches for is an undefined
symbol, and the module does not link.

| Construct | rp2040 | rp2350 | bcm2712 | Write instead |
|---|---|---|---|---|
| `f32` arithmetic | does not link (soft-float) | does not link (soft-float) — see below | native | scaled integers (fixed-point) |
| `f64` arithmetic | does not link | does not link | native | scaled integers (fixed-point) |
| `a / b`, `a % b` on any integer type, divisor not provably non-zero | does not link | does not link | does not link | a `NonZero*` divisor, or `checked_div` / `checked_rem` |
| signed `a / b`, `a % b` with zero ruled out | does not link | does not link | does not link | `checked_div` / `checked_rem`, or divide the magnitudes unsigned and restore the sign |
| `copy_from_slice` with lengths it cannot prove equal | links; a mismatch **faults** | links; a mismatch **faults** | links; a mismatch **faults** | a length the compiler can see, or a `zip` loop |
| `split_at` (and other panics that format a message) | does not link | does not link | does not link | `split_at_checked`, `get(..)` |
| slice index it cannot prove in bounds | links; a miss **faults** | links; a miss **faults** | links; a miss **faults** | `get(..)`, handling the miss |

`u128` and `i128` arithmetic — multiply, divide, remainder — links on every
target: 32-bit Arm expands it inline, AArch64 calls the runtime helpers. The
divide-by-zero rule above still applies to it.

Division is refused at link, and indexing is not, deliberately. Every integer
`/` and `%` carries a divide-by-zero panic (and signed division a `MIN / -1`
overflow panic) whose absence stops the build, so an author learns about the
case at the desk. A slice index is too common to refuse, so the runtime
answers its panic as it answers every panic: the module traps (`brk #imm`
on AArch64, `udf #imm` on Arm, `unreachable` on wasm) with the panic's
location in its argument registers, and the kernel's fault path logs
`module N panic at <file>:<line>:<col>`. A gated module is restarted by that
path; a privileged one ends the node through the kernel's own fault vector,
with its dump. Use `get(..)` wherever the index is not provably in range.

On rp2350 the kernel is built `thumbv8m.main-none-eabihf` but modules are
built `thumbv8m.main-none-eabi`, the soft-float ABI. The RP kernel does not
grant the coprocessor, so any VFP instruction a module reached would be a
NOCP UsageFault (CFSR bit 19) that parks the node — every module on the
board, not just its own. Under the hard-float ABI a module would reach them
without asking: `f32` lowers to VFP instructions and links, and every `f64`
passed between functions moves through VFP registers, so even a module that
supplied its own soft-float routines would fault. Under the soft-float ABI `f32`
is an undefined symbol at link, as on rp2040, and a module that needs
floating point brings its own `__aeabi_*` routines and runs. Nothing floating
crosses the module boundary, so the two ABIs never meet. The FPU stays off by
design: enabling it means lazy FP context stacking on every exception (72
more bytes on the kernel stack each time) and scrubbing the FP registers
between modules, for no module that needs it.

The build holds this table true: a check builds one module per construct
for each die and fails the moment any row stops matching, so a toolchain
upgrade that moves a row is caught the day it lands.

#### Lint gate

`fluxor ci` runs a `clippy (modules)` phase over every module source, with
the strict build's flags (`--crate-type=staticlib`, the target's relocation model,
the module's target and features) and `-D warnings`. Module
sources are not cargo workspace members, so the phase runs beside the
workspace `clippy` in a project that has both — fluxor's own included — and
in place of it in a fmod-only one. `fluxor ci -v` prints each failing
module's full diagnostic.

Two conventions it holds:

- An entry point that dereferences a pointer argument (`module_new`,
  `module_step`, a provider dispatch) is `pub unsafe extern "C" fn` with a
  `/// # Safety` section naming what the loader guarantees. The ABI is the
  same; host-side harnesses call it inside `unsafe { }` with a `SAFETY:`
  comment.
- A NUL-terminated log string is a `c"…"` literal passed as
  `c"…".as_ptr().cast()`, not `b"…\0".as_ptr()`.

Not every suggestion is safe to take: clippy's `contains` rewrite of a byte
search lowers to `core::slice::memchr`, which the strict link refuses —
write the loop (`iter().all(|&c| c != x)`) instead.

#### Stack depth

A module steps on a stack it did not size — the kernel's on an RP part, where
every ungated module steps in turn on one stack; a stack in its own private
region when it is gated — so the composer admits its depth before a device
runs it. `fluxor modules build` measures it: the compile emits the assembly
beside the object, and the build walks the call graph from every `module_*`
entry point, summing each function's frame along the deepest path. The
`.fmod` manifest carries the figure, and `fluxor modules build -v` prints it
with the path that sets it.

| What the walk reads | How |
|---|---|
| Frames | 32-bit Arm: the `.save`/`.vsave`/`.pad` unwind directives, exactly. aarch64: the stack-pointer decrements |
| Calls, tail calls | A call stacks the callee on the caller's frame; a tail call replaces it |
| Indirect calls | Charged the deepest function whose address the module takes, one level deep; a taken function is also an entry point, since it is usually a callback the kernel calls. The rest of an indirect call's reach is the kernel, whose frames are the stack's reserve |
| No bound | Recursion, a frame sized at run time, a call outside the module: no figure is recorded |

Where the walk has no bound, or reaches less than the author knows the module
needs — a provider it calls that calls back, inline assembly that moves the
stack pointer — the module declares it:

```rust
fluxor_rt::module_facts! {
    state: ModuleState,
    stack: if cfg!(fluxor_abi = "aarch64") { 16 * 1024 } else { 5 * 1024 },
}
```

A declaration is a floor: the manifest records the larger of it and the
measurement, and a declaration below the measurement fails the build. The
composer refuses a graph on an RP target whose deepest module does not fit
the stack (see [The RP stack](hal_architecture.md#the-rp-stack)), or that
carries a module with no figure; it sizes a gated module's private region for
its depth, and on an MMU target refuses an isolated module deeper than
`[isolation] isolated_stack_kb`. The scheduler fences each
step at the admitted depth on the device — 128 painted bytes below it — and
faults a module whose frames write into the fence, which is what catches the
paths the walk does not follow.

Large locals are the usual cause of a deep path, and the compiler names them:
`rustc -C remark=stack-frame-layout -C debuginfo=2` lists every stack slot
with the variables it holds (`-C llvm-args=-no-stack-coloring` separates
slots that share storage). A value built by `new()` and assigned into state is
staged on the stack first; assigning from a `const` copies it in place.

A module links four crates, built once per module ABI by `fluxor modules
build` and passed to every module compile with `--extern`:

```rust
#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use fluxor_abi as abi;
use abi::SyscallTable;
use fluxor_rt::*;
use fluxor_sdk::crypto::sha256::*; // only what the module calls
use fluxor_contracts::graph::{self, plan}; // a module that composes a graph
```

- `fluxor_abi` is the ABI and nothing else: `kernel_abi` (core primitives),
  `contracts/` (portable contracts such as `hal/`, `net/`,
  `storage/`, `key_vault`), `internal/` (kernel-private orchestration),
  `platform/` (chip-specific raw register bridges), `wire`, `config` and the
  generated `registry`. Every opcode lives in exactly one layer file and
  consumers import it by its real path; it alone is hashed into the
  ABI-surface digest. [abi_layers.md](abi_layers.md) is the public
  reference for the layering rules.
- `fluxor_rt` is the module runtime: the syscall wrappers, the PIC compiler
  intrinsics, the panic handler, and the macros a module invokes by path —
  `fluxor_rt::define_params!` (parameter schema and TLV reader),
  `fluxor_rt::name_table!`, `fluxor_rt::module_facts!` (the module's
  state, arena and stack, which the packer writes into the manifest) and
  `fluxor_rt::wasm_entry!()` (the wasm entry glue, at the end of the root).
- `fluxor_sdk` is library code: crypto, DNSSEC validation, the GPU device
  model and the cores more than one module runs.
- `fluxor_contracts` is the vocabulary and the codecs the kernel and the
  tools share: the composed-graph codec and composer (`graph`, `graph::plan`),
  ring sizing, the params TLV, the state-arena carve rule. A module that
  places a graph at run time (a live add, a workload CREATE) composes and
  encodes it with these, so the bytes it sends are the bytes the kernel
  admits by. It is built with its `alloc` feature off, since a module has
  no global allocator: `graph::encode_into` over the module's own buffer
  and the slice passes (`plan::fan_pass`, `plan::record_mailboxes`,
  `plan::order`, `plan::rings`) are there; `graph::encode`, `plan::compose`
  and `plan::plan`, which return vectors, are not.

The contracts crate also serves the kernel and the tools, which format
errors and look names up in tables of strings — data a position-independent
module may not carry (see "Position-independent data"). So it is held to
the module rules as each module links it: the build reads what the link
kept of it (`--print-gc-sections`) and refuses a module that reaches a table
of pointers there, naming the crate, where the other three crates are
checked whole when they are built. Its stack is walked with the module's.

No module mounts their source with `#[path]` or `include!`; the `sdk-mount`
hygiene rule refuses it, for all four crates. A module elsewhere links the
same crates, built from the trees `fluxor sync` stages under
`target/fluxor/`.

**A module has one of two implementation kinds.** Code: a `.fmod` the
kernel loads. Host provider: an executable the host runs, declared by the
manifest's `[host_provider]` table; the build writes the instance's
implementation record (`fluxor_contracts::host_provider`: the provider, its
binary pin, its channels and the module ports they carry, the contracts it
serves, its argument) into its params, and the kernel hands the module to
the host's host-provider hook instead of the loader. Since there is no
`.fmod` to embed a `define_params!` schema into, a host-provider module
declares its parameter schema in the manifest TOML under a `[[params]]`
section; its params reach the provider as words of its argument.

Native manifests live under `modules/platform/<platform>/<name>/`,
with `<host>/` for one host OS's APIs and `host/` for host-OS-agnostic
pure-Rust modules. The Rust implementation sits in
`src/platform/<platform>/<name>.rs`. Native vs PIC is a
deployment distinction (linked-in vs loaded-at-runtime), not a
selection one: `stacks/*.toml` route logical surfaces to either kind
transparently.

See [abi_layers.md](abi_layers.md) for the schema, validation rules
(unknown-key/range/required), the runtime-feature cross-check, and
the full module-categories layout. The kernel itself sees only the
resulting TLV bytes; native vs PIC is invisible at the wire layer.

See `src/kernel/module/loader.rs`, `crates/fluxor-rt/module.ld`, and
`tools/src/modules.rs` for the loader, linker script, and pack tool.

### Programs

A graph can give a module instance data of its own — a compiled script, a
model, a lookup table — without putting it in params or in the module's
code. The instance names it with `program:` (one) or `programs:` (a list);
each is a `${file:<path>}` spec, a bare path, or a map with `file`, an
optional `kind` (a name, carried as its FNV-1a hash) and an optional
`format` (64 hex digits, a digest the producer names its format by):

```yaml
modules:
  - name: scorer
    type: model_runner
    programs:
      - "${file:models/a.bin}"
      - { file: models/b.bin, kind: weights, format: "<64 hex digits>" }
```

The packer (`tools/src/modules.rs::collect_programs`,
`build_program_section`) places the programs in a **program section**
after the module table, on the first 4 KiB boundary past it; the table
header's first reserved word (bytes 10..14) holds the section's offset
from the table start. The section is part of the modules region of a
node image, so the image digest, and a node-image signature, cover it.
Its layout is `kernel_abi::program`: a 16-byte header (`FXPG`), one
64-byte entry per program naming its owner, slot, kind, offset, size,
format and its owner's region, then the data. Each owner's programs share
one region that starts on a 4 KiB boundary and is a whole number of
32-byte granules, so no two owners share a page.

An owner is a module type and the instance's ordinal among modules of
that type in graph order; a program's slot is its position in the list.
The kernel finds a caller's programs from which module is running, so a
module can only read its own:

| Opcode | Use |
|---|---|
| `PROGRAM_INFO` (`0x002B`) | `arg[0]` = slot in; out (`program::INFO_LEN` bytes): the address answer `[addr u64][len u32]` (where the program reads in place; `0, 0` on wasm), kind, size, the granted region's end from `addr`, format. `NOT_FOUND` for no program in that slot. |
| `PROGRAM_READ` (`0x002C`) | `arg` = `[slot][0; 3][offset: u32 LE]` in, program bytes from `offset` out; answers the count, 0 at the end. |

Both are ungated and need no capability. The kernel bounds the section
against the mapped node image and checks its layout — entries in owner
order, each owner's programs inside its region, regions disjoint and
page-aligned within the section — and reads no program from a section
that fails. A module reads in place where the address is non-zero; a
gated module that is isolated is granted its region read-only and never
executable (see [module_isolation.md](module_isolation.md)), and reaches
nothing else of the section.

A graph asset is a program too. On a target whose node image carries
programs, a module param whose value is `${asset:<name>}` makes the asset
a program of that instance, after the ones the entry lists, and the param
reads `program:<slot>` ([stacks.md](stacks.md), "Build-time assets"). The
module marks such a param `asset = true` in its manifest and opens the
value with `fluxor_rt::asset`:

```rust
match asset::open(sys, value)? {
    Asset::InPlace(bytes) => { /* the program, where the kernel maps it */ }
    Asset::Program(slot) => { /* no address: asset::read(sys, slot, offset, buf) */ }
    Asset::Fs(path) => { /* a path or asset://<name>: the fs contract */ }
}
```

A param marked `asset = "list"` takes a list asset, its assets' values
joined by `,`; `asset::each(value)` yields each for `open`.

`InPlace` bytes live as long as the node image, which outlives every
module of it. `open` answers the kernel's `NOT_FOUND` when the slot the value
names holds no program, on which a module refuses to construct.

### Step Outcome Contract

`module_step` uses a compact result model:

- `0`: Continue (waiting, no terminal state)
- `1`: Done (module reached terminal completion)
- `2`: Burst (request immediate re-step in the same pass)
- `3`: Ready (initialisation complete, downstream may run)
- `<0`: Error (answer-style failure)

`Continue` means the module is waiting: it is stepped again only on one of
its wakes (a write reaching an input, an output it found full draining, a
provider it was told to call again completing, an owned event or timer, a
window, `dev_wake_self`; see
[scheduler.md](scheduler.md#when-a-module-is-stepped)). A module that
returns `Continue` with nothing armed is faulted as stranded.

`Burst` is a scheduling hint, not a licence for unbounded work. Each step
call remains bounded and non-blocking.

`Ready` participates in the deferred-ready chain. A module whose manifest
says `deferred_ready = true` (header flag bit 2) gates its downstream consumers
until it returns `Ready` from a step. This is how drivers like cyw43 and
the IP module signal "I am initialised" without the kernel needing to
know what initialisation means for any specific device. A module that
requires a contract a deferred-ready module provides is gated the same
way, though no edge joins them: a store that mounts its disk after the
graph starts stepping answers `RETRY` until it is ready, and its
consumers wait for `Ready` rather than reading that as a refusal.

### Drain Contract (Live Reconfigure)

Modules that export `module_drain` participate in graceful shutdown
during a live graph reconfigure. The pack tool sets header flag bit 3
(`drain_capable`) when the export is present. During the `Draining`
phase, the scheduler calls `module_drain(state)` once on the module
(in reverse topological order) to signal "stop accepting new work", and
latches a wake for it. The module then steps on its wakes as usual until
in-flight work is complete and it returns `Done` (1) from `module_step`. After all
drain-capable modules have completed, the phase returns to `Running` and
the graph is rebuilt.

See [reconfigure.md](reconfigure.md) for the full state machine.

Stopping the hosted runtime (SIGTERM or SIGINT) drains the same way. The
runtime calls `module_drain` once on every drain-capable module, in
reverse execution order, and keeps the whole graph stepping. A module
that answers 0 has work in flight (staged writes to commit, a lease to
release) and is waited for until it returns `Done`. Any other answer
means there is nothing to wait for. The process exits once every module
it waits for has finished, or when the drain deadline passes
(the host runtime binary's `--drain-ms`, default 10 s). It then ends by the signal it was
sent, and a second signal from the same sender stops it at once. `fluxor
run` and `fluxor exec` pass the signal to the runtime rather than ending
it.

### Fault Recovery

Source: `src/kernel/exec/step_guard.rs`

Every module runs under the step guard, which detects a step that overruns
its deadline, at one protection level assigned at config time
(`protection:`):

- **`privileged`** (0) — called directly.
- **`contained`** (1) and **`isolated`** (2) — the gated levels.
  The module runs unprivileged, reaching only its own private region
  (stack, state, heap) and its code — all of flash when contained — and
  the kernel only through the gateway; any other access raises a fault.
  Implemented on rp2040 and rp2350 (MPU) and on bcm2712 (EL0 under a
  per-module page table, isolated only). A request is a floor: the target
  provides the weakest level it implements at or above it, and refuses one
  above everything it implements. See
  [module_isolation.md](module_isolation.md).

A faulted module moves `Running → Faulted → Recovering` (or `Terminated`)
according to a per-module fault policy:

| Policy | Behaviour |
|--------|----------|
| `Skip` | Terminate the module; the graph continues without it |
| `Restart` | Flush the module's channels and resume stepping. State is not zeroed and `module_new` is not re-called, so this is safe only for stateless or idempotent modules; stateful modules should use `Skip` and rely on the operator to drain and reload |
| `Tolerate` | Record step-deadline overruns (fault counter, log, fault ring) without faulting the module; step errors still fault normally. For modules whose synchronous device operations have a legitimate heavy tail |

Recovery is bounded by a per-module restart count and exponential
backoff; [scheduler.md](scheduler.md#deadline-enforcement) states the
windows. The kernel records `FaultStats` per module, exposed as a
snapshot through the provider query surface for telemetry.

### Async I/O Pattern

Hardware-facing operations use start/poll sequencing:

1. Start an operation (`*_start`).
2. Return `Continue` while it is pending, with a wake armed for its end:
   a provider that answered `RETRY`, `BUSY` or `IN_PROGRESS` records the
   module as a waiter and wakes it when it completes; a device that
   signals its completion does so through an owned event; a device with no
   completion signal is polled on a window the module arms (`dev_wake_in`)
   or declares.
3. Poll for completion (`*_poll`) in the step that wake brings.

This pattern keeps every module cooperative, preserves predictable
scheduler latency under load, and leaves a domain asleep while its
operations are in flight.

## Ports and Content Contracts

Source: `tools/src/manifest.rs`

Modules exchange data through named ports declared in each module manifest.

### Port Roles

- Input ports consume upstream data streams.
- Output ports produce downstream data streams.
- Control ports carry command/state updates with atomic message boundaries.

### Content Contracts

Port `content_type` is the semantic contract for graph wiring and validation.
Examples include `OctetStream`, `AudioSample`, `VideoRaster`, and `FmpMessage`.
The full list is the `CONTENT_TYPES` table in the contracts crate.

The runtime transports bytes, while config-time validation enforces type
compatibility.

### Backpressure Contract

- Sources do not advance production time without successful downstream commit.
- Transforms either emit or retain enough state to retry safely.
- Sinks behave deterministically under starvation (for example silence
  insertion or hold-last-value policies).

## Runtime and Memory Safety Invariants

### Layout and ABI Boundaries

- Cross-boundary structs use stable C layout (`repr(C)`).
- State and buffer ownership remains explicit at module boundaries.
- Module state sizing is declarative and kernel-managed through arenas.

### Alignment and DMA Safety

- DMA-visible buffers use natural word alignment.
- Memory ordering is explicit at producer-to-DMA handoff boundaries.
- Zero-copy paths preserve ownership and sequencing invariants before release
  signals.

### Determinism Rules

- No unbounded loops over dynamic input in one step call.
- Retry behaviour is idempotent for partial progress cases.
- Time is derived from monotonic clocks or committed stream progression, never
  assumed call frequency.

## Operational Conventions

### Edge metadata

In config/graph, record for each edge:
- frame size (bytes)
- semantics: stream vs control (latest-wins)
- atomicity requirement
- backpressure behaviour

Modules can then validate at runtime (or loader-time) that they are connected
to compatible edges.

### Module author checklist

- Does my output message have a fixed size?
- Can the channel partially write it? If yes, is reassembly safe and does time
  only advance on commit?
- Am I using `millis()`/`micros()` deltas rather than step count?
- Is logging disabled or throttled?
- If DMA is involved: did I fence correctly?

## Runtime Graph Model

The kernel uses a graph-based execution model. Modules are connected via
channels, and each pass of a domain steps those of its modules that are
due (see [scheduler.md](scheduler.md#when-a-module-is-stepped)).

```
+-------------------------------------------------------------+
|                      MODULE GRAPH                            |
+-------------------------------------------------------------+
|                                                              |
|  +--------+         +--------+         +--------+          |
|  | Source |--chan--->| Trans  |--chan--->|  Sink  |          |
|  | (sd)   |         |(digest)|         |(logger)|          |
|  +--------+         +--------+         +--------+          |
|                                                              |
|  Module roles (from header):                                |
|  - Source (1): Produces data, requires output channel       |
|  - Transformer (2): Processes data, requires both channels  |
|  - Sink (3): Consumes data, requires input channel          |
|                                                              |
|  Each module implements step() and uses channel syscalls    |
+-------------------------------------------------------------+
|                      LOADER                                  |
|  PIC modules loaded from flash -> DynamicModule wrapper      |
|  manifest facts -> module_init() -> module_new()              |
|  State in kernel RAM, code executes from flash (XIP)        |
+-------------------------------------------------------------+
|                      DOMAIN LOOP                             |
|  setup() -> graph instantiation -> passes                    |
|  Fan-out/fan-in: tee/merge modules the composer inserted    |
+-------------------------------------------------------------+
```

For asset banks, selectors, and control bindings, see:
- [../guides/asset_banks.md](../guides/asset_banks.md)
- [../guides/input_system.md](../guides/input_system.md)
- [../guides/input_gestures.md](../guides/input_gestures.md)
