# Security Architecture

Fluxor's security model follows the same principle as the rest of the
runtime: explicit boundaries, composable primitives, no hidden state. The
kernel is a small root of trust; everything else is a PIC module loaded
through a verifiable path. Cryptographic operations that must be
authoritative live in the kernel; everything else is a module anyone can
audit.

This document is the map. Individual mechanisms are documented alongside
their implementations.

## Themes

The security surface decomposes into four orthogonal concerns:

1. **Resource elasticity.** Network admission and per-connection limits,
   so a single adversary cannot exhaust a single module's table.
2. **Cryptographic trust chain.** How key material, certificates, and
   module binaries are authenticated from power-on onwards.
3. **Constant-time primitives.** Side-channel resistance in the core
   crypto paths (ECDSA, ECDH, AEAD).
4. **Network stack hardening.** Reorder buffering, congestion control,
   ARP/DHCP hygiene, step-split for long crypto.

Theme 3 is a property of the `crates/fluxor-sdk/src/crypto/` primitives used by
`modules/foundation/tls/`; its rationale is in the source. The rest is
covered below.

## Trust Root and Module Admission

Source: `src/kernel/module/loader.rs`.

Every PIC module carries a manifest section (`magic = "FXMF"`)
containing a header, ports, resources, dependencies, a 32-byte
SHA-256 integrity hash over code+data, an optional 64-byte Ed25519
signature, and an optional 32-byte signer public-key fingerprint. The
signature/fingerprint pair is filled in by `fluxor modules sign`; an unsigned
manifest has those fields zeroed.

The loader path, implemented in `validate_module`:

1. Recompute SHA-256 over the in-image code and data sections.
2. Compare against the manifest's stored hash via
   `hal::verify_integrity` (`src/kernel/sys/hal.rs`). Mismatch →
   `IntegrityMismatch`.
3. If the image carries a signing root and the manifest carries a
   signature, verify the signature over the signing envelope against the
   root with Ed25519. Mismatch → `SignatureInvalid`.
4. At instantiation, a module that did not verify against a present root
   runs only at a gated level; asked to run privileged, it is refused
   (`Unattested`).

What a verified module may then call is its grant set, which comes only
from its signed manifest: the kernel checks one grant per op and refuses
the rest `DENIED` ([abi_layers.md](abi_layers.md#grants)).

The signing root is one 32-byte Ed25519 public key in a 40-byte item of
the kernel image (`src/kernel/security/root.rs`, laid out by
`abi::wire::image_root`). The kernel is built with it all zero, which is
no root: such an image verifies nothing and logs `signing: no root;
modules unverified` at boot. The packager writes the key after link —
`fluxor build` into every image it packs (`--root`, else the workspace
signing key's public half), `fluxor image root set` into any kernel image,
a process host's runtime binary among them — so a build never bakes a key in, and one
binary serves a rootless and a rooted device. An image with a root logs
`signing: root <id>`, the key's first four bytes. What binds the image to
the device is the target's boot chain (RP2350 secure boot, Pi 5 signed
boot, UEFI Secure Boot, a process host's runtime binary's provenance), not this item.

### Load-source trust profiles

The loader records where a module table came from as a typed `LoadSource`
(`Flash` vs `Embedded`). The loader/platform combination implements these
trust profiles:

| Profile | Source | Integrity check | Signature check | Used by |
|---|---|---|---|---|
| **Host provider** | A module the host realises (`[host_provider]`, flagged in the composed graph) through its host-provider hook | n/a — an executable beside the runtime | the binary pin its implementation record carries | The node's graph alone; refused in a workload's. The runtime refuses a provider binary whose digest is not the pin |
| **Signed flash image** | RP / Pi 5 flash, packed `.fmod` table | `hal::verify_integrity` runs SHA-256 over code+data; mismatch → `IntegrityMismatch` | Under a signing root: a present signature must verify; an unsigned module runs gated or not at all | Production RP2350 + Pi 5 firmware images |
| **Embedded blob** | WASM `EMBEDDED_MODULES_BLOB`, a process host's mapped `.fmod` file | `hal::verify_integrity` byte-compares SHA-256 on every platform | Same as flash image when present | process-host dev runs, wasm bundles |
| **Network / staged** | TFTP / OTA delivered image into a staging area then promoted | Same as flash image once promoted | Same | See [reconfigure.md](reconfigure.md) and [network_boot.md](network_boot.md) for the staged-image model |

Per-source signature policy (for example, always requiring a signature on
network-staged images) lives in the platform-side code that calls
`init_from_blob`; the loader applies the same integrity and signature
checks to every source of module code; a host-provider module has none, and its
provider binary is checked against its pin by the host.

### Signing Tool

`fluxor modules build` signs every module it builds with the workspace's
signing key: `--sign-key`, else `$FLUXOR_SIGNING_KEY`, else `[signing] key =
"${file:<path>}"` in `fluxor.toml`. The same key's public half is the root
`fluxor build` writes into an image, so a workspace with a key builds a
matched pair. `fluxor publish` refuses a module the key did not sign. `fluxor
modules sign <module.fmod> --key <seed>` signs one module by hand. The
private key is a raw 32-byte seed on disk; `fluxor modules keygen --key
<seed>` creates one (mode 0600) and prints its public key, the root.

### Node-image signatures

Source: `src/kernel/security/image_signature.rs`.

A node image — what an RP flash slot holds, what the Pi 5 stages in RAM,
what a firmware image carries after the kernel and what a process host's
runtime is given — can carry an Ed25519 signature over its header, which names the payload
by its SHA-256. A kernel image with a signing root boots, stages and
activates only images signed by that key whose payload matches the
digest. It is the same root that verifies modules: one key vouches for
individual modules and for a whole graph. The image format,
the signing command and what is refused are in
[network_boot.md](network_boot.md#node-image-signatures).

### Crypto in the admission path

Source: `src/kernel/security/crypto/`.

Both hashes and the signature check are in-tree code linked into the
kernel, with no external crypto crates: nothing else in the image can be
trusted until verify returns true, and an external crate in that path
widens the supply chain that must be reviewed. The kernel links the SDK's
implementations (`crates/fluxor-sdk/src/crypto/`) as a crate, so the
loader and every module run one SHA-256, one SHA-512 and one Ed25519 (RFC
8032) and cannot drift (§Cryptography ownership). Verify is the kernel's;
signing never is.

## KEY_VAULT (contract id `0x0005`)

Source: `crates/fluxor-abi/src/contracts/key_vault.rs` (contract),
`modules/foundation/key_vault/` (the provider).

Opaque key custody, for asymmetric and symmetric keys alike, served by the
`key_vault` module a graph composes.
Every slot names its **suite**:
- P-256, Ed25519, one of the three ML-DSA parameter sets, or RSA at 2048,
  3072 or 4096 bits;
- `AEAD_KEY` (ChaCha20-Poly1305), `AEAD_AES256_GCM`, or `HMAC_SHA256`;
- `KDF_KEY`, a derivation master whose only use is `DERIVE`;
- a packet key, for `SEAL_PACKET` and `OPEN_PACKET` alone:
  `AES128_CTR_HMAC_SHA1_80`, `AES128_GCM_SALTED` or `AES256_GCM_SALTED`
  (§Packet keys);
- `SECRET`, 16 to 88 bytes two ends agreed, whose only use is
  `DERIVE_KEYSTREAM` (§Packet keys).

The AES suites are offered only where AES runs in constant time; elsewhere
`DESCRIBE_SUITE` skips them. It does on aarch64 with the AES instructions,
and in the bitsliced form the SDK carries (`crypto/aes_ct.rs`), which
RP2350, x86-64 and aarch64 without the instructions run. RP2040 and wasm
have neither, and offer no AES suite and no `SECRET`. RP2350 offers only the
packet keys and `SECRET`: an `AEAD_AES256_GCM` unit or a share envelope
under AES-256-GCM is sealed whole, which a microcontroller's step does not
hold, and ChaCha20-Poly1305 does both there in less time.

The suite decides what the key bytes mean, which operations the slot admits,
and how big each answer is. Opcodes:

| Opcode | Name | Semantics |
|--------|------|-----------|
| `0x0500` | `STORE` | Import a raw private key of the named suite (key bytes in `data`). Returns an opaque handle. |
| `0x0501` | `ECDH` | Agree with the peer public key at the head of `data`; the secret is written over it. |
| `0x0502` | `SIGN` | Sign the input at the head of `data`, in place, in the sign mode the suite uses. Resumable for P-256, RSA and ML-DSA. |
| `0x0503` | `VERIFY` | Verify message ‖ signature ‖ caller-supplied public key in `data`. |
| `0x0504` | `DESTROY` | Zeroise and free the slot. |
| `0x0505` | `GENERATE` | Generate a key in-backend; the private half never exists outside it. Public half in `data`. |
| `0x0506` | `PUBLIC` | Export the public half of a slot's key into `data`. |
| `0x0507` | `CUSTODY` | Report the backend custody (software vs hardware-backed). |
| `0x0508` | `OPEN_OR_GENERATE` | Open the slot filed under a label, generating it if absent. |
| `0x0509` | `OPEN` | Open the slot filed under a label. |
| `0x050A` | `DESTROY_BY_LABEL` | Zeroise and free the slot filed under a label, and remove its sealed record. |
| `0x050B` | `DESCRIBE` | Report a slot's suite, usage mask, custody and whether it is persisted. |
| `0x050C` | `DESCRIBE_SUITE` | From a cursor: the next supported suite's usage mask, private, public, signature and secret lengths, import/generate/resumable-sign flags. |
| `0x050D` | `ATTEST_COMPOSITION` | Sign the running-composition record (§ Composition Attestation). |
| `0x050E` | `KEY_WRAP` | Wrap a slot's key for one destination composition. |
| `0x050F` | `KEY_UNWRAP` | Unwrap into a new slot, only as the composition it was wrapped for. |
| `0x0510` | `AEAD_SEAL` | Seal in place under an `AEAD_KEY` slot; the vault's nonce comes back in `arg`, the tag is appended. |
| `0x0511` | `AEAD_OPEN` | Open in place under an `AEAD_KEY` slot. |
| `0x0512` | `DERIVE` | Make a purpose key from a `KDF_KEY`: HKDF-SHA256 over a label and context, never persisted. |
| `0x0513` | `AEAD_SEAL_UNITS` | Seal one unit in place under the nonce its caller names; the tag comes back in `arg`. |
| `0x0514` | `AEAD_OPEN_UNITS` | Open one unit in place, checking the tag in `arg`; a unit that fails is zeroed. |
| `0x0515` | `SHARE_SPLIT` | Split a 32-byte symmetric key 2-of-3 and seal each share to its own recipient. |
| `0x0516` | `SHARE_REWRAP` | Open one share envelope and seal the share to a new recipient under a new grant, in place. |
| `0x0517` | `SHARE_COMBINE` | One envelope per call: the first share is held (`IN_PROGRESS`), the second reconstructs the key into a new, never-persisted handle. |
| `0x0518` | `ATTEST_KEY` | The challenge-bound record of a key's suite, uses, owner and custody, and a commitment to it; the caller signs it. |
| `0x0519` | `SEAL_PACKET` | Seal one packet in place under a packet key: a clear head, the text, and a tail that is authenticated and not carried. The tag comes back in `arg`. |
| `0x051A` | `OPEN_PACKET` | Check a packet's tag and open it in place; one that fails is left as it came. |
| `0x051B` | `OFFER` | Put a key on offer to another module for a time. Returns the 16 bytes that take it. |
| `0x051C` | `TAKE` | Take a key on offer: a new handle, the caller's own. |
| `0x051D` | `DERIVE_KEYSTREAM` | Make a packet key from the AES counter-mode keystream of a `SECRET`: a new handle, never persisted. |

Every op is one flat `arg` record and at most one `data` span; no field is
an address or a handle. A module that calls the vault claims it in its
manifest (`[[resources]] requires_contract = "key_vault"`), which is also
what grants it the contract's ops ([abi_layers.md](abi_layers.md#grants)),
and a graph without a vault is refused when composed. `SIGN` for P-256, RSA and ML-DSA runs
as a job the vault keeps against the key: the call that starts it answers
`RETRY`, the caller repeats the identical call each step until the
signature comes back, and a different `SIGN` on the key meanwhile answers
`BUSY`.

`AEAD_SEAL` draws a random nonce per call, which suits a record now and then.
The unit operations take the caller's nonces, which is what a storage device
writing under one key for years needs: its nonce space is a reserved,
monotone sequence that it owns. The key is owned by that one module, so no
other module can seal under it.

### Packet keys

`SEAL_PACKET` and `OPEN_PACKET` protect one packet of up to 1500 bytes in
one call, in place, for traffic whose packets each carry their own number.
The caller names the 12-byte nonce, how much of the packet stays readable
(the head), and up to 8 bytes that are authenticated and travel some other
way (the tail). The vault mixes the key's salt into the nonce, and that is
all it knows of the packet: what its header says, how its number is
counted, and whether it has been seen before are its caller's.

A packet is sealed whole or not at all. On a microcontroller the call has
its caller's share of the step (`provider_step_share`), and one too long for
that is refused `TIMED_OUT` with the packet untouched; a longer
`step_deadline_us` on the caller holds a longer packet. There the key's
expansion is a good part of a short packet's work, so the vault keeps the
first `packet_keys` keys it is handed expanded, 376 bytes each, until they
go; it is 0 by default, and a graph with calls on a microcontroller sets it
to the packet keys it has in use. A core with the AES instructions gains
nothing by it.

A packet key is imported or derived, never generated, labelled, persisted or
wrapped: it is one half of an agreement that ends with its session. The
vault's SHA-1 serves one of these suites, `AES128_CTR_HMAC_SHA1_80`, whose
MAC RFC 3711 fixes as HMAC-SHA-1; no signature and no other suite uses it.

A derived one comes from a `SECRET`: bytes that two ends of a session agreed
and that the vault holds without knowing what they are. Such a key permits
`DERIVE` alone. It is stored and may change hands, and no operation reads
it, wraps it or files it under a label. `DERIVE_KEYSTREAM` names where in
the secret an AES key and a salt lie and up to four parts, each a nonce and
a length. The new key is those parts one after another, and each part is the
head of the AES counter-mode keystream from the block a packet under that
nonce would start from. Which bytes are whose and which nonces make which
key is the caller's agreement with its peer. The call is answered whole and
priced like a packet: one the caller's step does not hold is refused
`TIMED_OUT`, with nothing made. So no key of a session crosses a channel in
the clear, from the handshake to the packet: the stage that ran the
handshake offers the secret, the stage that sends the packets takes it,
derives its keys and destroys it.

### A key that changes hands

A slot belongs to the module that made it, and a handle is no use to any
other. `OFFER` and `TAKE` are the one way a key moves between modules, for
a stage that makes a secret or a key which another works under. The giver
offers its key for up to a minute and gets 16 random bytes, which it
carries to the taker by whatever wire the two share. The taker's `TAKE`
answers a handle of its own, with the suite and uses the key had.

- The 16 bytes work once, within one owner. A module of another owner that
  presents them is answered `DENIED`.
- While a key is on offer its giver can only withdraw it (`DESTROY`).
- Once taken it is the taker's alone. The giver's handle names nothing, and
  neither its `DESTROY` nor its end reaches the key.
- A key nobody takes in time is zeroised, as is one whose giver has gone.
- A labelled key cannot be offered, since its label would open it again.

### Recovery shares

A symmetric key that must outlive any one node leaves the vault only as
shares. `SHARE_SPLIT` splits it 2-of-3 over GF(2^8) and seals each share in
an envelope to one recipient's P-256 key. The envelope authenticates:
- the recovery set, protected resource and key epoch;
- the share index, threshold and recipient thumbprint;
- the purpose, lease fence, expiry and policy digest;
- an anti-replay id.

A custodian releases its share with `SHARE_REWRAP`. This seals the share to
a new recipient under a new purpose, fence, expiry and policy. The share's
set, resource, epoch and index cannot be changed.

`SHARE_COMBINE` opens two envelopes with the caller's own recipient keys
and reconstructs the key into a handle the caller owns. That handle is
never persisted. The operation refuses:

| Refused | Answer |
| --- | --- |
| An envelope wrapped to another key | `DENIED` |
| An envelope already used (the last 32 are remembered) | `DENIED` |
| An expired envelope, or one with an expiry the platform clock cannot check | `DENIED` |
| A resource or epoch other than the one the caller asked for | `DENIED` |
| Shares of different sets, resources or epochs | `INVALID` |
| The same index twice | `INVALID` |

Neither a share nor the key is ever written to a caller.

`ATTEST_KEY` signs a record with one of the caller's signing keys. The
record carries:
- the caller's challenge;
- the composition digest;
- the key's backend, custody, persistence, suite, uses and owner namespace;
- a commitment to the key, HMAC-SHA256 under the key itself, so the same
  key always commits the same way and the commitment reveals nothing of it.

The envelope and record layouts are the contract's `share` and `attest_key`
modules.

### Handles, owners and labels

- **Handles.** A handle names one key for one module. It carries its slot's
  generation, bumped when the key is destroyed, so a handle to a destroyed
  key answers `NOT_FOUND` rather than reaching the slot's next key.
- **Owners.** The slot records the module that created the key: its
  scheduler slot and that slot's occupancy. Any other module is refused
  `DENIED`, including a later module in the same slot. A module's provider
  dispatch runs as that module, so the handles it holds work there as in
  its step.
- **Labels.** Labels live in their owner's module-type namespace within the
  owner's realm: the node's, or one workload's (its durable owner uid). No
  module reaches another type's labels, nor another realm's: two workloads
  running one module type, and a workload and the node, hold different keys
  under one label. A reopen must name the key's suite and may not widen its
  uses. A label open in another instance of the same type and realm is
  refused `BUSY`.

### Persisted keys

The vault is a module, `key_vault`, that a graph composes like any other
provider: every module that calls it claims it (`[[resources]]
requires_contract = "key_vault"`), the composer refuses a graph whose
exercised claim has no vault, and the vault runs in its callers' execution
domain, in their frames. Its keys live in its own heap. A labelled key asked
to persist is kept as a sealed record.
- **The record.** The header (namespace, label, suite and usage) is the
  seal's associated data, so a record altered at rest does not open as
  anything.
- **Where records live.** On the `storage.block` source wired to the vault's
  `blocks` input: a flash region, a file on an SD card's FAT, a raw
  partition, an NVMe window, a host file (`file_block`). The records are one
  `FXVS` image in the vault's heap (`image` bytes); the vault keeps it in two
  A/B slots, writing each new image to the slot not holding the durable one
  and flushing before it counts it, so a power cut leaves the previous image
  whole. Each image carries a sequence number and a SHA-256 over itself, and
  a load takes the valid image with the higher sequence. With nothing wired
  to `blocks` no key outlives the instance, and `DESCRIBE` reports keys
  unpersisted. On a Pi 5 a graph with nothing else on `nvme.blocks` can use
  the first 32 KiB of the NVMe's External backing space, which every arena
  leaves free: `start_sector: 2097152`, `sector_count: 64`, `image: 16384`.
- **Waiting for the medium.** Until its image has loaded, every labelled op
  answers `RETRY`. A key made with `PERSIST` is in the image at once and on
  the medium only once its write has flushed; until then the open that made
  it, and every open of it, answers `RETRY`; asked again, the same key is
  answered. A destroy answers `RETRY` until the medium no longer holds the
  record; asked again after that, the label names nothing and the answer is
  `NOT_FOUND`. A write the medium refuses answers the waiting opens `FAILED`, and
  the vault retries.
- **Sealing.** The vault's `seal` names it. `hardware` (the default): records
  are sealed under a key the vault derives from the platform's sealing key
  (`SEAL_KEY_DERIVE`: HKDF-SHA256 bound to the vault's module type; the
  platform key never leaves the kernel) — the Pi 5's OTP device key, the
  RP2350's OTP seal key once provisioned, a process host's root key.
  The composer refuses `hardware` on a target with no sealing key (RP2040,
  UEFI). A part's OTP holds a key only once provisioned, and a vault with a
  store wired refuses to construct without one, so on bare metal the
  composer also refuses `hardware` over a wired store unless the board file
  declares its key: the silicon file says where the part can hold one
  (`[device_key] store = "otp"`, bcm2712 and rp2350), and a board whose
  boards are provisioned says so (`[device_key] provisioned = true`). The
  catalog's `pi5` and `pico2w` boards declare none; a fleet of provisioned
  boards is described by a board file of its own. A board cannot claim a key
  on silicon with no `[device_key] store`. A node's provisioning record
  may name the seal instead (`seal: { provision: <key>, allow: [none,
  hardware] }`, `provisioning.md`). The composer then judges each mode
  `allow` lists. It refuses `owner`. It refuses `hardware` on a target with
  no sealing key, or one none of whose boards can hold a device key, and a
  `hardware` default on a board that does not declare one. A node given
  `hardware` without a key is held at boot: its vault refuses to construct,
  and the node leaves it out and names it. No mode picks `hardware` or
  `none` by whether a key is present, since that would keep records
  readable on a board meant to seal them. `owner`: the record key is derived from a 32-byte key the node agent
  writes to the vault's `seal_in` port over the caller lane the composer
  wires into a workload graph, before any labelled op, which is how a
  workload's own vault, over its own storage, keeps keys that follow that
  storage and that key rather than the node; custody `SOFTWARE`. `none`:
  records are kept readable under `FXVC`, whoever holds the medium holds the
  keys, and `DESCRIBE` reports `persisted::CLEAR` with custody `SOFTWARE` (as
  does `CUSTODY`), so a consumer that needs a key protected at rest refuses
  it. A sealed store never takes a readable record as a key: one found there
  is absent.
- **Destroy.** Destroying a label removes its record, so the key does not
  come back.
- **Provisioning.** `fluxor vault import` provisions a shared secret into a
  module type's namespace in a record image off the device, and `fluxor vault
  identity` opens or makes a P-256 identity there and prints its public half:
  both seal exactly as the vault does, from the same derivation, so a graph
  whose vault is wired to that image opens the records.

Sizes come from `DESCRIBE_SUITE` rather than from a caller's assumption,
because they are not uniform: an ML-DSA-87 signature is 4627 bytes where a
P-256 or Ed25519 one is 64. The private length the vault reports is what it
actually holds, which is not always the algorithm's encoded private key — it
holds an ML-DSA key as the 32-byte FIPS 204 seed that reproduces it, so it
reports 32 and a caller with an already-expanded key learns from that number
that it cannot import one here.

The vault's slot table holds `slots` keys (a param; each open key is a
routed handle, so the composer holds it to the node's `handles` pool), of up
to 64 bytes each — a seed or a scalar, never an expanded key. With no free
slot, generate, import, open, derive and unwrap are refused `NO_MEMORY`. A key
is zeroised by `DESTROY`, and once its owning module is gone: when the
scheduler slot it was made in holds a new occupancy (restart, replacement or
graph rebuild), the vault zeroises the key before it next allocates a slot
or looks a label up. Slot contents are never surfaced through any
introspection API. Its primitives are the SDK's: P-256 with RFC 6979 nonces
(the compact Armv6-M implementation on RP2040), Ed25519, and ML-DSA over
SHA-3.

ML-DSA and RSA are suites of the vault's build, not of the target: the
`key_vault` variants are `p256_ed25519` (the default: P-256, Ed25519 and the
AEAD sealing key), `pq` (adding ML-DSA), `rsa` (adding RSA) and `full`
(both). ML-DSA's polynomial scratch is dimensioned for the widest parameter
set, about 58 KB, and RSA's keys and signing job about 22 KB; each comes from
the heap of the variant that carries it, so a graph that composes the default
vault — every RP graph — pays for neither. A build without a suite reports it
unsupported: `DESCRIBE_SUITE` skips it, so a caller discovers the absence
before it allocates rather than by storing a key the vault could not then
sign with, and the composer refuses an RSA `key_file` beside a vault variant
that holds no RSA suite.

An RSA slot's key is a PKCS#1 `RSAPrivateKey` with its CRT fields, held in
one of two entries with the Montgomery constants of its three moduli, and a
slot names the entry it holds. `STORE` admits any DER up to the width's
reported ceiling, checks `p·q = n` and the CRT fields, and prepares the
moduli; `PUBLIC` answers the `RSAPublicKey` DER at its exact length;
`GENERATE` is `UNKNOWN_OP` — the vault imports RSA keys and never mints them.
`SIGN` is RSASSA-PSS-SHA256 over a 32-byte digest with a 32-byte salt from
the kernel's entropy, and it is resumable as P-256 and ML-DSA signing are: a
private operation is milliseconds on the fastest target and the call runs
inside the caller's step, so the first `SIGN` starts a job and answers
`RETRY` after a bounded number of Montgomery rows, each further `SIGN` with
the same digest advances it, and the last answers the signature; another
slot or digest meanwhile is `BUSY`. `VERIFY` is not extended to RSA: the tls
module verifies peers in-module and nothing calls the vault with a
certificate key.

### Hardware custody

A vault composed with `custody: token` claims `key_custody`: P-256 keys held
by a host token behind a host-provider module,
six ops on flat records. The vault keeps one policy: identities go to the
token, everything else stays in software.

| Request | Served by |
| --- | --- |
| An operation on a handle | Where its key is held; the vault resolves each handle to its own slot or the token's key |
| `GENERATE` for a suite the token serves (P-256), and that suite's `DESCRIBE_SUITE` record | The token |
| `OPEN`, `OPEN_OR_GENERATE` for a suite the token serves | Software if it holds the label, else the token if it does; a new key is made in the token when it is asked to `PERSIST` with uses the token permits, in software otherwise |
| `DESTROY_BY_LABEL` | Both: removed wherever the label is held |
| Other labels, `STORE`, symmetric and every other suite | Software |
| `CUSTODY` | The token: the custody that holds identity keys |
| `SHARE_REWRAP`, `SHARE_COMBINE`, `ATTEST_KEY` | The vault, reaching a token key through the token's `ECDH`, `PUBLIC` and `SIGN` |

A token call is resumable: the provider answers `RETRY` until the token has
answered, and the vault answers its caller `RETRY` meanwhile, keeping the
operation's state per key, so an operation that takes several token calls
(an open by label, an agreement, an attestation) never blocks a step. A vault
composed with a token never falls back to software for what the token
serves: a token that does not answer is the caller's error, not a weaker key.

A key's own custody is its `DESCRIBE`. A volume key reconstructed from
shares opened by a token recipient key is a software session key:
- the agreed secrets cross only bounded vault scratch, zeroed on every path;
- `DESCRIBE` and `ATTEST_KEY` report it `SOFTWARE`, never the token's custody.

A share opener must permit `AGREE` and `EXPORT_PUBLIC`: the vault names the
recipient by its public key. A token key cannot be split (`UNKNOWN_OP`), and its
attestation carries its public thumbprint and no commitment.

The vault reports `DEVICE_HW` only when the key it seals under derives from a
device-unique platform key; a token-held key reports `PROCESS_HW`; every other
key `SOFTWARE`. See [abi_layers.md](abi_layers.md) for the custody rules.

### TLS integration

A `tls` or `quic` instance takes its certificate chain, key and trust
anchors (`cert_file`, `key_file`, `trust`) from files it reads at
runtime, through the `fs` contract, when they are given as absolute paths
(modules/foundation/tls/cred_file.rs): on a process host a node graph
reads the host's paths and a workload reads through the node's workload
`fs` layer (`owner_fs`), beneath its own root and the volumes lent to it, so a workload image carries no credential and takes
its identity from a volume its node lends it. PEM or DER is accepted. Until every
named file has been read and validated the instance is not ready: a server
refuses each handshake before presenting anything, a client answers a dial
`RETRY` on the requester's tag, and a `quic` server drops new Initials
unanswered. A file that cannot be opened is retried every second; one that
is malformed — no PEM block of its kind, base64 that does not decode, an
encrypted key, a certificate that does not parse, a key of a suite the
instance cannot sign with — is refused and reported once per content, and
taken once fixed, with no restart. On aarch64 targets the files are re-read
every ten seconds: a changed set is adopted only when two consecutive reads
of every file agree (so a volume whose files are swapped all at once is never
taken half-old, half-new), then validated whole, and
installed between handshakes (at most two seconds' wait). A new key is
deposited in the vault and the old handle destroyed; anchors replaced under
a chain walk still stepping fail that walk rather than verify it against
another key. A rotation that does not validate keeps the credentials in
use. On Cortex-M targets the files are read once (there is no memory to
stage a second set beside the first), and a change takes a restart. The
build-time form, `${file:<path>}`, embeds the file instead, for targets
with no file surface at runtime; a process host's image refuses it, and a
credential named both ways refuses to construct.

`tls` builds in two variants (modules/foundation/tls/manifest.toml
`[[variant]]`). `full` is every role on every transport. `stream_client` is
a TLS 1.3 client over a stream for the small parts that dial out and never
listen: no server role, no DTLS, no continuity surface (`cont_in` /
`cont_out` and the `transport.anchor.stream.secure` claim are omitted), no
credentials read from files, no `trust: system`, and chains verified under
ECDSA or Ed25519 only — the RSA and ML-DSA verification is not linked, so
an RSA or ML-DSA anchor is refused. Each of those is refused at
construction, named in the log, rather than failing a later handshake for a
reason the graph never stated. Its identity, when it has one, is embedded
or born in the vault.

The TLS module claims the vault in its manifest whenever it has an
identity. At `module_new`, a P-256 or RSA identity key is deposited with
`STORE` and the in-module key bytes are wiped with volatile writes, so
`CertificateVerify` signs only through the vault's resumable `SIGN`, one
identical call per step until it answers; a key the vault refuses refuses
the module's construction. A key read from `key_file` at runtime is
deposited the same way when it is read. A module arena dump does not reveal
the identity key.

An identity can also be born in the vault. With `identity_label` set, the
TLS module opens a P-256 key under that label, or generates and persists it
the first time (`OPEN_OR_GENERATE`), and the private half never exists
outside the vault. The certificate cannot be part of the graph, since the
key did not exist when the graph was built, so the instance asks for one:
it writes the key's SEC1 public point on `identity_req` until a chain
arrives on `identity_cert`, and again at two thirds of the held
certificate's lifetime. A chain is taken only when its leaf certifies this
key; any other is dropped and counted. The port carries net_proto frames,
and a chain is read only once its whole frame has arrived; a frame larger
than the instance holds is dropped whole. Until one is taken, a handshake that
reaches its Certificate is refused rather than presenting nothing honest.
A label identity is refused at construction alongside `cert_file` or
`key_file`, without a vault, or with either port unwired.

An issuer that takes proof of possession, such as a device signer redeeming
a claim, needs more than the point. With `identity_request: csr` the request
is a PKCS#10 instead (`[0x5D][len][DER]`): version 0, subject
`CN=<identity_subject>` or empty, the key's SubjectPublicKeyInfo, no
attributes, signed ecdsa-with-SHA256 in the vault. The TLS module builds the
whole request from the key it holds and a name from its params, so the
vault signs one shape for it and nothing a caller supplies: no other module
reaches the key's signature, and the request asserts only what a certificate
for the key would. The alternative, a vault lending a key's signature to a
named module, would let that module sign anything under the key, which is
wider than a request needs. The request is built once per key and resent as
it is; it is public, and replaying it is useless without the key.

With `trust_issuer`, the issuer of the chain the instance is certified
with — its last certificate — is also a trust anchor, placed after the
configured ones and re-adopted on every renewal: the authority a node's
peers chain to, minted at runtime where the graph could not name it. The
chain is adopted only when it is a certification path from the leaf up to
that certificate: each certificate names the next as its issuer and
carries its signature, and every certificate above the leaf is a CA
permitted to sign certificates within its path-length constraint. Any
other chain is dropped whole, so it is neither presented nor trusted.
`trust_issuer` needs a CA profile, since a pinned profile names keys and
not an authority, and a free anchor slot: with the configured anchors
already filling the table of eight, the instance refuses to construct.
Until a chain has arrived there is no anchor, so a peer's chain fails
closed. A renewal writes the adopted anchor over its slot; a handshake
still verifying a chain against the earlier one fails that verification
cleanly rather than reading the renewed anchor's key, and the peer
retries.

`trust: system` is answered by the `trust_store` module, which the
composer adds to a host graph naming it (a graph declares its own to name
the bundle, `bundle:`; a workload must). It reads the host's PEM bundle
once, through the `fs` contract — the first of
`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`,
`/etc/ssl/ca-bundle.pem` and `/etc/ssl/cert.pem` that opens — and judges
each chain it is asked about: an unordered chain of up to ten certificates
is built into a path of at most six intermediates to an anchor, with
validity at the consumer's time, CA shape, path length, keyUsage
keyCertSign, serverAuth EKU (an absent extension restricts nothing) and
RFC 5280 name constraints (dNSName, iPAddress, URI by host; a
directoryName subtree refuses) applied along it, and the name matched
against the leaf's SANs. Revocation is not consulted, and every verdict's
`checks` says so. The runtime holds no verifier of its own.

Under `trust: system` the adopted issuer adds to the platform's store as
the operator's `--ca` anchors do: the platform judges each chain first,
and one it refuses for an unknown issuer — as it refuses a node's runtime
authority — is walked against the instance's own anchors, the adopted
issuer among them. A client certificate, and a peer dialled by address,
are never put to the platform; they are walked against the instance's own
anchors directly.

Under `ca_uri`, `verify_uri` is either one URI, matched byte for byte, or
a path ending in `/`, which accepts any URI strictly under it — a
cluster's replicas, each its own name, by one listener; a path segment
that is `.`, `..` or empty never matches. Both the expectation and every
presented URI must be spelled in RFC 3986 unreserved characters,
sub-delims, `:`, `@` and `/` (no percent-encoding, query or fragment, any
of which would give one identity a second spelling), shaped
`scheme://authority/path` with a non-empty authority, and at most 128
bytes, the longest principal a session reports. A presented URI longer
than that never matches, so a peer is never accepted under a name its
session could not report. The build refuses a `verify_uri` outside this
rule, and so does the module at construction. The rule applies whatever
the trust source: a chain the platform vouches for under `trust: system`
is held to it on its leaf all the same. The URI SAN that satisfied the
check is reported as the session's principal in its `peer_identity`
record, on TLS and DTLS alike, with the SAN check flag; every other
profile reports none. A consumer that admits fewer peers than the trust
does names them by that principal or by key fingerprint
(`remote_channel`'s `peers`). The validity flag is set whenever the lifetime was
enforced: under `clock_policy: require`, for both `ca_dns` and
`ca_uri`. Until the platform vouches for its clock, such a client dials
nothing: each `CMD_CONNECT_TO` is answered `RETRY` on the requester's
tag, as it is while the client's own identity awaits its certificate, so
the consumer dials again shortly instead of paying for a handshake that
could only fail `no-clock`. The record's flags name the checks that ran: key possession
under every profile, the chain and EKU checks only under `ca_dns` and
`ca_uri`, the pin match only under `pinned`. A chain or a pin binds an
identity; an `insecure_no_verify` session reports key possession alone
and binds none.

An RSA identity always signs through the vault: the module carries no RSA
signer of its own, so on a target whose vault holds no RSA suite the
instance refuses to construct, and the composer refuses the graph first
from the target's `vault_suites` facts. The module reads the key in either
PKCS#1 or PKCS#8 form and stores the PKCS#1 body; its CertificateVerify is
`rsa_pss_rsae_sha256`, driven across steps by the vault's `RETRY`
protocol with the same digest each call.

Peer verification is a stepped job in every transport (tls, dtls, quic):
the chain walk records each RSA, ECDSA or Ed25519 link it accepts on shape
and policy, and the handshake pump verifies them one at a time from the
held Certificate message, with the peer's CertificateVerify checked the
same way:

- an RSA exponentiation on one job the instance owns, metered like the
  others: its start, the modulus's SHA-256 name a block a unit, the
  preparation's doublings and each Montgomery row are priced by the
  modulus's limbs (`rsa_cost`), and `rsa_rows_per_step` caps the units a
  step runs;
- an ECDSA verification, P-256 or P-384, or an Ed25519 verification, on
  the session's own metered job (`fluxor_sdk::crypto::p256`, `p384`,
  `ed25519`): the job runs in units each priced in instructions for the
  core, and a step runs as many as the provider's share of the kernel's
  step deadline pays for (`crypto::pace::Meter`). That share is the whole
  step's: the agreement, the verifications and the pool refill a step runs
  spend from one meter in turn, and a vault call that may spend the
  provider's share (a signature, a key's generation) is made only in a step
  where nothing has spent from it yet. The sequence of units
  depends only on the curve, never on the key, signature or message. Each
  verdict is the one-shot function's: for ECDSA, r and s in [1, n) and an
  on-curve key; for Ed25519, S below the group order, canonical on-curve
  encodings, small-order keys and R refused, and the cofactorless equation
  `[S]B = R + [k]A`.

On a host, where the kernel prices no units, a job runs whole in one step,
unless `ecdh_bits_per_step` is below 256, its default, which paces it at
one unit a step. An ML-DSA link is verified whole when the chain is walked,
as is the link into an anchor that shares its subject with another anchor
(so the walk can move to the next candidate). One handshake per instance
verifies at a time; the others wait their turn.

Every target verifies the same certificate suites — ECDSA P-256 and P-384,
Ed25519, ML-DSA-44/65/87 and RSA PKCS#1 v1.5 under SHA-256 or SHA-384 —
and offers the same `signature_algorithms`, in preference order:
`ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ed25519`,
`rsa_pss_rsae_sha256`, `rsa_pss_rsae_sha384`, `rsa_pkcs1_sha256`,
`rsa_pkcs1_sha384`. The PKCS#1 schemes are offered for certificate
signatures only; a CertificateVerify must use a scheme its key makes
(RFC 8446 §4.4.3), so a P-256 key answers with `ecdsa_secp256r1_sha256`, an
Ed25519 key with `ed25519`, an RSA key with RSA-PSS.

A P-384 identity signs `ecdsa_secp384r1_sha384` in the module on the
step's meter (`p384::Ecdsa384SignJob`): the RFC 6979 nonce a SHA-384
compression a unit, the comb walk in units of at most a few field
multiplications with every outcome chosen under masks, and the two Fermat
inversions, its bytes those of the one-shot signer; an ECDSA suite is a curve with its hash, so a P-384 key
signing under SHA-256 is refused as a signature the key does not make, and
a P-256 authority over a P-384 subject as a downgrade. A signature that
does not verify fails the session with `CERT_ERR_SIGNATURE` and a log line
naming the stage. The key exchange is stepped too: the P-256 agreement,
and each pool key minted in the background, is a metered job at the same
budget as a verification, and the X25519 ladder advances
`ecdh_bits_per_step` bits per step. A P-256 handshake that finds the
ephemeral key pool empty waits for the background refill rather than
minting a key in one step; `ecdh_fallback_keygen` counts those waits. A
metered P-384 verification inverts by Fermat's little theorem, so its
schedule stays fixed.

The MCU-class targets run the embedded profile of the module: one session
(a stream or a datagram one), no continuity shadow, and P-256 as the only key-exchange
group offered (X25519 is offered on the aarch64 builds). What bounds a
handshake on such a target is its curve arithmetic, which is why those
computations are metered against the kernel's step deadline. An RSA chain
verifies faster than an ECDSA one on that core. On an Armv6-M core a
P-384 Fermat bit costs more than a call's share of the step deadline, so
P-384 can be neither verified nor signed there: no module the RP2040 runs
does either (tls is not built for it, and its dns carries no DNSSEC
verifier).

## Entropy

Every random byte the kernel hands out — ISNs, tokens, the boot
incarnation, vault keys — comes from `hal::csprng_fill`. On every metal
target that is the kernel's random pool (`kernel::security::rng`): a
SHA-256 ratchet the platform's sources seed and every draw stirs, so no
byte handed out is a source's raw output. A pool no source has seeded
answers `RETRY` and hands out nothing; a module asks again on a later step,
and never receives bytes no source stood behind. Every platform seeds the
pool before any module is constructed, so a draw from `module_new` is
answered: the Pi 5's and RP2350's TRNGs from 64 bytes (RP2350 at boot, the
Pi 5 at the first draw), UEFI from the firmware's bytes and `RNDR` at boot.
RP2040 has no TRNG. Its ring oscillator's `RANDOMBIT` is credited with 1/8
bit a sample, so its 256-bit seed is 2,048 samples, taken at boot back to
back at the 10 µs the datasheet allows (about 21 ms, before the graph is
built); the domain loop then takes one sample a pass to reseed. Every raw
bit passes the SP 800-90B Repetition Count Test (cutoff 161) and Adaptive
Proportion Test (window 1,024, cutoff 979), cut for that 1/8 bit at
α = 2^-20; a failure stops the source for good, so a pool it has not seeded
stays unseeded.

On the Pi 5 the source
is the iproc-rng200 block (`src/platform/bcm2712.rs`): the generator is
enabled through `RNG_CTRL`, words are taken from its output FIFO only when
its count register says one is waiting, a master-fail lockout or a run of
zero words restarts the block through its soft resets, and a source that
yields nothing but zeros is refused. A zero word is never entropy, and a
successful return code is not either: consumers that mint identity from
randomness (the emission token, the incarnation) refuse an all-zero
result. A build check pins every register offset to the iproc-rng200 map,
and the fence rig scenario exercises the whole path on the silicon.

## Network Hardening

### conn_guard — TCP-SYN admission

Source: `modules/foundation/conn_guard/mod.rs`.

`conn_guard` sits between the NIC driver and the IP module on the RX path:

```
rp1_gem.frames_rx → conn_guard.frames_rx → ip.frames_rx
```

For each frame it parses Ethernet + IP (v4, or v6 through its hop-by-hop,
routing and destination-options headers) + TCP just enough to identify
pure SYNs (SYN set, ACK clear). Two budgets admit a SYN, both anchored at
the first SYN of their window (`rate_window_ms`, 1 s default): an
aggregate one over every source (`rate_limit_total`, by default the
table's worth of per-pair shares), so a flood of forged sources meets a
ceiling; and a per-`(local address, source)` one in a fixed-size table
(default 32 entries) — more than `rate_limit_per_ip` SYNs (default 16)
from one source at one local address in a window are dropped. Everything
else (non-TCP, non-SYN, within-budget traffic) passes through unchanged.
A new pair takes a free slot or one whose window has passed; while every
slot is inside its window the pair is judged by the aggregate budget alone
and not recorded, so fresh sources never clear a counter a live offender
is running up.

The `stacks/net.toml` entry for the Pi 5 ethernet variant injects
`conn_guard` between `rp1_gem` and `ip` automatically — HTTP/HTTPS YAML
configs pick it up without any per-config wiring.

### IP module MAC discipline

The IP module requires drivers to announce their MAC explicitly (an
ethertype-0 frame from the driver on connect). Absent an announcement,
inbound frames are discarded rather than used to infer the MAC — a
forged ARP or misconfigured peer cannot drive the stack to adopt an
arbitrary identity.

### ARP and DHCP hardening

Source: `modules/foundation/ip/arp.rs`, `modules/foundation/ip/dhcp.rs`.

- ARP gratuitous-reply defence: unsolicited claims on our IP from a
  different MAC trigger a gratuitous reply asserting our binding plus a
  `MSG_ERROR` to the consumer.
- DHCP transaction-ID and lease-source validation; servers outside the
  initially-chosen one are ignored for the rest of the session.

### Reorder buffer, NewReno, dynamic receive window

TCP-side resilience: bounded reorder buffer, NewReno congestion control
with fast-retransmit on triple-dup-ack, and a rcv_wnd that tracks
consumer-side read pressure. These are standard RFC-conformant behaviour
and are described at the top of `modules/foundation/ip/tcp.rs`.

### Step-split ECDH

The TLS module's P-256 agreement is broken into units so a single
handshake cannot block a second concurrent handshake for the full duration
of its ladder. `crates/fluxor-sdk/src/crypto/p256.rs::EcdhJob` holds the
ladder position; the handshake begins it on first entry, advances it by as
many units as the step's meter pays for, and takes the shared secret once
the ladder completes. The X25519 ladder is stepped by the `tls` module's
`ecdh_bits_per_step` parameter (default 256, the full ladder in one call);
on a host, a value below 256 also paces the metered jobs at one unit a step.

### TLS-level retransmit retention

`ip` retransmits from its own copy of what a connection sent, except on a
channel whose every consumer keeps its own copy (`retains_send`, which
`tls` declares on `cipher_in`): there `ip` grants the connection `RETX`
and keeps nothing, so the ciphertext exists once. On such a connection
`ip` signals the consumer over `stream_retx`:

- `MSG_RETX_ACK(conn_id, acked_seq, isn)` — the peer acknowledged up to
  `acked_seq`; `isn` is the sequence number of the stream's first byte.
- `MSG_RETX_REQUEST(conn_id, from_seq)` — replay data from this sequence.

The TLS module holds each emitted ciphertext record of a `RETX`-granted
connection in a per-session `retx_buf` (16 KiB on aarch64, 4 KiB
elsewhere: two of the largest records the target writes). Until the first
`MSG_RETX_ACK` its base counts stream bytes; the first one anchors
`retx_base_seq` at `isn` plus that offset, so the window is placed exactly
whatever was sent before it arrived, and each acknowledgement truncates it
up to the absolute TCP sequence number. On a request up to one segment of
it from `from_seq` goes back down as `CMD_RETX_RESEND`
(`[conn_id][seq][bytes]`), which `ip` sends at those sequence numbers
rather than as new data — no re-encryption, just re-delivery of the
ciphertext the peer is expecting. Because the window is the only copy, an
anchored window that cannot take the next record holds the record back
(`cipher_out` backpressure) rather than dropping bytes it retains. A
connection without the grant (every connection of the host net provider, any `ip`
connection on a channel shared with a plaintext consumer) holds no window
and is never sent a `stream_retx` frame.

### Record size agreement

A `tls` instance tells its peer how large a protected record it takes.
In both roles it offers RFC 8449 `record_size_limit`, the receive buffer
less the record header and the AEAD tag (a whole TLS 1.3 record where the
buffer holds one, 4075 bytes on the 4 KiB targets), and the client offers
RFC 6066 `max_fragment_length` beside it, the largest fragment class whose
protected record fits, for a server that implements only the older
extension. A server answers a limit with its own limit and a bare
fragment code with the same code, never both; a client refuses an
EncryptedExtensions that names a limit it did not offer, a limit under 64
or a fragment code outside the four defined. Each session then caps its
own records, handshake and application alike, at what the peer agreed to:
a Certificate longer than the peer's limit goes across several records,
and a `CMD_SEND` is split at the agreed size, not at the sender's own.

An inbound record larger than the buffer fails the session at its own
site with a log line naming both sizes. A client with a 4 KiB buffer
therefore speaks only to servers honouring one of the two extensions;
Go's `crypto/tls` honours neither and writes 16 KiB records, so a graph
dialling such a server from a Cortex-M target does not compose: the
`ota_registry` module, whose server is one, is limited to the `bcm2712`
target by its manifest's `hardware_targets`, as `trust: system` is refused
off-host.

### Who commands a provider

A stream or datagram provider admits a bind, and a send or close on a
datagram endpoint, as the owner the kernel attests for the channel the
command arrived on — `channel::FACTS` answers the owner of the module that
writes it (a fan-in's merge belongs to the graph's owner) — or, on a
workload network lane, the owner `NET_LANE_TAKE` handed the provider. No
record names an owner, so a consumer cannot bind as, or command the
endpoint of, an owner it is not.

## Horizontal Scaling

Because Fluxor's scaling answer is "more modules, not more threads", a
multi-lane HTTPS deployment is:

```yaml
execution:
  domains:
    - {name: nic}
    - {name: lane0}
    - {name: lane1}
modules:
  - {name: demux, domain: nic}
  - {name: ip_0, type: ip, domain: lane0}
  - {name: tls_0, type: tls, domain: lane0}
  - {name: ip_1, type: ip, domain: lane1}
  - {name: tls_1, type: tls, domain: lane1}
# wiring: the NIC to demux, each demux lane to its ip, each ip to its tls
```

`modules/foundation/demux/` 4-tuple-hashes inbound TCP/IPv4 frames to
one of two lanes (preserving connection affinity) and broadcasts
control-plane traffic (ARP, DHCP) to both. Each TLS instance loads its
own copy of the identity key material — key material is not shared
across lanes.

## Platform Hooks

- `hal::verify_integrity(&[u8], &[u8])` (`src/kernel/sys/hal.rs`) —
  byte-compare of a computed hash against a stored one, exercised on
  every module admission on every silicon.
- `kernel::dtb::read_ethernet_mac()` (`src/kernel/boot/dtb.rs`) — reads
  the `local-mac-address` property from the firmware-provided DTB. The
  rp1_gem driver consults this first and only falls back to its
  locally-administered default on failure, so no two Pi 5s share an
  on-wire MAC.

## Operational Notes

- Netboot infrastructure on a shared LAN should run its DHCP service in
  proxy mode (advertising PXE/TFTP options only, never handing out
  leases) so it cannot disrupt the production network's address
  assignment.

## Cryptography ownership

Source: `src/kernel/security/crypto/mod.rs`.

There is one body of crypto, the SDK's (`crates/fluxor-sdk/src/crypto/`):
module-side code (TLS, QUIC, the key vault) and the kernel's root of trust
link the same files. The loader's check runs *before* any PIC module is
admitted, so the kernel takes the code as a crate it links, never through
a module. The kernel keeps only what the root of trust needs: `ed25519`
verify for the loader and node-image signatures, `sha256` and `sha512`
their hashes, and HKDF-SHA256 (`hmac`) for `SEAL_KEY_DERIVE`. Everything
that signs, agrees or seals — P-256, Ed25519 signing, ML-DSA and the SHA-3
it expands from, RSA, ChaCha20-Poly1305, AES-GCM, and AES-CTR with
HMAC-SHA-1 for packets — is the key vault's.

P-256 has a compact implementation for Armv6-M (`p256_m0`, constant-time
per layer as its header states), a quarter the size of the wider one, which
the vault links on RP2040, whose flash cannot hold the other.

One source matters most for ML-DSA and SHA-3: the vault signs with the
same file a TLS module verifies with, so a disagreement between signer and
verifier over FIPS 204 or FIPS 202 is not expressible. Both files derive
their constants — Keccak's round constants and rho offsets from the FIPS
202 recurrences, the NTT twiddles from ζ = 1753 — instead of shipping the
tables a reference implementation would, so the definitions in the
standard are what the code runs.

## Related Documentation

- [module_architecture.md](module_architecture.md) — module binary format,
  manifest layout, loader lifecycle.
- [network.md](network.md) — net_proto, IP/TLS modules, consumer pattern.
- [network_boot.md](network_boot.md) — node-image signing, trust root,
  deployment flow.
- [abi_layers.md](abi_layers.md) — ABI layer boundaries, contract
  inventory, KEY_VAULT position.
- [hal_architecture.md](hal_architecture.md) — HAL boundaries and hooks.

## Composition Attestation and Key Custody

Source: `src/kernel/exec/scheduler/attest.rs` (the record, served by
`COMPOSITION_RECORD`), `modules/foundation/key_vault/`, contract
`crates/fluxor-abi/src/contracts/key_vault.rs` (`ATTEST_COMPOSITION`, `KEY_WRAP`,
`KEY_UNWRAP`, `AEAD_SEAL`, `AEAD_OPEN`).

The vault can sign what the kernel is running. `ATTEST_COMPOSITION`
builds the running-composition record from what the kernel holds — the
boot incarnation, the caller's challenge, the kernel's ABI-surface
digest, the SHA-256 of every loaded module blob with its size, every
instantiated module's name and parameter digest, every graph edge — ends
it with the vault's custody byte, and signs it with the named slot in that
suite's convention. The challenge makes an answer unreplayable; the
incarnation makes it unable to outlive the boot; the custody byte says what
the signature is worth (`DEVICE_HW`: this hardware runs exactly this
closure; `SOFTWARE`: a process that could be read does). The
**composition digest** — the record with the challenge zeroed — is the
composition's identity independent of who asked. None of this proves the
closure correct or authorised; it proves bytes and wiring.

Keys move between vaults only wrapped. `KEY_WRAP` seals a slot that
permits `usage::WRAP` for one destination: an ephemeral P-256 agreement
with the destination vault's public key, HKDF-SHA256 salted by the
destination's composition digest, ChaCha20-Poly1305 with that digest as
the associated data. `KEY_UNWRAP` on the destination recomputes its own
composition digest first and refuses when it differs — the key was
wrapped for the composition that was attested, and this is another.
No surface ever carries the key in the clear.

`AEAD_SEAL` / `AEAD_OPEN` on a `suite::AEAD_KEY` slot are the vault-held
sealing primitive: a fresh CSPRNG nonce per call, the key never leaving.
The quic module's resumption tickets are what use it — the ticket
is the session state sealed under a labelled vault key, two generations
alternating by parity so rotation never strands a live ticket. The AAD
binds a ticket to the generation that sealed it and to the instance's
replay scope — 16 CSPRNG bytes drawn once and living exactly as long as
the RAM store that enforces single use — so it opens only in the instance
that minted it: not after a restart, and not in a re-instantiation in the
same boot, either of which starts with an empty store.
Acceptance is single-use: a claim is retained for the ticket's whole
acceptance window, and a store with no free slot refuses the resumption
rather than evicting a live claim, since evicting one would make a
captured ticket acceptable again. No early data rides on a resumed
handshake — the transport offers and accepts none — so the ticket only
ever buys a one-round-trip resumption.

`BOOT_INCARNATION` (`kernel_abi`, 16 CSPRNG bytes per boot) is the value
any boot-bound token mixes in, so a token from a previous life of the
host is unmatchable by construction.

