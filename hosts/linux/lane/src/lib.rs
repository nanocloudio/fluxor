//! The host lane's Linux binding: how `fluxor-linux` and a host provider
//! process move records and calls between them.
//!
//! The lane itself — its terms (lane, control channel, ring, doorbell,
//! handle passing, sealing, execution, lifetime, privilege), its messages
//! and the ring layout — is the contract `fluxor_contracts::host_lane`,
//! which every host implements; `docs/architecture/host_lane.md` states it.
//! This crate is what Linux gives each term (`README.md` lists them):
//!
//! - a ring is a `memfd` sealed `F_SEAL_SHRINK|GROW|SEAL`, mapped shared by
//!   both processes ([`ring`]);
//! - the control channel is a `SOCK_SEQPACKET` socket pair, the provider's
//!   end at descriptor 3, and handles are `SCM_RIGHTS` descriptors
//!   ([`control`]);
//! - an owner's network handle is a `NETLINK_ROUTE` socket opened inside
//!   its user and network namespaces, crossing a provider-to-provider link
//!   ([`link`]) the spawner made, never the runtime;
//! - every provider is started by the node's spawner, `fluxor-linux`
//!   re-executed before the runtime parses anything, from records it read
//!   itself ([`spawner`]);
//! - the provider is `execveat`ed from a sealed `memfd` copy of the binary
//!   it hashed, and dies with its spawner by `PR_SET_PDEATHSIG` ([`spawn`]);
//! - a named privilege is a set of capabilities and groups, held under a
//!   non-root identity ([`privilege`]);
//! - a process the node starts for a workload or as a node command is
//!   confined by one mechanism: `no_new_privs`, its capability sets and a
//!   system-call filter ([`confine`]).
//!
//! A served contract's calls are framed as the contract states ([`frame`]) and answered resumably ([`runtime`]).
//! The runtime side is [`runtime::Lane`]; the provider side is
//! [`provider::Provider`] with a [`provider::Handler`]. The provider API
//! (`Wake`'s descriptor, the owner handle as an `OwnedFd`) is this binding's.
//! A provider's log lines go through [`log`], one whole line per write.
//! A host `errno` becomes a Fluxor answer in [`answer`] alone.

#![allow(
    unsafe_code,
    reason = "a lane is shared memory, descriptor passing and a forked child: memfd, mmap, \
              sendmsg/recvmsg with SCM_RIGHTS and pre-exec descriptor placement are system calls \
              with no safe std equivalent"
)]

pub mod answer;
pub mod clock;
pub mod confine;
pub mod control;
/// A served contract's call framing: the contract's.
pub use fluxor_contracts::host_lane::call as frame;
pub mod input_queue;
pub mod key_table;
pub mod link;
pub mod log;
pub mod node_ns;
pub mod open_set;
pub mod owned_links;
pub mod privilege;
pub mod provider;
pub mod ring;
pub mod runtime;
pub mod served;
pub mod spawn;
pub mod spawner;

/// Fill `buf` from the kernel's entropy (`getrandom(2)`, one call): true
/// when every byte was written. A short fill leaves the bytes past it as
/// they were.
pub fn fill_random(buf: &mut [u8]) -> bool {
    // SAFETY: `buf` is a live exclusive slice, writable for its length.
    let n = unsafe { libc::getrandom(buf.as_mut_ptr().cast(), buf.len(), 0) };
    n == buf.len() as isize
}

/// The lane protocol both ends of this build speak, stated in `HELLO`.
pub const PROTOCOL_DIGEST: [u8; 32] = fluxor_contracts::host_lane::PROTOCOL_DIGEST;

/// The ABI surface every binary linking this crate was built against, kept
/// whole in the binary so the composer that pins a provider finds it there
/// and refuses a provider built against another surface: the records and
/// calls a provider carries are the ABI's.
#[used]
pub static ABI_SURFACE_ATTESTATION: [u8; 32] = fluxor_abi::abi_surface::ABI_SURFACE_DIGEST;
