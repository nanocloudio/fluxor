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
//! - an owner's network handle is a `NETLINK_ROUTE` socket inside its
//!   network namespace;
//! - the provider is `execveat`ed from a sealed `memfd` copy of the binary
//!   it hashed, and dies with the runtime by `PR_SET_PDEATHSIG` ([`spawn`]);
//! - a named privilege is a set of capabilities ([`privilege`]).
//!
//! A served contract's calls are framed with the caller the kernel names and
//! the op's `data` span ([`frame`]) and answered resumably ([`runtime`]).
//! The runtime side is [`runtime::Lane`]; the provider side is
//! [`provider::Provider`] with a [`provider::Handler`]. The provider API
//! (`Wake`'s descriptor, the owner handle as an `OwnedFd`) is this binding's.
//! A provider's log lines go through [`log`], one whole line per write.

#![allow(
    unsafe_code,
    reason = "a lane is shared memory, descriptor passing and a forked child: memfd, mmap, \
              sendmsg/recvmsg with SCM_RIGHTS and pre-exec descriptor placement are system calls \
              with no safe std equivalent"
)]

pub mod clock;
pub mod control;
pub mod frame;
pub mod input_queue;
pub mod log;
pub mod privilege;
pub mod provider;
pub mod ring;
pub mod runtime;
pub mod served;
pub mod spawn;

/// The ABI surface digest this build of the lane states and expects: the
/// one both ends were compiled against.
pub const ABI_SURFACE_DIGEST: [u8; 32] = fluxor_abi::abi_surface::ABI_SURFACE_DIGEST;
