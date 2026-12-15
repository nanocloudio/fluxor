//! The contracts a lane can carry, and the channels each declares.
//!
//! A served contract takes two table entries: its calls, runtime to
//! provider, and its answers, provider to runtime, each a mailbox of the
//! contract's own content type sized for the largest `arg` and `data` span
//! it takes. Both ends derive them from the contract id here, so a
//! provider's `HELLO` and the runtime's expectation are the same entries or
//! the lane is refused.
//!
//! Which way an op's `data` span moves is the registry's rule for it
//! ([`fluxor_abi::registry::gate::op_rule`]), the same rule the gateway
//! enforces; both ends read it, so a call's framing needs no direction
//! byte. A contract whose tables move in `data` names the most a lane
//! carries of one span ([`ServedContract::data_max`]): a bound on the
//! lane's mailbox, above any table its providers keep.

use fluxor_abi::answer;
use fluxor_abi::contracts::key_custody;
use fluxor_abi::registry::gate::{self, Bound, Dir};
use fluxor_contracts::channel_table::Entry;
use fluxor_contracts::host_lane::call::Span;

use crate::control::{dir, LaneEntry};
use crate::frame::{ANSWER_HDR, ANSWER_SPANS, CALL_HDR, CALL_SPANS};

/// The lane's word for a registry gate rule's span direction.
pub fn span_of(d: Dir) -> Span {
    match d {
        Dir::None => Span::None,
        Dir::In => Span::In,
        Dir::Out => Span::Out,
        Dir::InOut => Span::InOut,
    }
}
/// What the lane knows of a contract it carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServedContract {
    pub id: u16,
    pub call_ct: &'static [u8],
    pub answer_ct: &'static [u8],
    /// The longest `arg` any of its ops takes.
    pub arg_max: usize,
    /// The longest `data` span one call carries either way; 0 for a
    /// contract with no spans.
    pub data_max: usize,
    /// Ops whose non-negative answer is a handle the caller now holds.
    pub mints: &'static [u32],
    /// The op that frees such a handle (handle = it, no arg).
    pub destroy: u32,
    /// What the lane itself answers a call it did not start, its caller's
    /// call being out or the lane full: the contract's own word for "nothing
    /// was taken, ask again". `fs` says it `RETRY`, and gives `BUSY` to a
    /// failure of the call; the others resume by the key vault's rule, whose
    /// word for it is `BUSY`.
    pub refusal: i32,
    /// Whether `destroy` always releases and its caller never asks it again
    /// (`fs::CLOSE`): the lane then sees it to the provider however busy it
    /// is.
    pub destroy_always: bool,
}

impl ServedContract {
    /// Whether `op`'s answer is a handle the caller must collect or have
    /// destroyed for it.
    pub fn mints(&self, op: u32) -> bool {
        self.mints.contains(&op)
    }

    /// Which way `op`'s `data` span moves, and the most it may hold on this
    /// lane. `None` for an op the contract does not have.
    pub fn span(&self, op: u32) -> Option<(Span, usize)> {
        if (op >> 8) as u16 != self.id && self.id != loopback::CONTRACT {
            return None;
        }
        if self.id == loopback::CONTRACT {
            return loopback::span(op).map(|d| (span_of(d), self.data_max));
        }
        let rule = gate::op_rule(op)?;
        let max = match rule.data_max {
            Bound::Any => self.data_max,
            Bound::Bytes(n) => n.min(self.data_max),
        };
        Some((span_of(rule.data), max))
    }

    /// The contract's call and answer entries.
    pub fn entries(&self) -> [LaneEntry; 2] {
        let call = Entry::mailbox(
            self.call_ct,
            (CALL_HDR + CALL_SPANS + self.arg_max + self.data_max) as u32,
        )
        .expect("a served contract's content types are table names");
        let answer = Entry::mailbox(
            self.answer_ct,
            (ANSWER_HDR + ANSWER_SPANS + self.arg_max + self.data_max) as u32,
        )
        .expect("a served contract's content types are table names");
        [
            LaneEntry {
                entry: call,
                dirs: dir::DOWN,
            },
            LaneEntry {
                entry: answer,
                dirs: dir::UP,
            },
        ]
    }
}

/// The node's network control plane as a host provider serves it.
pub mod net {
    /// `net_route` call and answer records.
    pub const ROUTE_CALL_CT: &[u8] = b"NetRouteCall";
    pub const ROUTE_ANSWER_CT: &[u8] = b"NetRouteAnswer";
    /// `net_policy` call and answer records.
    pub const POLICY_CALL_CT: &[u8] = b"NetPolicyCall";
    pub const POLICY_ANSWER_CT: &[u8] = b"NetPolicyAnswer";
    /// The most one table span carries across the lane: above a whole
    /// segment, peer-route or held-address table, a READ of all three, and
    /// one policy table.
    pub const DATA_MAX: usize = 64 << 10;
    /// The longest `arg` a `net_policy` op takes (the table name).
    pub const POLICY_ARG_MAX: usize = 1024;
    /// The longest `arg` a `net_route` op takes (CAPS' word).
    pub const ROUTE_ARG_MAX: usize = 4;
}

/// A media stream's clock as a host provider serves it (`stream_clock`): the
/// playback provider answers from the samples it has consumed.
pub mod stream_clock {
    /// `stream_clock` call and answer records.
    pub const CALL_CT: &[u8] = b"StreamClockCall";
    pub const ANSWER_CT: &[u8] = b"StreamClockAnswer";
    /// The longest `arg` its one op takes: the 24-byte snapshot it answers.
    pub const ARG_MAX: usize = 24;
}

/// The node's volumes as a host provider serves them: `host_mount`, `fs`
/// over the volume roots, and `host_tree` under the tree root.
pub mod volume {
    /// `host_mount` call and answer records.
    pub const MOUNT_CALL_CT: &[u8] = b"HostMountCall";
    pub const MOUNT_ANSWER_CT: &[u8] = b"HostMountAnswer";
    /// The most one `host_mount` request carries: a projection's files
    /// whole, with room past the largest projection a consumer writes.
    pub const MOUNT_DATA_MAX: usize = 4 << 20;
    /// The longest `arg` a `host_mount` op takes (CAPS' word).
    pub const MOUNT_ARG_MAX: usize = 4;
    /// `fs` call and answer records.
    pub const FS_CALL_CT: &[u8] = b"VolumeFsCall";
    pub const FS_ANSWER_CT: &[u8] = b"VolumeFsAnswer";
    /// The most one `fs` read, write or directory listing carries across
    /// the lane; a larger span is refused (`INVALID`).
    pub const FS_DATA_MAX: usize = 1 << 20;
    /// The longest `arg` an `fs` op takes (`READLINK`'s answer room).
    pub const FS_ARG_MAX: usize = 1024;
    /// The `fs` ops whose answer is a handle.
    pub const FS_MINTS: &[u32] = &[
        fluxor_abi::registry::fs::OPEN,
        fluxor_abi::registry::fs::OPEN_CREATE,
        fluxor_abi::registry::fs::OPENDIR,
    ];
    /// `host_tree` call and answer records.
    pub const TREE_CALL_CT: &[u8] = b"HostTreeCall";
    pub const TREE_ANSWER_CT: &[u8] = b"HostTreeAnswer";
    /// The most one `host_tree` span carries: a `WRITE`'s bytes (an
    /// `ENTRY` record is at most `tree::entry::MAX`).
    pub const TREE_DATA_MAX: usize = 1 << 20;
    /// The longest `arg` a `host_tree` op takes (a tree's name).
    pub const TREE_ARG_MAX: usize = 255;
    /// The `host_tree` op whose answer is a handle.
    pub const TREE_MINTS: &[u32] = &[fluxor_abi::registry::host_tree::BEGIN];
}

/// Workloads as host processes, as the workload provider serves them:
/// `workload` (CREATE, its lifecycle, LOOKUP, CAPS, OPTIONS through the
/// name `host`) and `host_process`'s `CAPS`.
pub mod workload {
    /// `workload` call and answer records.
    pub const CALL_CT: &[u8] = b"WorkloadCall";
    pub const ANSWER_CT: &[u8] = b"WorkloadAnswer";
    /// The longest `arg` a `workload` op takes: CREATE's spec.
    pub const ARG_MAX: usize = fluxor_abi::registry::gate::ARG_MAX;
    /// The most one span carries: OPTIONS' directory. A host-process
    /// CREATE carries its whole spec in `arg`, so a CREATE with a span is
    /// refused (`TOO_BIG`).
    pub const DATA_MAX: usize = 4096;
    /// The `workload` ops whose answer is a handle.
    pub const MINTS: &[u32] = &[
        fluxor_abi::registry::workload::CREATE,
        fluxor_abi::registry::workload::LOOKUP,
    ];
    /// `host_process` call and answer records.
    pub const PROCESS_CALL_CT: &[u8] = b"HostProcessCall";
    pub const PROCESS_ANSWER_CT: &[u8] = b"HostProcessAnswer";
    /// The longest `arg` the `host_process` ops it serves take (CAPS').
    pub const PROCESS_ARG_MAX: usize = 4;
}

/// The lane facts of contract `id`, if a lane can carry it.
pub fn served(id: u16) -> Option<ServedContract> {
    if id == fluxor_abi::registry::workload::ID {
        return Some(ServedContract {
            id,
            call_ct: workload::CALL_CT,
            answer_ct: workload::ANSWER_CT,
            arg_max: workload::ARG_MAX,
            data_max: workload::DATA_MAX,
            mints: workload::MINTS,
            destroy: fluxor_abi::registry::workload::DESTROY,
            refusal: answer::BUSY,
            destroy_always: false,
        });
    }
    if id == fluxor_abi::registry::host_process::ID {
        return Some(ServedContract {
            id,
            call_ct: workload::PROCESS_CALL_CT,
            answer_ct: workload::PROCESS_ANSWER_CT,
            arg_max: workload::PROCESS_ARG_MAX,
            data_max: 0,
            mints: &[],
            destroy: u32::MAX,
            refusal: answer::BUSY,
            destroy_always: false,
        });
    }
    if id == fluxor_abi::registry::host_mount::ID {
        return Some(ServedContract {
            id,
            call_ct: volume::MOUNT_CALL_CT,
            answer_ct: volume::MOUNT_ANSWER_CT,
            arg_max: volume::MOUNT_ARG_MAX,
            data_max: volume::MOUNT_DATA_MAX,
            mints: &[],
            destroy: u32::MAX,
            refusal: answer::BUSY,
            destroy_always: false,
        });
    }
    if id == fluxor_abi::registry::host_tree::ID {
        return Some(ServedContract {
            id,
            call_ct: volume::TREE_CALL_CT,
            answer_ct: volume::TREE_ANSWER_CT,
            arg_max: volume::TREE_ARG_MAX,
            data_max: volume::TREE_DATA_MAX,
            mints: volume::TREE_MINTS,
            destroy: fluxor_abi::registry::host_tree::CLOSE,
            refusal: answer::BUSY,
            destroy_always: false,
        });
    }
    if id == fluxor_abi::registry::fs::ID {
        return Some(ServedContract {
            id,
            call_ct: volume::FS_CALL_CT,
            answer_ct: volume::FS_ANSWER_CT,
            arg_max: volume::FS_ARG_MAX,
            data_max: volume::FS_DATA_MAX,
            mints: volume::FS_MINTS,
            destroy: fluxor_abi::registry::fs::CLOSE,
            refusal: answer::RETRY,
            destroy_always: true,
        });
    }
    if id == fluxor_abi::registry::stream_clock::ID {
        return Some(ServedContract {
            id,
            call_ct: stream_clock::CALL_CT,
            answer_ct: stream_clock::ANSWER_CT,
            arg_max: stream_clock::ARG_MAX,
            data_max: 0,
            mints: &[],
            destroy: u32::MAX,
            refusal: answer::BUSY,
            destroy_always: false,
        });
    }
    if id == fluxor_abi::registry::key_custody::ID {
        return Some(ServedContract {
            id,
            call_ct: key_custody::CALL_CONTENT_TYPE,
            answer_ct: key_custody::ANSWER_CONTENT_TYPE,
            arg_max: key_custody::ARG_MAX,
            data_max: 0,
            mints: &[key_custody::GENERATE, key_custody::FIND],
            destroy: key_custody::DESTROY,
            refusal: answer::BUSY,
            destroy_always: false,
        });
    }
    if id == fluxor_abi::registry::net_route::ID {
        return Some(ServedContract {
            id,
            call_ct: net::ROUTE_CALL_CT,
            answer_ct: net::ROUTE_ANSWER_CT,
            arg_max: net::ROUTE_ARG_MAX,
            data_max: net::DATA_MAX,
            mints: &[],
            destroy: u32::MAX,
            refusal: answer::BUSY,
            destroy_always: false,
        });
    }
    if id == fluxor_abi::registry::net_policy::ID {
        return Some(ServedContract {
            id,
            call_ct: net::POLICY_CALL_CT,
            answer_ct: net::POLICY_ANSWER_CT,
            arg_max: net::POLICY_ARG_MAX,
            data_max: net::DATA_MAX,
            mints: &[],
            destroy: u32::MAX,
            refusal: answer::BUSY,
            destroy_always: false,
        });
    }
    if id == loopback::CONTRACT {
        return Some(ServedContract {
            id,
            call_ct: b"LoopbackCall",
            answer_ct: b"LoopbackAnswer",
            arg_max: loopback::ARG_MAX,
            data_max: loopback::DATA_MAX,
            mints: &[loopback::MINT],
            destroy: loopback::DESTROY,
            refusal: answer::BUSY,
            destroy_always: false,
        });
    }
    None
}

/// The test contract `fluxor-lane-loopback` serves. Its id is outside the
/// registry's contract space, so no graph can name it: only a test that
/// builds a lane by hand reaches it.
pub mod loopback {
    use fluxor_abi::registry::gate::Dir;

    pub const CONTRACT: u16 = 0xFF00;
    /// Longest `arg`.
    pub const ARG_MAX: usize = 256;
    /// Longest `data` span.
    pub const DATA_MAX: usize = 32 << 10;
    /// Answer `arg` as given; `rc` = its length.
    pub const ECHO: u32 = 0xFF00_0000;
    /// Answer after `[ms:u32]` milliseconds; `rc` = 0.
    pub const SLOW: u32 = 0xFF00_0001;
    /// Mint a handle; `rc` = it.
    pub const MINT: u32 = 0xFF00_0002;
    /// Destroy a minted handle; `rc` = 0.
    pub const DESTROY: u32 = 0xFF00_0003;
    /// Answer `[destroyed:u32][released:u32][last released slot:u16]`
    /// counts; `rc` = 10.
    pub const TALLY: u32 = 0xFF00_0004;
    /// `data` in: `rc` = the byte sum of the span, mod 2^31; `arg` out =
    /// `[len:u32]`.
    pub const SUM: u32 = 0xFF00_0005;
    /// `data` out: `arg` = `[want:u32][seed:u8]`; fills `want` bytes
    /// `seed, seed+1, …`. `rc` = `want`, or `SHORT_BUFFER` with what fits sent and
    /// `want` as the span's answered length when the span is shorter.
    pub const FILL: u32 = 0xFF00_0006;
    /// `data` in and out: every byte xor `arg[0]`; `rc` = the span's length.
    pub const XOR: u32 = 0xFF00_0007;
    /// `arg` out: what the provider knows, as text — owners, lanes, its
    /// capabilities and incarnation (`key=value;…`); `rc` = its length.
    pub const FACTS: u32 = 0xFF00_0008;
    /// The port table the loopback states.
    pub const PORTS: &str = "Echo:len32:4096;Bulk:mailbox:60000";

    /// Which way `op`'s span moves.
    pub fn span(op: u32) -> Option<Dir> {
        match op {
            ECHO | SLOW | MINT | DESTROY | TALLY | FACTS => Some(Dir::None),
            SUM => Some(Dir::In),
            FILL => Some(Dir::Out),
            XOR => Some(Dir::InOut),
            _ => None,
        }
    }
}
