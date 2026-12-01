//! The volume provider's lane handler: `host_mount` answered by
//! [`HostMount`], `fs` by the confined file server ([`Server`]),
//! `host_tree` by the tree server ([`TreeServer`]).
//!
//! Both serve the node alone: a call whose caller does not act with the
//! node's authority is `DENIED` (the runtime registers the provider for the
//! node's owner; this is the provider's own word on it, not its boundary —
//! the policy is). A caller that is gone has its open files closed.

use fluxor_abi::registry::{fs, host_mount, host_tree};
use fluxor_host_lane::provider::{Call, Handler, Identity, Reply};

use crate::answer;
use crate::files::{Request, Server};
use crate::mount::{caller_key, HostMount};
use crate::trees::TreeServer;

/// The contracts the provider can serve.
pub const CONTRACTS: [u16; 3] = [host_mount::ID, fs::ID, host_tree::ID];

/// The contracts this start serves: those the composer's `serves` word
/// names (comma-separated contract names), or every one it can when its
/// argument names none — `host_tree` only with a tree root (`trees`).
/// `Err` for a contract it does not serve, or `host_tree` named with no
/// tree root.
pub fn contracts_of(args: &[(String, String)], trees: bool) -> Result<Vec<u16>, String> {
    let Some((_, list)) = args.iter().find(|(k, _)| k == "serves") else {
        return Ok(CONTRACTS
            .iter()
            .copied()
            .filter(|&c| trees || c != host_tree::ID)
            .collect());
    };
    list.split(',')
        .filter(|c| !c.is_empty())
        .map(|c| {
            let id = fluxor_abi::registry::contract_id(c)
                .filter(|id| CONTRACTS.contains(id))
                .ok_or_else(|| format!("it serves no contract `{c}`"))?;
            if id == host_tree::ID && !trees {
                return Err("it serves host_tree, but the spawner told it no tree root".into());
            }
            Ok(id)
        })
        .collect()
}

/// What the provider says it is at `HELLO`: `contracts`, no ports, and
/// nothing it cannot serve without (an unprivileged node is answered
/// `EPERM` by the host, and `host_mount`'s `CAPS` says what it holds).
pub fn identity(contracts: &[u16]) -> Identity<'_> {
    Identity {
        contracts,
        ports: "",
        requires: 0,
        wants: 0,
    }
}

/// The handler.
pub struct Volume {
    pub mount: HostMount,
    pub files: Server,
    /// `host_tree`, when this start serves it.
    pub trees: Option<TreeServer>,
}

impl Volume {
    fn answer(&mut self, call: &Call<'_>, out: &mut [u8], data: &mut [u8]) -> Reply {
        let refuse = |rc| Reply {
            rc,
            out_len: 0,
            data_len: 0,
        };
        if !call.caller.acts_for_node() {
            return refuse(answer::DENIED);
        }
        if call.contract == host_mount::ID {
            let caller = caller_key(call.caller.slot, call.caller.generation);
            // A span moving in arrives as `call.data`; one moving out is
            // `data`'s room.
            let mut inbound;
            let span: &mut [u8] = if call.opcode == host_mount::ROOT {
                data
            } else {
                inbound = call.data.to_vec();
                &mut inbound
            };
            let rc = self.mount.call(caller, call.opcode, out, span);
            let data_len = if call.opcode == host_mount::ROOT && rc >= 0 {
                rc as usize
            } else {
                0
            };
            let out_len = if call.opcode == host_mount::CAPS && rc == 0 {
                4
            } else {
                0
            };
            return Reply {
                rc,
                out_len,
                data_len,
            };
        }
        if call.contract == host_tree::ID {
            let Some(trees) = self.trees.as_ref() else {
                return refuse(answer::UNKNOWN_OP);
            };
            let r = trees.call(Request {
                caller: (call.caller.slot, call.caller.generation),
                opcode: call.opcode,
                handle: call.handle,
                arg: out.to_vec(),
                data: call.data.to_vec(),
            });
            let n = r.answer.out_len.min(out.len()).min(r.arg.len());
            out[..n].copy_from_slice(&r.arg[..n]);
            return Reply {
                rc: r.answer.rc,
                out_len: n,
                data_len: 0,
            };
        }
        if call.contract != fs::ID {
            return refuse(answer::UNKNOWN_OP);
        }
        let span = if call.data.is_empty() {
            data.to_vec()
        } else {
            call.data.to_vec()
        };
        let r = self.files.call(Request {
            caller: (call.caller.slot, call.caller.generation),
            opcode: call.opcode,
            handle: call.handle,
            arg: out.to_vec(),
            data: span,
        });
        let n = r.answer.out_len.min(out.len()).min(r.arg.len());
        out[..n].copy_from_slice(&r.arg[..n]);
        let d = r.answer.data_len.min(data.len()).min(r.data.len());
        data[..d].copy_from_slice(&r.data[..d]);
        Reply {
            rc: r.answer.rc,
            out_len: n,
            data_len: d,
        }
    }
}

impl Handler for Volume {
    fn call(&mut self, call: &Call<'_>, out: &mut [u8]) -> (i32, usize) {
        let r = self.answer(call, out, &mut []);
        (r.rc, r.out_len)
    }

    fn call_data(&mut self, call: &Call<'_>, out: &mut [u8], data: &mut [u8]) -> Reply {
        self.answer(call, out, data)
    }

    fn released(&mut self, slot: u16, generation: u32) {
        self.files.release((slot, generation));
        if let Some(t) = &self.trees {
            t.release((slot, generation));
        }
    }
}
