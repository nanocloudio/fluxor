//! `fluxor-lane-loopback` — the provider the lane's tests drive.
//!
//! Echoes every port record back on the port it came in on, echoes every
//! dynamic-lane record back on its lane with the key in front, and serves
//! the loopback test contract ([`fluxor_host_lane::served::loopback`]). Its
//! argument, `;`-separated words, selects what a test observes:
//! `lie-digest` states another ABI surface digest in its `HELLO`;
//! `require=net_admin` makes network administration a privilege it cannot serve
//! without; `no-lanes` takes no dynamic lanes; `ends` takes ends: an
//! input's end is echoed as the end of that port's output (after its
//! records), a record `settle` asks to settle and a record `exit:<n>` ends
//! the run with status `n`; `metrics` reports telemetry readings: twelve,
//! instrument `i` reading `i` plus the port records it has echoed, its kind
//! a counter for even `i` and an up-down for odd; `serves=<names>` serves
//! those of `loopback` and `fs` (comma-separated, in order) rather than the
//! loopback contract alone, `fs` as files in memory ([`MemFs`]); and
//! `gate=<path>` takes a shared lock of that file before answering an `fs`
//! call, so a test holding it exclusively holds the answer. Given a
//! provider-to-provider link, it takes the owner facts its peer sends on
//! it.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::os::fd::OwnedFd;
use std::time::Duration;

use fluxor_abi::answer;
use fluxor_abi::contracts::storage::fs;
use fluxor_abi::contracts::telemetry as tlm;
use fluxor_abi::registry::fs::ID as FS;
use fluxor_abi::wire::hex::Hex;
use fluxor_host_lane::control::{lane, metrics, wants, OwnerFact};
use fluxor_host_lane::link;
use fluxor_host_lane::privilege::{self, named};
use fluxor_host_lane::provider::{args, Call, Handler, Identity, Outbox, Poll, Provider, Reply};
use fluxor_host_lane::served::loopback;

/// An open file of [`MemFs`].
struct Open {
    caller: (u16, u32),
    path: Vec<u8>,
    pos: usize,
}

/// Files in memory behind the `fs` contract, as the volume provider keeps
/// them: a handle answers the calling module that opened it alone. A path
/// ending in `/in-use` is one the provider itself refuses `BUSY`.
#[derive(Default)]
struct MemFs {
    gate: Option<std::fs::File>,
    files: HashMap<Vec<u8>, Vec<u8>>,
    open: Vec<Option<Open>>,
}

impl MemFs {
    /// Wait until no test holds the gate.
    fn pass_gate(&self) {
        if let Some(g) = &self.gate {
            g.lock_shared().expect("the gate is taken");
            g.unlock().expect("the gate is let go");
        }
    }

    fn open_count(&self) -> usize {
        self.open.iter().flatten().count()
    }

    fn release(&mut self, caller: (u16, u32)) {
        for o in &mut self.open {
            if o.as_ref().is_some_and(|o| o.caller == caller) {
                *o = None;
            }
        }
    }

    fn by_path(&mut self, caller: (u16, u32), opcode: u32, path: &[u8]) -> i32 {
        if path.ends_with(b"/in-use") {
            return answer::BUSY;
        }
        match opcode {
            fs::UNLINK => self.files.remove(path).map_or(answer::NOT_FOUND, |_| 0),
            fs::OPEN if !self.files.contains_key(path) => answer::NOT_FOUND,
            _ => {
                self.files.entry(path.to_vec()).or_default();
                let i = self
                    .open
                    .iter()
                    .position(Option::is_none)
                    .unwrap_or_else(|| {
                        self.open.push(None);
                        self.open.len() - 1
                    });
                self.open[i] = Some(Open {
                    caller,
                    path: path.to_vec(),
                    pos: 0,
                });
                i as i32
            }
        }
    }

    fn answer(&mut self, call: &Call<'_>, out: &mut [u8], data: &mut [u8]) -> Reply {
        self.pass_gate();
        let just = |rc| Reply {
            rc,
            out_len: 0,
            data_len: 0,
        };
        let caller = (call.caller.slot, call.caller.generation);
        if matches!(call.opcode, fs::OPEN | fs::OPEN_CREATE | fs::UNLINK) {
            return just(self.by_path(caller, call.opcode, call.arg));
        }
        let Some(slot) = usize::try_from(call.handle)
            .ok()
            .and_then(|i| self.open.get_mut(i))
            .filter(|o| o.as_ref().is_some_and(|o| o.caller == caller))
        else {
            return just(answer::BAD_HANDLE);
        };
        if call.opcode == fs::CLOSE {
            *slot = None;
            return just(0);
        }
        let Some(o) = slot else {
            return just(answer::BAD_HANDLE);
        };
        let file = self.files.entry(o.path.clone()).or_default();
        match call.opcode {
            fs::READ => {
                let left = file.get(o.pos..).unwrap_or(&[]);
                let n = left.len().min(data.len());
                data[..n].copy_from_slice(&left[..n]);
                o.pos += n;
                Reply {
                    rc: n as i32,
                    out_len: 0,
                    data_len: n,
                }
            }
            fs::WRITE => {
                let end = o.pos + call.data.len();
                if file.len() < end {
                    file.resize(end, 0);
                }
                file[o.pos..end].copy_from_slice(call.data);
                o.pos = end;
                just(call.data.len() as i32)
            }
            fs::SEEK => match fs::seek::parse(call.arg) {
                Some(at) => {
                    o.pos = at as usize;
                    just(0)
                }
                None => just(answer::INVALID),
            },
            fs::STAT => {
                let st = fs::Stat {
                    size: file.len() as u64,
                    mtime: 0,
                    ino: 0,
                    nlink: 1,
                };
                let rc = st.answer(out);
                Reply {
                    rc,
                    out_len: if rc < 0 { 0 } else { out.len() },
                    data_len: 0,
                }
            }
            fs::FSYNC => just(0),
            _ => just(answer::UNKNOWN_OP),
        }
    }
}

#[derive(Default)]
struct Loopback {
    fs: MemFs,
    next_handle: i32,
    destroyed: u32,
    released: u32,
    last_released: u16,
    held: VecDeque<(usize, Vec<u8>)>,
    /// `(slot, generation, pid, the netlink socket's protocol or -1)`.
    owners: Vec<(u16, u32, u32, i32)>,
    owners_gone: u32,
    /// `(key, draining)`.
    lanes: Vec<(u8, bool)>,
    lane_held: VecDeque<(u8, Vec<u8>)>,
    incarnation: [u8; 16],
    /// Ports whose input has ended, with whether it was cut short: their
    /// output's end is owed once their records are out.
    ends_owed: Vec<(usize, bool)>,
    /// Port records echoed.
    echoed: u64,
}

/// `CapEff`, `CapBnd`, `CapAmb` and `NoNewPrivs` of this process.
fn status_facts(out: &mut String) {
    let sets = privilege::sets();
    let _ = write!(
        out,
        "CapEff={:016x};CapBnd={:016x};CapAmb={:016x};NoNewPrivs={};",
        sets.effective,
        sets.bounding,
        sets.ambient,
        u8::from(privilege::no_new_privs())
    );
}

impl Handler for Loopback {
    fn metrics(&mut self, out: &mut Vec<metrics::Reading>) {
        out.extend((0..12u16).map(|id| metrics::Reading {
            id,
            kind: if id.is_multiple_of(2) {
                tlm::METRIC_COUNTER
            } else {
                tlm::METRIC_UPDOWN
            },
            value: u64::from(id) + self.echoed,
        }));
    }

    fn call(&mut self, call: &Call<'_>, out: &mut [u8]) -> (i32, usize) {
        if call.contract == FS {
            let r = self.fs.answer(call, out, &mut []);
            return (r.rc, r.out_len);
        }
        match call.opcode {
            loopback::ECHO => (call.arg.len() as i32, call.arg.len()),
            loopback::SLOW => {
                let ms = call
                    .arg
                    .get(..4)
                    .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
                std::thread::sleep(Duration::from_millis(u64::from(ms)));
                (0, 0)
            }
            loopback::MINT => {
                self.next_handle += 1;
                (self.next_handle, 0)
            }
            loopback::DESTROY => {
                self.destroyed += 1;
                (0, 0)
            }
            loopback::TALLY => {
                let mut t = [0u8; 10];
                t[..4].copy_from_slice(&self.destroyed.to_le_bytes());
                t[4..8].copy_from_slice(&self.released.to_le_bytes());
                t[8..10].copy_from_slice(&self.last_released.to_le_bytes());
                let n = t.len().min(out.len());
                out[..n].copy_from_slice(&t[..n]);
                (10, n)
            }
            loopback::FACTS => {
                let mut f = String::new();
                for &(s, g, pid, proto) in &self.owners {
                    let _ = write!(f, "owner={s}.{g}:{pid}:{proto};");
                }
                let _ = write!(f, "gone={};", self.owners_gone);
                let _ = write!(f, "open={};", self.fs.open_count());
                for &(k, d) in &self.lanes {
                    let _ = write!(f, "lane={k}{};", if d { ":drain" } else { "" });
                }
                let _ = write!(f, "inc={};", Hex(&self.incarnation));
                status_facts(&mut f);
                let n = f.len().min(out.len());
                out[..n].copy_from_slice(&f.as_bytes()[..n]);
                (n as i32, n)
            }
            _ => (fluxor_abi::answer::UNKNOWN_OP, 0),
        }
    }

    fn call_data(&mut self, call: &Call<'_>, out: &mut [u8], data: &mut [u8]) -> Reply {
        if call.contract == FS {
            return self.fs.answer(call, out, data);
        }
        match call.opcode {
            loopback::SUM => {
                let sum = call
                    .data
                    .iter()
                    .fold(0u32, |a, &b| a.wrapping_add(u32::from(b)));
                let len = (call.data.len() as u32).to_le_bytes();
                let n = out.len().min(4);
                out[..n].copy_from_slice(&len[..n]);
                Reply {
                    rc: (sum & 0x7FFF_FFFF) as i32,
                    out_len: n,
                    data_len: 0,
                }
            }
            loopback::FILL => {
                let want = call
                    .arg
                    .get(..4)
                    .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                    as usize;
                let seed = call.arg.get(4).copied().unwrap_or(0);
                let n = want.min(data.len());
                for (i, b) in data[..n].iter_mut().enumerate() {
                    *b = seed.wrapping_add(i as u8);
                }
                let rc = if want > data.len() {
                    fluxor_abi::answer::SHORT_BUFFER
                } else {
                    want as i32
                };
                Reply {
                    rc,
                    out_len: 0,
                    data_len: want,
                }
            }
            loopback::XOR => {
                let k = call.arg.first().copied().unwrap_or(0);
                for b in data.iter_mut() {
                    *b ^= k;
                }
                Reply {
                    rc: data.len() as i32,
                    out_len: 0,
                    data_len: data.len(),
                }
            }
            _ => {
                let (rc, out_len) = self.call(call, out);
                Reply {
                    rc,
                    out_len,
                    data_len: 0,
                }
            }
        }
    }

    fn record(&mut self, i: usize, rec: &[u8], out: &mut Outbox<'_>) {
        self.echoed += 1;
        if rec == b"settle" {
            out.settle();
        } else if let Some(n) = rec
            .strip_prefix(b"exit:")
            .and_then(|n| std::str::from_utf8(n).ok())
            .and_then(|n| n.parse().ok())
        {
            out.exit(n);
        }
        if !self.held.is_empty() || out.send(i, rec).is_err() {
            self.held.push_back((i, rec.to_vec()));
        }
    }

    fn released(&mut self, slot: u16, generation: u32) {
        self.fs.release((slot, generation));
        self.released += 1;
        self.last_released = slot;
    }

    fn owner(&mut self, fact: OwnerFact, netlink: Option<OwnedFd>) {
        let proto = netlink
            .as_ref()
            .and_then(fluxor_host_lane::control::socket_protocol)
            .unwrap_or(-1);
        self.owners
            .retain(|&(s, g, ..)| (s, g) != (fact.slot, fact.generation));
        self.owners
            .push((fact.slot, fact.generation, fact.process, proto));
    }

    fn owner_gone(&mut self, slot: u16, generation: u32) {
        self.owners_gone += 1;
        self.owners
            .retain(|&(s, g, ..)| (s, g) != (slot, generation));
    }

    fn lane(&mut self, op: u8, key: u8, _owner_slot: u16, _owner_generation: u32) {
        match op {
            lane::ADD => self.lanes.push((key, false)),
            lane::DEL => {
                self.lanes.retain(|&(k, _)| k != key);
                self.lane_held.retain(|(k, _)| *k != key);
            }
            lane::DRAIN => {
                if let Some(l) = self.lanes.iter_mut().find(|l| l.0 == key) {
                    l.1 = true;
                }
            }
            _ => {}
        }
    }

    fn lane_record(&mut self, key: u8, rec: &[u8], out: &mut Outbox<'_>) {
        let mut back = Vec::with_capacity(rec.len() + 1);
        back.push(key);
        back.extend_from_slice(rec);
        if !self.lane_held.is_empty() || out.lane_send(key, &back).is_err() {
            self.lane_held.push_back((key, back));
        }
    }

    fn ended(&mut self, i: usize, cut: bool, out: &mut Outbox<'_>) {
        self.ends_owed.push((i, cut));
        let _ = self.poll(out);
    }

    fn poll(&mut self, out: &mut Outbox<'_>) -> Poll {
        while let Some((i, rec)) = self.held.front() {
            if out.send(*i, rec).is_err() {
                break;
            }
            self.held.pop_front();
        }
        let held = &self.held;
        self.ends_owed.retain(|&(i, cut)| {
            if held.iter().any(|(k, _)| *k == i) {
                return true;
            }
            let _ = if cut { out.cut(i) } else { out.end(i) };
            false
        });
        while let Some((k, rec)) = self.lane_held.front() {
            if out.lane_send(*k, rec).is_err() {
                break;
            }
            self.lane_held.pop_front();
        }
        if self.held.is_empty() && self.lane_held.is_empty() {
            Poll::Idle
        } else {
            Poll::Holding
        }
    }
}

fn main() {
    let a = args();
    let words: Vec<&str> = a.split(';').map(str::trim).collect();
    let mut digest = fluxor_host_lane::PROTOCOL_DIGEST;
    if words.contains(&"lie-digest") {
        digest[0] ^= 0xFF;
    }
    let requires = if words.contains(&"require=net_admin") {
        named::NETWORK_ADMIN
    } else {
        0
    };
    let mut takes = if words.contains(&"no-lanes") {
        0
    } else {
        wants::LANES
    };
    if words.contains(&"ends") {
        takes |= wants::ENDS;
    }
    if words.contains(&"metrics") {
        takes |= wants::METRICS;
    }
    let word = |k: &str| words.iter().find_map(|w| w.strip_prefix(k));
    let contracts: Vec<u16> = word("serves=").map_or(vec![loopback::CONTRACT], |names| {
        names
            .split(',')
            .map(|n| match n {
                "fs" => FS,
                _ => loopback::CONTRACT,
            })
            .collect()
    });
    let gate = word("gate=").map(|p| std::fs::File::open(p).expect("the gate opens"));
    let id = Identity {
        contracts: &contracts,
        ports: loopback::PORTS,
        requires,
        wants: takes,
    };
    let mut p = match Provider::connect_speaking(&id, digest) {
        Ok(p) => p,
        Err(e) => {
            fluxor_host_lane::error!("{e}");
            std::process::exit(2);
        }
    };
    if let Some(l) = link::Link::given() {
        p.receive_link(l);
    }
    let mut h = Loopback {
        fs: MemFs {
            gate,
            ..MemFs::default()
        },
        incarnation: p.incarnation(),
        ..Loopback::default()
    };
    if let Err(e) = p.serve(&mut h) {
        fluxor_host_lane::error!("{e}");
        std::process::exit(1);
    }
}
