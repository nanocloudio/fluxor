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
//! call, so a test holding it exclusively holds the answer. `opens` gives
//! each lane an open set ([`Opens`]) in place of its echo, and has nothing
//! but a doorbell wake the provider; and `dies-handed`, besides, ends the
//! provider on what an earlier one left open. Given a provider-to-provider
//! link, it takes the owner facts its peer sends on it.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::os::fd::{AsFd, OwnedFd};
use std::time::Duration;

use fluxor_abi::answer;
use fluxor_abi::contracts::storage::fs;
use fluxor_abi::contracts::telemetry as tlm;
use fluxor_abi::registry::fs::ID as FS;
use fluxor_abi::wire::hex::Hex;
use fluxor_host_lane::control::{gate, lane, metrics, wants, Gate, OwnerFact};
use fluxor_host_lane::link;
use fluxor_host_lane::open_set::{Handed, Item};
use fluxor_host_lane::privilege::{self, named};
use fluxor_host_lane::provider::{
    args, Call, Handler, Identity, Outbox, Poll, Provider, Reply, Wake,
};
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

/// What each lane has open, with the word `opens`. A lane's records are then
/// tlv16 frames whose payload asks for something by name, and is answered in
/// kind ([`say`]): `open:<name>` opens a socket, which the runtime is given
/// to hold, and says `opened`; `take:<name>` is taken and never answered;
/// `close:<name>` closes the socket and says `gone`, the same as is owed for
/// one open. What is taken owes `failed`. What an earlier provider left open
/// is said `resumed`, with whether its socket came with it, or `late` when
/// a lane's gate was told before it was handed over.
#[derive(Default)]
struct Opens {
    /// Item numbers given out.
    given: u64,
    open: Vec<Opened>,
    /// Sockets that closed with their lane, `(key, item)`, to be let go of.
    closed: Vec<(u8, u64)>,
    /// End on what an earlier provider left open.
    dies: bool,
    /// A lane's gate has been told.
    gated: bool,
}

struct Opened {
    key: u8,
    item: u64,
    name: Vec<u8>,
    /// Held open for as long as this stands.
    _socket: Option<OwnedFd>,
}

/// The frame saying `word:name`.
fn say(word: &str, name: &[u8]) -> Vec<u8> {
    const SAID: u8 = 0x7E;
    let mut f = vec![SAID, (word.len() + 1 + name.len()) as u8, 0];
    f.extend_from_slice(word.as_bytes());
    f.push(b':');
    f.extend_from_slice(name);
    f
}

/// The word and the name a frame asks with.
fn asked(rec: &[u8]) -> Option<(&[u8], &[u8])> {
    let p = rec.get(3..)?;
    let at = p.iter().position(|&b| b == b':')?;
    Some((&p[..at], &p[at + 1..]))
}

impl Opens {
    fn account(&self, key: u8, rec: &[u8]) -> Option<Item> {
        match asked(rec)? {
            (b"open" | b"take", name) => Some(Item::new(self.given + 1, &say("failed", name), &[])),
            (b"close", name) => {
                let o = self.open.iter().find(|o| o.key == key && o.name == name)?;
                Some(Item::new(o.item, &say("gone", name), &[]))
            }
            _ => None,
        }
    }

    /// Act on `rec`, accounted as `item`: what is said, and the item then.
    fn act(
        &mut self,
        key: u8,
        rec: &[u8],
        item: Option<&Item>,
        out: &mut Outbox<'_>,
    ) -> Option<(Vec<u8>, Item)> {
        let (word, name) = asked(rec)?;
        let item = item?.number;
        self.given = self.given.max(item);
        if word == b"open" {
            let socket = OwnedFd::from(std::net::UdpSocket::bind("127.0.0.1:0").ok()?);
            out.lane_keep(key, item, socket.as_fd());
            self.open.push(Opened {
                key,
                item,
                name: name.to_vec(),
                _socket: Some(socket),
            });
            return Some((
                say("opened", name),
                Item::new(item, &say("gone", name), name),
            ));
        }
        if word == b"close" {
            self.open.retain(|o| o.item != item);
            out.lane_letgo(key, item);
            return Some((say("gone", name), Item::gone(item)));
        }
        None
    }

    fn resume(&mut self, key: u8, items: Vec<Handed>) -> Vec<(u8, Vec<u8>, Option<Item>)> {
        if self.dies {
            std::process::abort();
        }
        let word = if self.gated { "late" } else { "resumed" };
        items
            .into_iter()
            .map(|h| {
                self.given = self.given.max(h.number);
                let mut name = h.kept.clone();
                name.extend_from_slice(if h.handle.is_some() { b"+" } else { b"-" });
                self.open.push(Opened {
                    key,
                    item: h.number,
                    name: h.kept,
                    _socket: h.handle,
                });
                (key, say(word, &name), None)
            })
            .collect()
    }
}

#[derive(Default)]
struct Loopback {
    fs: MemFs,
    opens: Option<Opens>,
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
    lane_held: VecDeque<(u8, Vec<u8>, Option<Item>)>,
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
                self.lane_held.retain(|(k, ..)| *k != key);
                if let Some(o) = &mut self.opens {
                    let (gone, stay) = o.open.drain(..).partition(|o| o.key == key);
                    let gone: Vec<Opened> = gone;
                    o.closed.extend(gone.iter().map(|o| (key, o.item)));
                    o.open = stay;
                }
            }
            lane::DRAIN => {
                if let Some(l) = self.lanes.iter_mut().find(|l| l.0 == key) {
                    l.1 = true;
                }
            }
            _ => {}
        }
    }

    fn resume(&mut self, key: u8, items: Vec<Handed>) {
        if let Some(o) = &mut self.opens {
            self.lane_held.extend(o.resume(key, items));
        }
    }

    fn gate(&mut self, g: Gate) {
        if let Some(o) = &mut self.opens {
            o.gated |= g.on == gate::LANE;
        }
    }

    fn wake(&self) -> Wake {
        // A beat would make up for a doorbell that is not rung.
        let within = if self.opens.is_some() {
            Duration::from_secs(60)
        } else {
            Wake::BEAT.within
        };
        Wake { fd: None, within }
    }

    fn account(&self, key: u8, rec: &[u8]) -> Option<Item> {
        self.opens.as_ref()?.account(key, rec)
    }

    fn lane_record(&mut self, key: u8, rec: &[u8], item: Option<&Item>, out: &mut Outbox<'_>) {
        let (event, item) = if let Some(o) = &mut self.opens {
            let Some((event, item)) = o.act(key, rec, item, out) else {
                return;
            };
            (event, Some(item))
        } else {
            let mut back = Vec::with_capacity(rec.len() + 1);
            back.push(key);
            back.extend_from_slice(rec);
            (back, None)
        };
        if !self.lane_held.is_empty() || out.lane_commit(key, Some(&event), item.as_ref()).is_err()
        {
            self.lane_held.push_back((key, event, item));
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
        for (key, item) in self.opens.iter_mut().flat_map(|o| o.closed.drain(..)) {
            out.lane_letgo(key, item);
        }
        while let Some((k, rec, item)) = self.lane_held.front() {
            if out.lane_commit(*k, Some(rec), item.as_ref()).is_err() {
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
        opens: words.contains(&"opens").then(|| Opens {
            dies: words.contains(&"dies-handed"),
            ..Opens::default()
        }),
        ..Loopback::default()
    };
    if let Err(e) = p.serve(&mut h) {
        fluxor_host_lane::error!("{e}");
        std::process::exit(1);
    }
}
