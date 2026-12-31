//! The workload provider's lane handler.
//!
//! - **Calls.** `workload` through the name `host`: CREATE (asynchronous:
//!   checked against the policy and answered at once with the handle, the
//!   sandbox realised on one of the policy's builders (each CREATE's work
//!   independent of every other's, so a slow one holds up no other), its
//!   owner reported realised or failed by `OWNER_EVENT`), START, WAIT, SIGNAL, PAUSE, RESUME, DESTROY
//!   (by handle or identity), LOOKUP, CAPS, OPTIONS; and `host_process`'s
//!   CAPS. A handle is the provider's index of the workload's slot, with
//!   the slot's generation above it, so a handle outliving its workload
//!   names nothing.
//! - **Binding.** A workload acts for the owner whose module created it:
//!   only a caller of that owner, or one acting with the node's authority,
//!   acts on it (`DENIED` otherwise).
//! - **Lanes.** Sessions ([`crate::session`]) on the lanes the runtime
//!   attaches, one per (owner, consumer). Each is an item of its lane's open
//!   set from the `OPEN` that asks for it to the record that ends it, so its
//!   consumer is told how it ended though this provider ends first: every
//!   process a session runs, and every workload, ends with the provider.
//! - **Link.** For a workload with a network of its own, the owner's host
//!   process and the `NETLINK_ROUTE` socket opened inside its namespaces go
//!   to the network provider over the link the spawner hands this provider;
//!   its end goes the same way. The provider keeps each socket while the
//!   workload runs: when the network provider starts again the spawner
//!   hands a fresh link, and every running workload's fact and socket go
//!   over it again.
//! - **Releases.** An owner the runtime frees takes its workloads; a
//!   caller that is gone takes the failed CREATEs it held.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::mpsc::{Receiver, Sender};

use fluxor_abi::answer;
use fluxor_abi::contracts::workload as wl;
use fluxor_abi::platform::linux::host_process as hp;
use fluxor_abi::platform::linux::host_process::session as s;
use fluxor_abi::registry::{host_process, workload};
use fluxor_host_lane::control::{gate, lane, Gate, OwnerFact};
use fluxor_host_lane::link::{Link, OWNERS};
use fluxor_host_lane::open_set::Item;
use fluxor_host_lane::provider::{Call, Handler, Identity, Outbox, Poll, Reply, Wake};

use crate::policy::Policy;
use crate::sandbox::{self, Built, HpSlot, Spec};
use crate::session::{self, exited, frame, refused, unframe, LogRing, Session};

/// The contracts the provider serves.
pub const CONTRACTS: [u16; 2] = [workload::ID, host_process::ID];

/// Handle bits naming the slot; the generation is above them.
const SLOT_BITS: u32 = 12;
const SLOT_MASK: i32 = (1 << SLOT_BITS) - 1;
/// The most slots a handle names.
pub const SLOTS_MAX: usize = 1 << SLOT_BITS;

/// Sessions open at once across every lane.
pub const SESSIONS_MAX: usize = 256;

/// What the provider says it is at `HELLO`.
pub fn identity() -> Identity<'static> {
    Identity {
        contracts: &CONTRACTS,
        ports: "",
        requires: 0,
        wants: fluxor_host_lane::control::wants::LANES,
    }
}

/// A workload's state.
enum State {
    /// Being realised on the builder thread; `destroy` once DESTROY came
    /// meanwhile.
    Creating {
        destroy: bool,
    },
    Ready(Box<HpSlot>),
    /// It could not be realised, and why.
    Failed(i32),
}

/// One workload.
struct Workload {
    generation: u32,
    /// Its owner, as the kernel admitted it.
    owner: (u16, u32),
    uid: [u8; 16],
    /// The owner uid of the module that created it.
    holder: [u8; 16],
    /// The calling module that created it, `(slot, generation)`.
    creator: (u16, u32),
    state: State,
    log: LogRing,
    /// The network provider was told its host process.
    told: bool,
    /// The `NETLINK_ROUTE` socket inside its namespaces, kept while it runs
    /// so a network provider that starts again is told it again.
    netlink: Option<OwnedFd>,
}

/// A spawn for a builder.
struct Job {
    idx: usize,
    generation: u32,
    spec: Spec,
}

/// A spawn done.
struct Done {
    idx: usize,
    generation: u32,
    built: Result<Built, i32>,
}

/// A lane, as the provider holds it.
struct LaneState {
    key: u8,
    owner: (u16, u32),
    open: bool,
}

/// A record owed on lane `key`.
struct Owed {
    key: u8,
    rec: Vec<u8>,
    /// How its session stands once it is told.
    item: Item,
}

/// The handler.
pub struct WorkloadProvider {
    policy: Policy,
    workloads: Vec<Option<Workload>>,
    generations: Vec<u32>,
    jobs: Sender<Job>,
    done: Receiver<Done>,
    /// The builder's doorbell: readable when a spawn is done.
    bell: OwnedFd,
    lanes: Vec<LaneState>,
    sessions: Vec<Session>,
    /// The number the next session's item takes.
    next_item: u64,
    /// Lane records owed, oldest first.
    owed: Vec<Owed>,
    /// Owner events owed to the runtime.
    events: Vec<(u16, u32, i32)>,
    link: Option<Link>,
    /// Everything this handler waits on, for its wake.
    epoll: OwnedFd,
}

fn eventfd() -> OwnedFd {
    // SAFETY: integer arguments.
    let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    assert!(fd >= 0, "an eventfd");
    // SAFETY: a descriptor just returned to us.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

impl WorkloadProvider {
    /// A handler under `policy`, with its builders started, and the link
    /// channel the spawner gave it when the image pairs it with a network
    /// provider.
    pub fn new(policy: Policy, link: Option<Link>) -> WorkloadProvider {
        let bell = eventfd();
        let builder_policy = policy.clone();
        // Each CREATE's work on a builder of its own, up to the policy's
        // number at once ([`crate::builders`]).
        let (jobs, done) = crate::builders::start(
            policy.builders,
            move |job: Job| Done {
                idx: job.idx,
                generation: job.generation,
                built: sandbox::spawn(&builder_policy, job.idx, &job.spec),
            },
            bell.as_raw_fd(),
        );
        let cap = policy.capacity().min(SLOTS_MAX);
        // SAFETY: integer arguments.
        let ep = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        assert!(ep >= 0, "an epoll instance");
        // SAFETY: a descriptor just returned to us.
        let epoll = unsafe { OwnedFd::from_raw_fd(ep) };
        let p = WorkloadProvider {
            policy,
            workloads: (0..cap).map(|_| None).collect(),
            generations: vec![0; cap],
            jobs,
            done,
            bell,
            lanes: Vec::new(),
            sessions: Vec::new(),
            next_item: 0,
            owed: Vec::new(),
            events: Vec::new(),
            link,
            epoll,
        };
        p.watch(p.bell.as_raw_fd());
        if let Some(l) = p.link.as_ref() {
            p.watch(l.channel_fd());
        }
        p
    }

    fn watch(&self, fd: RawFd) {
        let mut ev = libc::epoll_event {
            events: (libc::EPOLLIN | libc::EPOLLHUP | libc::EPOLLET) as u32,
            u64: fd as u64,
        };
        // SAFETY: a live epoll and event, on a descriptor the caller holds.
        unsafe { libc::epoll_ctl(self.epoll.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &mut ev) };
    }

    fn unwatch(&self, fd: RawFd) {
        // SAFETY: as above; a descriptor not watched is ignored.
        unsafe {
            libc::epoll_ctl(
                self.epoll.as_raw_fd(),
                libc::EPOLL_CTL_DEL,
                fd,
                core::ptr::null_mut(),
            )
        };
    }

    fn handle_of(&self, idx: usize) -> i32 {
        ((self.generations[idx] << SLOT_BITS) as i32) | idx as i32
    }

    /// The slot a handle names, while its generation is the slot's.
    fn slot_of(&self, handle: i32) -> Option<usize> {
        if handle < 0 {
            return None;
        }
        let idx = (handle & SLOT_MASK) as usize;
        let generation = (handle >> SLOT_BITS) as u32;
        (idx < self.workloads.len()
            && self.generations[idx] == generation
            && self.workloads[idx].is_some())
        .then_some(idx)
    }

    fn may_use(call: &Call<'_>, w: &Workload) -> bool {
        call.caller.acts_for_node() || call.caller.owner_uid == w.holder
    }

    /// The workload `handle` names, for this caller: `INVALID` for none,
    /// `DENIED` for one it may not act on.
    fn workload_for(&self, call: &Call<'_>) -> Result<usize, i32> {
        let idx = self.slot_of(call.handle).ok_or(answer::INVALID)?;
        let w = self.workloads[idx].as_ref().ok_or(answer::INVALID)?;
        if !Self::may_use(call, w) {
            return Err(answer::DENIED);
        }
        Ok(idx)
    }

    fn by_identity(&self, uid: &[u8]) -> Option<usize> {
        self.workloads
            .iter()
            .position(|w| w.as_ref().is_some_and(|w| w.uid[..] == *uid))
    }

    fn create(&mut self, call: &Call<'_>) -> i32 {
        let Some(owner) = call.admitted else {
            // A CREATE reaches this provider through the kernel's admission
            // alone.
            return answer::INVALID;
        };
        let (h, spec) = match crate::source::spec_of(call.arg) {
            Ok(x) => x,
            Err(e) => return e,
        };
        if let Err(e) = self.policy.check(&spec) {
            return e;
        }
        if self.workloads.iter().flatten().any(|w| {
            !matches!(w.state, State::Failed(_)) && (w.owner == owner || w.uid == h.identity)
        }) {
            return answer::EXISTS;
        }
        let Some(idx) = (0..self.workloads.len())
            .find(|&i| self.workloads[i].is_none() && sandbox::slot_reusable(&self.policy, i))
        else {
            return answer::NO_MEMORY;
        };
        let generation = (self.generations[idx].wrapping_add(1)) & ((1 << (31 - SLOT_BITS)) - 1);
        self.generations[idx] = generation.max(1);
        let generation = self.generations[idx];
        self.workloads[idx] = Some(Workload {
            generation,
            owner,
            uid: h.identity,
            holder: call.caller.owner_uid,
            creator: (call.caller.slot, call.caller.generation),
            state: State::Creating { destroy: false },
            log: LogRing::default(),
            told: false,
            netlink: None,
        });
        if self
            .jobs
            .send(Job {
                idx,
                generation,
                spec,
            })
            .is_err()
        {
            self.workloads[idx] = None;
            return answer::IO_FAILED;
        }
        log::info!(
            "[workload] slot {idx} for owner slot {} generation {}: compute_milli={} \
             memory_bytes={} max_tasks={} storage_bytes={}",
            owner.0,
            owner.1,
            h.compute_milli,
            h.memory_bytes,
            h.max_tasks,
            h.storage_bytes
        );
        self.handle_of(idx)
    }

    /// End workload `idx` now: its sessions, its processes, its control
    /// group, and the network provider told it is gone.
    fn release(&mut self, idx: usize) {
        let Some(w) = self.workloads[idx].as_mut() else {
            return;
        };
        if let State::Creating { destroy } = &mut w.state {
            // Ended as soon as the builder hands it over.
            *destroy = true;
            return;
        }
        let mut w = self.workloads[idx].take().unwrap_or_else(|| unreachable!());
        self.end_sessions_of(idx);
        if let State::Ready(slot) = &mut w.state {
            self.unwatch(slot.out_r);
            // SAFETY: the slot's own intermediate.
            unsafe { sandbox::end(slot) };
            sandbox::remove_cgroup(slot);
        }
        if w.told {
            if let Some(l) = self.link.as_ref() {
                let _ = l.send_owner_gone(w.owner.0, w.owner.1);
            }
        }
    }

    /// The spawner handed a fresh link (the network provider started
    /// again): every running workload's fact and network socket go over
    /// it, the new peer knowing nothing of the old.
    fn relink(&mut self) -> bool {
        let Some(l) = self.link.as_mut() else {
            return false;
        };
        let held = l.peer(OWNERS).is_some();
        if l.renew() & (1 << OWNERS) == 0 {
            return false;
        }
        if held {
            log::info!(
                "[workload] the spawner handed a fresh link: telling the network provider again"
            );
        } else {
            log::info!("[workload] linked to the network provider");
        }
        let l = self.link.as_ref().unwrap_or_else(|| unreachable!());
        for w in self.workloads.iter_mut().flatten() {
            let State::Ready(slot) = &w.state else {
                continue;
            };
            let Some(nl) = w.netlink.as_ref() else {
                continue;
            };
            if slot.reaped {
                continue;
            }
            let fact = OwnerFact {
                slot: w.owner.0,
                generation: w.owner.1,
                owner_uid: w.uid,
                process: slot.container_pid as u32,
            };
            w.told = l.send_owner(&fact, Some(nl)).is_ok();
        }
        true
    }

    fn end_sessions_of(&mut self, idx: usize) {
        let mut k = 0;
        while k < self.sessions.len() {
            if self.sessions[k].workload == idx {
                let mut sess = self.sessions.swap_remove(k);
                for fd in sess.fds() {
                    self.unwatch(fd);
                }
                let rec = exited(sess.id, sess.close());
                self.owed.push(Owed {
                    key: sess.lane,
                    rec,
                    item: Item::gone(sess.item),
                });
            } else {
                k += 1;
            }
        }
    }

    fn caps(&self) -> u32 {
        let mut postures = wl::caps::POSTURE_ISOLATED;
        if self.policy.null_sandboxes {
            postures |= wl::caps::POSTURE_SHARED;
        }
        if fluxor_host_lane::confine::filter_available() {
            postures |= wl::caps::POSTURE_HARDENED;
        }
        let mut ops = wl::caps::SIGNAL | wl::caps::LOOKUP;
        if self.policy.cgroup.is_some() {
            ops |= wl::caps::PAUSE;
        }
        postures | hp::CAPS_SOURCE_HOST_PROCESS | ops
    }

    fn source_caps(&self) -> u32 {
        let mut c = hp::caps::ROOT_READ_ONLY | hp::caps::GROUPS | hp::caps::GROUPS_STRICT;
        if self.policy.cap_ceiling != 0 {
            c |= hp::caps::CAP_ADD;
        }
        if fluxor_host_lane::confine::filter_available() {
            c |= hp::caps::SYSCALL_FILTER;
        }
        if self.policy.privilege == Some(fluxor_host_lane::spawner::PrivilegeMode::Rooted) {
            c |= hp::caps::ROOTED;
        }
        // A declared interface is a device of the host's TUN driver.
        if std::path::Path::new("/dev/net/tun").exists() {
            c |= hp::caps::NET;
        }
        c
    }

    fn answer(&mut self, call: &Call<'_>, out: &mut [u8], data: &mut [u8]) -> Reply {
        let r = |rc: i32| Reply {
            rc,
            out_len: 0,
            data_len: 0,
        };
        if call.contract == host_process::ID {
            return if call.opcode == host_process::CAPS {
                let rc = fluxor_abi::kernel_abi::caps_word::answer(out, self.source_caps());
                Reply {
                    rc,
                    out_len: if rc == 0 { 4 } else { 0 },
                    data_len: 0,
                }
            } else {
                r(answer::UNKNOWN_OP)
            };
        }
        match call.opcode {
            workload::CREATE if call.handle < 0 => r(self.create(call)),
            workload::CAPS => {
                let rc = fluxor_abi::kernel_abi::caps_word::answer(out, self.caps());
                Reply {
                    rc,
                    out_len: if rc == 0 { 4 } else { 0 },
                    data_len: 0,
                }
            }
            workload::OPTIONS => {
                let n = write_option_directory(data, crate::source::OPTIONS);
                if n == 0 {
                    r(answer::SHORT_BUFFER)
                } else {
                    Reply {
                        rc: n as i32,
                        out_len: 0,
                        data_len: n,
                    }
                }
            }
            workload::LOOKUP | workload::DESTROY if call.handle < 0 => {
                let Some(uid) = call.arg.get(..16) else {
                    return r(answer::INVALID);
                };
                let Some(idx) = self.by_identity(uid) else {
                    return r(answer::NOT_FOUND);
                };
                let w = self.workloads[idx]
                    .as_ref()
                    .unwrap_or_else(|| unreachable!());
                if !Self::may_use(call, w) {
                    return r(answer::DENIED);
                }
                if call.opcode == workload::DESTROY {
                    self.release(idx);
                    return r(answer::OK);
                }
                if matches!(w.state, State::Failed(_)) {
                    return r(answer::NOT_FOUND);
                }
                out[..2].copy_from_slice(&w.owner.0.to_le_bytes());
                out[2..6].copy_from_slice(&w.owner.1.to_le_bytes());
                Reply {
                    rc: self.handle_of(idx),
                    out_len: 6,
                    data_len: 0,
                }
            }
            workload::START
            | workload::WAIT
            | workload::SIGNAL
            | workload::PAUSE
            | workload::RESUME
            | workload::DESTROY => {
                let idx = match self.workload_for(call) {
                    Ok(i) => i,
                    Err(e) => return r(e),
                };
                if call.opcode == workload::DESTROY {
                    self.release(idx);
                    return r(answer::OK);
                }
                let w = self.workloads[idx]
                    .as_mut()
                    .unwrap_or_else(|| unreachable!());
                match (&mut w.state, call.opcode) {
                    (State::Creating { .. }, workload::WAIT) => {
                        out[0] = wl::STATE_CREATING;
                        out[1..5].copy_from_slice(&0i32.to_le_bytes());
                        Reply {
                            rc: 5,
                            out_len: 5,
                            data_len: 0,
                        }
                    }
                    (State::Creating { .. }, _) => r(answer::RETRY),
                    (State::Failed(e), workload::WAIT) => {
                        out[0] = wl::STATE_FAILED;
                        out[1..5].copy_from_slice(&e.to_le_bytes());
                        Reply {
                            rc: 5,
                            out_len: 5,
                            data_len: 0,
                        }
                    }
                    (State::Failed(e), workload::START) => r(*e),
                    (State::Failed(_), _) => r(answer::INVALID),
                    (State::Ready(slot), workload::START) => r(slot.start()),
                    (State::Ready(slot), workload::WAIT) => {
                        let rc = slot.wait(out);
                        Reply {
                            rc,
                            out_len: if rc == 5 { 5 } else { 0 },
                            data_len: 0,
                        }
                    }
                    (State::Ready(slot), workload::SIGNAL) => {
                        let Some(b) = call.arg.get(..4) else {
                            return r(answer::INVALID);
                        };
                        let sig = match u32::from_le_bytes([b[0], b[1], b[2], b[3]]) {
                            wl::SIG_TERM => libc::SIGTERM,
                            wl::SIG_KILL => libc::SIGKILL,
                            _ => return r(answer::INVALID),
                        };
                        r(slot.signal(sig))
                    }
                    (State::Ready(slot), workload::PAUSE) => r(slot.pause()),
                    (State::Ready(slot), workload::RESUME) => r(slot.resume()),
                    _ => r(answer::UNKNOWN_OP),
                }
            }
            // The owner facts and the graph backend's own ops are the
            // kernel's.
            _ => r(answer::UNKNOWN_OP),
        }
    }

    /// The builder's finished spawns: a realised workload reported, its
    /// network told; a failed one reported with why; one destroyed
    /// meanwhile ended at once.
    fn collect_builds(&mut self) -> bool {
        let mut buf = [0u8; 8];
        // SAFETY: the doorbell, read its eight bytes.
        unsafe { libc::read(self.bell.as_raw_fd(), buf.as_mut_ptr().cast(), 8) };
        let mut any = false;
        while let Ok(d) = self.done.try_recv() {
            any = true;
            let Some(w) = self.workloads[d.idx].as_mut() else {
                if let Ok(mut b) = d.built {
                    // SAFETY: its own intermediate.
                    unsafe { sandbox::end(&mut b.slot) };
                    sandbox::remove_cgroup(&b.slot);
                }
                continue;
            };
            if w.generation != d.generation {
                continue;
            }
            let destroy = matches!(w.state, State::Creating { destroy: true });
            let owner = w.owner;
            match d.built {
                Ok(b) => {
                    let pid = b.slot.container_pid;
                    let out_r = b.slot.out_r;
                    w.state = State::Ready(Box::new(b.slot));
                    if let (Some(l), Some(nl)) = (self.link.as_ref(), b.netlink.as_ref()) {
                        let fact = OwnerFact {
                            slot: owner.0,
                            generation: owner.1,
                            owner_uid: w.uid,
                            process: pid as u32,
                        };
                        w.told = l.send_owner(&fact, Some(nl)).is_ok();
                    }
                    w.netlink = b.netlink;
                    self.watch(out_r);
                    self.events.push((owner.0, owner.1, 0));
                    if destroy {
                        self.release(d.idx);
                    }
                }
                Err(e) => {
                    log::warn!(
                        "[workload] slot {} for owner slot {} could not be realised (rc={e})",
                        d.idx,
                        owner.0
                    );
                    w.state = State::Failed(e);
                    self.events.push((owner.0, owner.1, e));
                    if destroy {
                        self.workloads[d.idx] = None;
                    }
                }
            }
        }
        any
    }

    /// Drain every workload's output into its log, and latch its end.
    fn drain_logs(&mut self) -> bool {
        let mut any = false;
        let mut gone = Vec::new();
        for w in self.workloads.iter_mut().flatten() {
            if let State::Ready(slot) = &mut w.state {
                any |= w.log.drain(slot.out_r);
                // SAFETY: the slot's own intermediate.
                if unsafe { sandbox::poll_reap(slot) } {
                    w.netlink = None;
                    if w.told {
                        gone.push(w.owner);
                        w.told = false;
                    }
                }
            }
        }
        if let Some(l) = self.link.as_ref() {
            for (s, g) in gone {
                let _ = l.send_owner_gone(s, g);
            }
        }
        any
    }

    fn lane_open(&self, key: u8) -> Option<&LaneState> {
        self.lanes.iter().find(|l| l.key == key)
    }

    fn on_record(&mut self, key: u8, rec: &[u8], item: Option<&Item>) {
        let Some((kind, body)) = unframe(rec) else {
            log::warn!("[workload] lane {key}: a malformed record dropped");
            return;
        };
        let Some(id) = session_of(body) else {
            return;
        };
        // An `OPEN`, which `account` gave its item.
        if let Some(item) = item.map(|i| i.number) {
            self.next_item = item + 1;
            let refuse = |me: &mut Self, e: i32| {
                me.owed.push(Owed {
                    key,
                    rec: refused(id, e),
                    item: Item::gone(item),
                });
            };
            let (Some(lane_owner), true) = (
                self.lane_open(key).map(|l| (l.owner, l.open)),
                body.len() >= s::OPEN_HEAD,
            ) else {
                return refuse(self, answer::INVALID);
            };
            if !lane_owner.1 {
                return refuse(self, answer::DENIED);
            }
            if self.sessions.iter().any(|x| x.lane == key && x.id == id) {
                return refuse(self, answer::EXISTS);
            }
            let sk = body[4];
            let uid = &body[5..21];
            let rows = u16::from_le_bytes([body[21], body[22]]);
            let cols = u16::from_le_bytes([body[23], body[24]]);
            let cmd = &body[s::OPEN_HEAD..];
            let Some(idx) = self.by_identity(uid) else {
                return refuse(self, answer::NOT_FOUND);
            };
            let w = self.workloads[idx]
                .as_ref()
                .unwrap_or_else(|| unreachable!());
            // The node agent's lane, or the workload's own owner's.
            if lane_owner.0 != (0, 0) && lane_owner.0 != w.owner {
                return refuse(self, answer::DENIED);
            }
            if sk == s::LOG
                && self
                    .sessions
                    .iter()
                    .any(|x| x.workload == idx && x.is_log())
            {
                return refuse(self, answer::BUSY);
            }
            if self.sessions.len() >= SESSIONS_MAX {
                return refuse(self, answer::NO_MEMORY);
            }
            let State::Ready(slot) = &w.state else {
                return refuse(self, answer::INVALID);
            };
            let what = crate::session::Open {
                kind: sk,
                rows,
                cols,
                cmd,
            };
            match Session::open(key, id, item, idx, w.generation, slot, &what) {
                Ok(sess) => {
                    for fd in sess.fds() {
                        self.watch(fd);
                    }
                    self.sessions.push(sess);
                    self.owed.push(Owed {
                        key,
                        rec: frame(s::OPENED, &id.to_le_bytes()),
                        item: session::open(item, id),
                    });
                }
                Err(e) => refuse(self, e),
            }
            return;
        }
        let Some(sess) = self
            .sessions
            .iter_mut()
            .find(|x| x.lane == key && x.id == id)
        else {
            return;
        };
        let rest = &body[4..];
        match kind {
            s::INPUT => sess.input(rest),
            s::EOF => sess.eof(),
            s::RESIZE if rest.len() == 4 => sess.resize(
                u16::from_le_bytes([rest[0], rest[1]]),
                u16::from_le_bytes([rest[2], rest[3]]),
            ),
            s::SIGNAL if rest.len() == 4 => {
                match u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) {
                    wl::SIG_TERM => sess.signal(libc::SIGTERM),
                    wl::SIG_KILL => sess.signal(libc::SIGKILL),
                    _ => {}
                }
            }
            s::CREDIT if rest.len() == 4 => {
                sess.credit(u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]))
            }
            s::CLOSE => {
                let rec = exited(id, sess.close());
                let item = Item::gone(sess.item);
                self.owed.push(Owed { key, rec, item });
                let fds = sess.fds();
                for fd in fds {
                    self.unwatch(fd);
                }
                self.sessions.retain(|x| !(x.lane == key && x.id == id));
            }
            _ => log::warn!("[workload] lane {key}: an unknown session record dropped"),
        }
    }

    /// Every owed record, oldest first, while its lane takes it. `true` when
    /// any went.
    fn flush(&mut self, out: &mut Outbox<'_>) -> bool {
        let before = self.owed.len();
        // A lane whose ring takes no more keeps its later records waiting
        // too: a session's are told in order.
        let mut full: Vec<u8> = Vec::new();
        let lanes = &self.lanes;
        self.owed.retain(|o| {
            if !lanes.iter().any(|l| l.key == o.key) {
                return false;
            }
            if full.contains(&o.key) {
                return true;
            }
            let held = out.lane_commit(o.key, Some(&o.rec), Some(&o.item)).is_err();
            if held {
                full.push(o.key);
            }
            held
        });
        self.owed.len() < before
    }

    fn pump_sessions(&mut self, out: &mut Outbox<'_>) -> bool {
        let mut any = false;
        for k in 0..self.sessions.len() {
            let (lane, idx) = (self.sessions[k].lane, self.sessions[k].workload);
            let (log, exit) = match self.workloads.get_mut(idx).and_then(Option::as_mut) {
                Some(w) => {
                    let exit = match &w.state {
                        State::Ready(slot) if slot.reaped => Some(slot.exit_code),
                        _ => None,
                    };
                    (Some(&mut w.log), exit)
                }
                None => (None, None),
            };
            if self.owed.iter().any(|o| o.key == lane) {
                continue;
            }
            let mut send =
                |rec: &[u8], item: Option<&Item>| out.lane_commit(lane, Some(rec), item).is_ok();
            any |= self.sessions[k].pump(log, exit, &mut send);
        }
        let mut k = 0;
        while k < self.sessions.len() {
            if self.sessions[k].done {
                let sess = self.sessions.swap_remove(k);
                for fd in sess.fds() {
                    self.unwatch(fd);
                }
            } else {
                k += 1;
            }
        }
        any
    }
}

/// The session a record's `body` names, `None` for one too short to.
fn session_of(body: &[u8]) -> Option<u32> {
    let (id, _) = body.split_first_chunk()?;
    Some(u32::from_le_bytes(*id))
}

/// The options directory `dir` into `out`: `[n:u16]` then per namespace
/// `[len:u8][ns][keys:u16]` and its keys `[len:u8][key]`. The bytes
/// written, 0 when `out` is too short.
fn write_option_directory(out: &mut [u8], dir: &[(&[u8], &[&[u8]])]) -> usize {
    let need = 2 + dir
        .iter()
        .map(|(ns, keys)| 1 + ns.len() + 2 + keys.iter().map(|k| 1 + k.len()).sum::<usize>())
        .sum::<usize>();
    if out.len() < need {
        return 0;
    }
    out[0..2].copy_from_slice(&(dir.len() as u16).to_le_bytes());
    let mut at = 2;
    for (ns, keys) in dir {
        out[at] = ns.len() as u8;
        out[at + 1..at + 1 + ns.len()].copy_from_slice(ns);
        at += 1 + ns.len();
        out[at..at + 2].copy_from_slice(&(keys.len() as u16).to_le_bytes());
        at += 2;
        for k in *keys {
            out[at] = k.len() as u8;
            out[at + 1..at + 1 + k.len()].copy_from_slice(k);
            at += 1 + k.len();
        }
    }
    at
}

impl Handler for WorkloadProvider {
    fn call(&mut self, call: &Call<'_>, out: &mut [u8]) -> (i32, usize) {
        let r = self.answer(call, out, &mut []);
        (r.rc, r.out_len)
    }

    fn call_data(&mut self, call: &Call<'_>, out: &mut [u8], data: &mut [u8]) -> Reply {
        self.answer(call, out, data)
    }

    fn released(&mut self, slot: u16, generation: u32) {
        for w in self.workloads.iter_mut() {
            if w.as_ref().is_some_and(|w| {
                w.creator == (slot, generation) && matches!(w.state, State::Failed(_))
            }) {
                *w = None;
            }
        }
    }

    fn owner_released(&mut self, slot: u16, generation: u32) {
        for idx in 0..self.workloads.len() {
            let mine = self.workloads[idx].as_ref().is_some_and(|w| {
                w.owner == (slot, generation) && !matches!(w.state, State::Failed(_))
            });
            if mine {
                self.release(idx);
            }
        }
    }

    fn lane(&mut self, op: u8, key: u8, owner_slot: u16, owner_generation: u32) {
        match op {
            lane::ADD => self.lanes.push(LaneState {
                key,
                owner: (owner_slot, owner_generation),
                open: true,
            }),
            lane::DEL => {
                self.lanes.retain(|l| l.key != key);
                self.owed.retain(|o| o.key != key);
                let mut k = 0;
                while k < self.sessions.len() {
                    if self.sessions[k].lane == key {
                        let mut sess = self.sessions.swap_remove(k);
                        for fd in sess.fds() {
                            self.unwatch(fd);
                        }
                        sess.close();
                    } else {
                        k += 1;
                    }
                }
            }
            lane::DRAIN => {
                if let Some(l) = self.lanes.iter_mut().find(|l| l.key == key) {
                    l.open = false;
                }
            }
            _ => {}
        }
    }

    fn gate(&mut self, g: Gate) {
        if g.on == gate::LANE {
            if let Some(l) = self.lanes.iter_mut().find(|l| l.key == g.index) {
                l.open = g.flags & gate::OPEN != 0;
            }
        }
    }

    fn account(&self, _key: u8, rec: &[u8]) -> Option<Item> {
        let (kind, body) = unframe(rec)?;
        let id = session_of(body)?;
        (kind == s::OPEN).then(|| session::asked(self.next_item, id))
    }

    fn lane_record(&mut self, key: u8, rec: &[u8], item: Option<&Item>, out: &mut Outbox<'_>) {
        self.on_record(key, rec, item);
        self.flush(out);
    }

    fn wake(&self) -> Wake {
        Wake {
            fd: Some(self.epoll.as_raw_fd()),
            within: if self.sessions.is_empty() && self.owed.is_empty() {
                std::time::Duration::from_millis(500)
            } else {
                std::time::Duration::from_millis(20)
            },
        }
    }

    fn poll(&mut self, out: &mut Outbox<'_>) -> Poll {
        // Clear the epoll's readiness: the work below reads what is ready.
        let mut evs = [libc::epoll_event { events: 0, u64: 0 }; 64];
        // SAFETY: a live array of its length; a zero timeout.
        unsafe { libc::epoll_wait(self.epoll.as_raw_fd(), evs.as_mut_ptr(), 64, 0) };
        let mut busy = self.relink();
        busy |= self.collect_builds();
        for (s, g, rc) in std::mem::take(&mut self.events) {
            out.owner_event(s, g, rc);
            busy = true;
        }
        busy |= self.drain_logs();
        busy |= self.flush(out);
        busy |= self.pump_sessions(out);
        if busy {
            Poll::Busy
        } else if self.owed.is_empty() {
            Poll::Idle
        } else {
            Poll::Holding
        }
    }
}
