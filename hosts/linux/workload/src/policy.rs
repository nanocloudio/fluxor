//! What the workload provider enforces, and where it comes from.
//!
//! Every word reaches the provider from the spawner, never from the
//! runtime: the spawner reads the operator's flags before the runtime
//! parses anything, tells the provider the policy's words, and refuses a
//! runtime that asks to tell it anything but its clock origin and mailbox
//! sizes. Every CREATE is checked against the policy here ([`Policy::check`]);
//! the kernel's admission is policy for scheduling and accounting, never
//! the boundary.
//!
//! | word | from | meaning |
//! |---|---|---|
//! | `source_root` (one per root) | spawner, `--workload-source-root` (default: the mount root and the volume roots) | where a workload's root and its volumes' sources lie; nothing outside them is mounted into a workload |
//! | `ids` | spawner, `--workload-ids <start>:<count>` (default on a root node: the provider user's `/etc/subuid` range) | the host ids workloads run as, `count` a multiple of 65536: one slice of 65536 per sandbox slot |
//! | `privilege` | spawner: `user` or `rooted`, the node's privilege mode | stated to the node agent through `host_process::caps::ROOTED` |
//! | `node_namespace` | spawner, on a `user` node with a node namespace (`fluxor_host_lane::node_ns`): the node's own id there | this provider runs in the node namespace: every workload shares its ids `0..65536` (`ids` and `node_uid` are not told), up to [`SHARED_SEATS`] at once, and no mount is mapped |
//! | `node_uid` (one per identity) | spawner: the runtime's, the providers' and the secret holders' uids | ids no workload runs as or maps; `ids` holding one, or this provider's own uid, is refused |
//! | `null_sandboxes` | spawner, `--allow-null-sandboxes` | `allow` lets a SHARED workload (no namespaces of its own) run, within its slice of the ids; absent, every workload is isolated |
//! | `cap_ceiling` | spawner, `--workload-cap-ceiling` | the capabilities a workload may add (`cap_add`), held inside its own user namespace; absent, none beyond the defaults |
//! | `cgroup` | spawner, beneath `--cgroup-root` | the control-group subtree the provider owns, its own leaf `provider` inside; absent, workloads run without limits and PAUSE is `UNKNOWN_OP` |
//! | `builders` | spawner, `--workload-builders` (default [`DEFAULT_BUILDERS`]) | how many workloads are realised at once, each CREATE's work on a builder of its own, `1..=`[`BUILDERS_MAX`] |
//! | `link` | the image's record (`linux_workload`'s param) | the module whose provider the owner network handles go to over the link |

use std::path::{Component, Path, PathBuf};

use fluxor_abi::answer;
use fluxor_host_lane::spawner::PrivilegeMode;

use crate::plan::SLICE;
use crate::sandbox::Spec;

/// The host ids workloads run as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdRange {
    pub start: u32,
    pub count: u32,
}

/// Workloads realised at once when the operator names no number: enough
/// that a CREATE waiting on a slow filesystem or an id-mapped mount does
/// not hold up the others, few enough that a burst of CREATEs does not fork
/// the host into the ground.
pub const DEFAULT_BUILDERS: usize = 4;

/// Sandboxes a node-namespace provider seats at once, all on the one
/// shared slice.
pub const SHARED_SEATS: usize = 64;

/// The most builders a policy may name.
pub const BUILDERS_MAX: usize = 64;

/// What the provider serves under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub source_roots: Vec<PathBuf>,
    pub ids: Option<IdRange>,
    pub null_sandboxes: bool,
    pub cap_ceiling: u64,
    pub cgroup: Option<PathBuf>,
    /// Workloads realised at once, each on a builder thread of its own.
    pub builders: usize,
    /// This host makes user namespaces of the policy's slices (probed at
    /// start).
    pub userns: bool,
    /// How the node runs; `None` when no mode was told (run by hand).
    pub privilege: Option<PrivilegeMode>,
    /// The node's own id in the node namespace this provider runs in
    /// (`node_namespace`): every sandbox shares the slice `0..65536`, and
    /// no mount is mapped. `None` on a node without one.
    pub node_namespace: Option<u32>,
}

/// Whether `p` is an absolute path with no `.` or `..` component: a root
/// is named exactly.
fn plain_absolute(p: &Path) -> bool {
    p.is_absolute()
        && p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

fn number(v: &str) -> Option<u64> {
    match v.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => v.parse().ok(),
    }
}

impl Policy {
    /// The policy of the spawner's `told` words and the image's `args`
    /// words (the provider's argument, its `module_type` word removed).
    /// `Err` names what is refused.
    pub fn from_words(
        told: &[(String, String)],
        args: &[(String, String)],
    ) -> Result<Policy, String> {
        let mut p = Policy {
            source_roots: Vec::new(),
            ids: None,
            null_sandboxes: false,
            cap_ceiling: 0,
            cgroup: None,
            builders: DEFAULT_BUILDERS,
            userns: false,
            privilege: None,
            node_namespace: None,
        };
        let mut node_uids = Vec::new();
        for (k, v) in told {
            match k.as_str() {
                "source_root" => {
                    let r = PathBuf::from(v);
                    if !plain_absolute(&r) {
                        return Err(format!("source_root `{v}` is not a plain absolute path"));
                    }
                    p.source_roots.push(r);
                }
                "ids" => {
                    let parsed = v
                        .split_once(':')
                        .and_then(|(s, c)| Some((s.parse::<u32>().ok()?, c.parse::<u32>().ok()?)));
                    let Some((start, count)) = parsed else {
                        return Err(format!("ids `{v}` is not <start>:<count>"));
                    };
                    if count < SLICE || count % SLICE != 0 || start == 0 {
                        return Err(format!(
                            "ids `{v}`: a workload's ids are a slice of {SLICE}, so the range \
                             is a non-zero start and a multiple of {SLICE} ids"
                        ));
                    }
                    if u64::from(start) + u64::from(count) > u64::from(u32::MAX) {
                        return Err(format!("ids `{v}` passes the last host id"));
                    }
                    p.ids = Some(IdRange { start, count });
                }
                "null_sandboxes" => match v.as_str() {
                    "allow" => p.null_sandboxes = true,
                    "deny" => p.null_sandboxes = false,
                    _ => return Err(format!("null_sandboxes `{v}` is not allow or deny")),
                },
                "cap_ceiling" => {
                    p.cap_ceiling =
                        number(v).ok_or_else(|| format!("cap_ceiling `{v}` is not a number"))?;
                }
                "cgroup" => {
                    let c = PathBuf::from(v);
                    if !plain_absolute(&c) {
                        return Err(format!("cgroup `{v}` is not a plain absolute path"));
                    }
                    p.cgroup = Some(c);
                }
                "builders" => {
                    p.builders = v
                        .parse::<usize>()
                        .ok()
                        .filter(|n| (1..=BUILDERS_MAX).contains(n))
                        .ok_or_else(|| format!("builders `{v}` is not 1..={BUILDERS_MAX}"))?;
                }
                PrivilegeMode::WORD => {
                    p.privilege = Some(
                        PrivilegeMode::parse(v)
                            .ok_or_else(|| format!("privilege `{v}` is not user or rooted"))?,
                    );
                }
                "node_namespace" => {
                    let id = v
                        .parse::<u32>()
                        .ok()
                        .filter(|&id| id >= SLICE)
                        .ok_or_else(|| {
                            format!("node_namespace `{v}` is not an id past the workloads'")
                        })?;
                    p.node_namespace = Some(id);
                }
                "node_uid" => {
                    node_uids.push(
                        v.parse::<u32>()
                            .map_err(|_| format!("node_uid `{v}` is not a uid"))?,
                    );
                }
                // The runtime's own words, which carry no authority.
                "clock_origin_us" | "mailbox_bytes" => {}
                other => return Err(format!("told `{other}`, which is no word of its policy")),
            }
        }
        for (k, _) in args {
            match k.as_str() {
                // The composer's words, and the peer of its link (the
                // spawner's to act on).
                "serves" | "wired" | "link" => {}
                other => return Err(format!("unknown argument `{other}`")),
            }
        }
        if let Some(id) = p.node_namespace {
            if p.ids.is_some() || !node_uids.is_empty() {
                return Err(
                    "node_namespace with ids or node_uid: a node-namespace provider's ids are \
                     the namespace's own"
                        .into(),
                );
            }
            p.ids = Some(IdRange {
                start: 0,
                count: SLICE,
            });
            node_uids.push(id);
        }
        // SAFETY: geteuid has no preconditions.
        node_uids.push(unsafe { libc::geteuid() });
        if let Some(r) = p.ids {
            let end = u64::from(r.start) + u64::from(r.count);
            if let Some(u) = node_uids
                .iter()
                .find(|&&u| (u64::from(r.start)..end).contains(&u64::from(u)))
            {
                return Err(format!(
                    "ids {}:{} hold uid {u}, which the node itself runs as: no workload runs \
                     as the node or maps it",
                    r.start, r.count
                ));
            }
        }
        Ok(p)
    }

    /// Sandboxes the policy seats: one per slice of its ids.
    pub fn capacity(&self) -> usize {
        if self.node_namespace.is_some() {
            return SHARED_SEATS;
        }
        self.ids.map_or(0, |r| (r.count / SLICE) as usize)
    }

    /// The first host id of slot `idx`'s slice: in the node namespace,
    /// the one slice every slot shares.
    pub fn slice_base(&self, idx: usize) -> Option<u32> {
        let r = self.ids?;
        let shared = self.node_namespace.is_some();
        (idx < self.capacity()).then(|| r.start + if shared { 0 } else { idx as u32 * SLICE })
    }

    /// Whether `path` lies beneath a source root.
    pub fn within_roots(&self, path: &str) -> bool {
        let clean = path.starts_with('/') && !path.split('/').any(|s| s == "..");
        clean && crate::plan::beneath(path, &self.source_roots).is_some()
    }

    /// Check a CREATE against the policy: `DENIED` for a volume or root
    /// outside the source roots, no ids to run under, an isolated workload
    /// where no user namespace can be made, a SHARED one where the policy
    /// allows none, a `cap_add` past the ceiling, or a numeric uid, gid or
    /// group of 65536 or more (a named user is checked once resolved, in
    /// its own root, with the same refusal).
    pub fn check(&self, spec: &Spec) -> Result<(), i32> {
        let refuse = |why: &str| {
            log::warn!("[workload] CREATE refused by the policy: {why}");
            Err(answer::DENIED)
        };
        if self.ids.is_none() {
            return refuse("no ids to run a workload under (`--workload-ids`)");
        }
        if spec.isolate && !self.userns {
            return refuse(
                "an isolated workload runs in a user namespace of its own, which this host \
                 cannot make",
            );
        }
        if !spec.isolate && !self.null_sandboxes {
            return refuse("a workload without namespaces of its own (`--allow-null-sandboxes`)");
        }
        if let Some(r) = spec.rootfs.as_deref() {
            if !self.within_roots(r) {
                return refuse(&format!("root {r} lies outside the source roots"));
            }
        }
        for b in &spec.binds {
            if !self.within_roots(&b.src) {
                return refuse(&format!("volume {} lies outside the source roots", b.src));
            }
        }
        if spec.process.cap_add & !self.cap_ceiling != 0 {
            return refuse(&format!(
                "capabilities {:#x} past the ceiling {:#x}",
                spec.process.cap_add, self.cap_ceiling
            ));
        }
        let numeric = |s: &str| s.parse::<u32>().ok();
        let (u, g) = match spec.process.user.split_once(':') {
            Some((u, g)) => (u, Some(g)),
            None => (spec.process.user.as_str(), None),
        };
        let too_big = |id: Option<u32>| id.is_some_and(|i| i >= SLICE);
        if too_big(numeric(u))
            || too_big(g.and_then(numeric))
            || spec.process.groups.iter().any(|&g| g >= SLICE)
        {
            return refuse(&format!(
                "an id of {SLICE} or more (a workload's ids are 0..{SLICE})"
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{ProcessParams, ResourceEnvelope, VolumeBind};

    fn w(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    fn policy() -> Policy {
        let mut p = Policy::from_words(
            &w(&[
                ("source_root", "/srv/roots"),
                ("source_root", "/srv/vols"),
                ("ids", "200000:131072"),
                ("cap_ceiling", "0x1000"),
            ]),
            &w(&[("link", "linux_net"), ("serves", "workload,host_process")]),
        )
        .unwrap();
        p.userns = true;
        p
    }

    fn spec() -> Spec {
        Spec {
            argv: vec!["/bin/true".into()],
            rootfs: Some("/srv/roots/a".into()),
            isolate: true,
            own_network: false,
            net: Default::default(),
            binds: vec![VolumeBind {
                src: "/srv/vols/v".into(),
                dst: "/data".into(),
                ro: false,
            }],
            process: ProcessParams::default(),
            envelope: ResourceEnvelope::UNSET,
        }
    }

    #[test]
    fn the_words_are_the_spawners_and_the_images() {
        let p = policy();
        assert_eq!(p.capacity(), 2);
        assert_eq!(p.slice_base(0), Some(200_000));
        assert_eq!(p.slice_base(1), Some(265_536));
        assert_eq!(p.slice_base(2), None);
        assert!(!p.null_sandboxes);
        assert_eq!(p.builders, DEFAULT_BUILDERS);
        assert_eq!(
            Policy::from_words(&w(&[("builders", "9")]), &[])
                .unwrap()
                .builders,
            9
        );
        for bad in [
            ("ids", "200000:1000"),
            ("ids", "0:65536"),
            ("ids", "x"),
            ("source_root", "rel"),
            ("source_root", "/a/../b"),
            ("null_sandboxes", "maybe"),
            ("cap_ceiling", "lots"),
            ("cgroup", "relative"),
            ("builders", "0"),
            ("builders", "65"),
            ("builders", "many"),
            ("root", "/"),
        ] {
            assert!(
                Policy::from_words(&w(&[bad]), &[]).is_err(),
                "{bad:?} refused"
            );
        }
        assert!(Policy::from_words(&[], &w(&[("source_root", "/")])).is_err());
    }

    #[test]
    fn ids_holding_a_node_identity_are_refused() {
        let ids = ("ids", "200000:131072");
        assert!(Policy::from_words(&w(&[ids, ("node_uid", "1000")]), &[]).is_ok());
        for uid in ["200000", "265536", "331071"] {
            assert!(
                Policy::from_words(&w(&[ids, ("node_uid", "1000"), ("node_uid", uid)]), &[])
                    .is_err(),
                "a range holding node uid {uid} is refused"
            );
        }
        assert!(Policy::from_words(&w(&[ids, ("node_uid", "331072")]), &[]).is_ok());
        assert!(Policy::from_words(&w(&[("node_uid", "root")]), &[]).is_err());
        // The provider's own uid, told or not.
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        let around = format!("{}:65536", me.saturating_sub(10).max(1));
        assert!(Policy::from_words(&w(&[("ids", &around)]), &[]).is_err());
    }

    /// In the node namespace every slot shares the one slice, and the
    /// host's ids are not the provider's to be told.
    #[test]
    fn a_node_namespace_provider_seats_every_workload_on_one_shared_slice() {
        let mut p = policy();
        p.ids = Some(IdRange {
            start: 0,
            count: SLICE,
        });
        p.node_namespace = Some(SLICE);
        assert_eq!(p.capacity(), SHARED_SEATS);
        assert_eq!(p.slice_base(0), Some(0));
        assert_eq!(p.slice_base(SHARED_SEATS - 1), Some(0));
        assert_eq!(p.slice_base(SHARED_SEATS), None);
        let ns = ("node_namespace", "65536");
        for extra in [("ids", "200000:65536"), ("node_uid", "1000")] {
            assert!(
                Policy::from_words(&w(&[ns, extra]), &[]).is_err(),
                "{extra:?}"
            );
        }
        assert!(Policy::from_words(&w(&[("node_namespace", "100")]), &[]).is_err());
        // A provider told it while outside one, its own uid among the
        // workloads' ids, is refused.
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } < SLICE {
            assert!(Policy::from_words(&w(&[ns]), &[]).is_err());
        }
    }

    #[test]
    fn a_create_within_the_policy_passes() {
        assert_eq!(policy().check(&spec()), Ok(()));
    }

    #[test]
    fn a_volume_or_root_outside_the_roots_is_refused() {
        let p = policy();
        let mut s = spec();
        s.binds[0].src = "/etc".into();
        assert_eq!(p.check(&s), Err(answer::DENIED));
        let mut s = spec();
        s.binds[0].src = "/srv/vols/../../etc".into();
        assert_eq!(p.check(&s), Err(answer::DENIED));
        let mut s = spec();
        s.rootfs = Some("/".into());
        assert_eq!(p.check(&s), Err(answer::DENIED));
    }

    #[test]
    fn an_id_past_a_slice_is_refused() {
        let p = policy();
        for user in ["65536", "0:65536", "70000:0"] {
            let mut s = spec();
            s.process.user = user.into();
            assert_eq!(p.check(&s), Err(answer::DENIED), "user {user}");
        }
        let mut s = spec();
        s.process.groups = vec![10, 65536];
        assert_eq!(p.check(&s), Err(answer::DENIED), "fsGroup past the slice");
        let mut s = spec();
        s.process.user = "65535:65535".into();
        assert_eq!(p.check(&s), Ok(()));
    }

    #[test]
    fn an_isolated_workload_needs_a_user_namespace() {
        let mut p = policy();
        p.userns = false;
        assert_eq!(p.check(&spec()), Err(answer::DENIED));
        p.ids = None;
        assert_eq!(p.check(&spec()), Err(answer::DENIED), "no ids at all");
    }

    #[test]
    fn a_capability_past_the_ceiling_is_refused() {
        let p = policy();
        let mut s = spec();
        s.process.cap_add = 1 << 12;
        assert_eq!(p.check(&s), Ok(()));
        s.process.cap_add = 1 << 21;
        assert_eq!(p.check(&s), Err(answer::DENIED));
    }

    #[test]
    fn a_null_sandbox_runs_by_policy_alone() {
        let mut p = policy();
        let mut s = spec();
        s.isolate = false;
        s.rootfs = None;
        s.binds.clear();
        assert_eq!(p.check(&s), Err(answer::DENIED));
        p.null_sandboxes = true;
        assert_eq!(p.check(&s), Ok(()));
    }
}
