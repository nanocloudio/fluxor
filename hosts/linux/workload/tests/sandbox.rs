//! The sandboxes under user namespaces, as the provider realises them.
//!
//! The privileged proofs need the host's root (the provider's `isolate` and
//! `identity` privileges over a range of ids, and mounts): build, then run
//! the test binary under sudo:
//!
//!   cargo test -p fluxor-provider-workload --target aarch64-unknown-linux-gnu --no-run
//!   sudo -n target/aarch64-unknown-linux-gnu/debug/deps/sandbox-* --ignored --test-threads=1

#![allow(
    unsafe_code,
    reason = "a FIFO, the ids, and the sandboxes the proofs end are system calls"
)]

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fluxor_provider_workload::plan::{ProcessParams, ResourceEnvelope, VolumeBind};
use fluxor_provider_workload::policy::{IdRange, Policy};
use fluxor_provider_workload::sandbox::{self, Built, Spec};
use fluxor_provider_workload::session::LogRing;

/// The ids the proofs run workloads as: two slices well above any user.
const IDS: IdRange = IdRange {
    start: 2_000_000,
    count: 2 * 65536,
};

fn scratch(name: &str) -> PathBuf {
    let d = PathBuf::from("/var/tmp").join(format!("fluxor-wl-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn policy(roots: &[&Path]) -> Policy {
    Policy {
        source_roots: roots.iter().map(|p| p.to_path_buf()).collect(),
        ids: Some(IDS),
        null_sandboxes: false,
        cap_ceiling: 0,
        cgroup: None,
        builders: fluxor_provider_workload::policy::DEFAULT_BUILDERS,
        userns: true,
    }
}

/// A root holding nothing but the links into `/usr`, which a volume binds.
fn rootfs(base: &Path) -> PathBuf {
    let r = base.join("root");
    std::fs::create_dir_all(r.join("proc")).unwrap();
    for (link, to) in [("bin", "usr/bin"), ("lib", "usr/lib"), ("sbin", "usr/sbin")] {
        std::os::unix::fs::symlink(to, r.join(link)).unwrap();
    }
    r
}

fn bind(src: &Path, dst: &str, ro: bool) -> VolumeBind {
    VolumeBind {
        src: src.to_string_lossy().into_owned(),
        dst: dst.into(),
        ro,
    }
}

fn spec(argv: &[&str], root: Option<&Path>, binds: Vec<VolumeBind>) -> Spec {
    Spec {
        argv: argv.iter().map(|a| (*a).to_string()).collect(),
        rootfs: root.map(|r| r.to_string_lossy().into_owned()),
        isolate: true,
        own_network: false,
        binds,
        process: ProcessParams::default(),
        envelope: ResourceEnvelope::UNSET,
    }
}

/// Start `b` and run it to its end: its output and exit code.
fn run(b: &mut Built) -> (String, i32) {
    let mut log = LogRing::default();
    assert_eq!(b.slot.start(), 0);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut st = [0u8; 5];
    loop {
        log.drain(b.slot.out_r);
        b.slot.wait(&mut st);
        if st[0] != 0 && log.ended {
            break;
        }
        assert!(Instant::now() < deadline, "the workload did not end");
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut out = String::new();
    let mut fd_out = Vec::new();
    while !log.is_empty() {
        fd_out.extend(log_take(&mut log));
    }
    out.push_str(&String::from_utf8_lossy(&fd_out));
    (out, i32::from_le_bytes([st[1], st[2], st[3], st[4]]))
}

fn log_take(log: &mut LogRing) -> Vec<u8> {
    log.take(4096)
}

fn root() -> bool {
    // SAFETY: no arguments.
    unsafe { libc::geteuid() == 0 }
}

/// An isolated workload's uid 0 is not the host's: what it makes on a
/// volume lands with on-disk uid 0 all the same (its namespace's ids are
/// the volume's, unshifted), while its processes run as the slice's ids.
#[test]
#[ignore = "needs root; sudo -n <testbin> --ignored --test-threads=1"]
fn an_isolated_root_writes_unshifted_onto_a_volume() {
    assert!(root());
    let base = scratch("unshifted");
    let r = rootfs(&base);
    let vol = base.join("vol");
    std::fs::create_dir_all(&vol).unwrap();
    let p = policy(&[&base, Path::new("/usr")]);
    let s = spec(
        &[
            "/bin/sh",
            "-c",
            "id -u > /data/uid; touch /data/made; cat /proc/self/uid_map",
        ],
        Some(&r),
        vec![
            bind(Path::new("/usr"), "/usr", true),
            bind(&vol, "/data", false),
        ],
    );
    let mut b = sandbox::spawn(&p, 0, &s).expect("spawn");
    // At its barrier the init has become its namespace's uid 0: the host
    // sees its slice's first id.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let host_uid = std::fs::metadata(format!("/proc/{}", b.slot.container_pid))
            .unwrap()
            .uid();
        if host_uid == IDS.start {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the init runs as {host_uid}, not its slice's uid 0"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let (out, code) = run(&mut b);
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        std::fs::read_to_string(vol.join("uid")).unwrap().trim(),
        "0"
    );
    let made = std::fs::metadata(vol.join("made")).unwrap();
    assert_eq!((made.uid(), made.gid()), (0, 0), "unshifted on disk");
    assert!(
        out.split_whitespace().collect::<Vec<_>>() == ["0", &IDS.start.to_string(), "65536"],
        "its map: {out:?}"
    );
    // Nothing the workload mounted reaches the host's mount table: its
    // trees are private.
    let host = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    assert!(
        !host.contains(base.to_str().unwrap()),
        "a mount of the workload propagated to the host"
    );
    let _ = std::fs::remove_dir_all(&base);
}

/// Two sandboxes hold disjoint slices: their maps name different ids.
#[test]
#[ignore = "needs root; sudo -n <testbin> --ignored --test-threads=1"]
fn two_sandboxes_hold_disjoint_slices() {
    assert!(root());
    let p = policy(&[Path::new("/usr")]);
    let s = spec(&["/bin/sleep", "5"], None, Vec::new());
    let mut a = sandbox::spawn(&p, 0, &s).expect("spawn a");
    let mut b = sandbox::spawn(&p, 1, &s).expect("spawn b");
    let map = |pid: i32| std::fs::read_to_string(format!("/proc/{pid}/uid_map")).unwrap();
    let (ma, mb) = (map(a.slot.container_pid), map(b.slot.container_pid));
    let first = |m: &str| m.split_whitespace().nth(1).unwrap().parse::<u32>().unwrap();
    assert_eq!(first(&ma), IDS.start);
    assert_eq!(first(&mb), IDS.start + 65536);
    assert!(sandbox::spawn(&p, 2, &s).is_err(), "the range seats two");
    for x in [&mut a, &mut b] {
        // SAFETY: the test's own sandboxes.
        unsafe { sandbox::end(&mut x.slot) };
    }
}

/// A filesystem that cannot be mounted mapped refuses an isolated workload
/// whose volume lies on it: no fallback to running without its namespace.
#[test]
#[ignore = "needs root; sudo -n <testbin> --ignored --test-threads=1"]
fn a_volume_that_cannot_be_mapped_refuses_the_workload() {
    assert!(root());
    let base = scratch("unmappable");
    let r = rootfs(&base);
    let p = policy(&[&base, Path::new("/usr"), Path::new("/sys")]);
    let s = spec(
        &["/bin/true"],
        Some(&r),
        vec![bind(Path::new("/sys/kernel"), "/k", true)],
    );
    assert_eq!(
        sandbox::spawn(&p, 0, &s).err(),
        Some(fluxor_abi::answer::WRONG_MODE)
    );
    let _ = std::fs::remove_dir_all(&base);
}

/// With a read-only root, a write to `/` fails while a volume stays
/// writable and a missing working directory is still created.
#[test]
#[ignore = "needs root; sudo -n <testbin> --ignored --test-threads=1"]
fn a_read_only_root_leaves_volumes_and_the_working_directory_writable() {
    assert!(root());
    let base = scratch("roroot");
    let r = rootfs(&base);
    let vol = base.join("vol");
    std::fs::create_dir_all(&vol).unwrap();
    let p = policy(&[&base, Path::new("/usr")]);
    let mut s = spec(
        &[
            "/bin/sh",
            "-c",
            "echo x > /rootfile; echo hi > /data/v && echo data=ok; pwd",
        ],
        Some(&r),
        vec![
            bind(Path::new("/usr"), "/usr", true),
            bind(&vol, "/data", false),
        ],
    );
    s.process.root_read_only = true;
    s.process.cwd = "/work/sub".into();
    let mut b = sandbox::spawn(&p, 0, &s).expect("spawn");
    let (out, code) = run(&mut b);
    assert!(out.contains("Read-only file system"), "{out:?}");
    assert!(out.contains("data=ok"), "{out:?}");
    assert!(out.contains("/work/sub"), "{out:?}");
    assert_eq!(code, 0, "{out}");
    assert_eq!(std::fs::read_to_string(vol.join("v")).unwrap(), "hi\n");
    assert!(r.join("work/sub").is_dir());
    assert!(!r.join("rootfile").exists());
    let _ = std::fs::remove_dir_all(&base);
}

/// A symbolic link of the image's on a mount point's path resolves inside
/// the root: the volume never lands on the host.
#[test]
#[ignore = "needs root; sudo -n <testbin> --ignored --test-threads=1"]
fn an_image_symlink_cannot_move_a_volume_onto_the_host() {
    assert!(root());
    let base = scratch("volescape");
    let r = rootfs(&base);
    let vol = base.join("vol");
    let host = base.join("host");
    std::fs::create_dir_all(&vol).unwrap();
    std::fs::create_dir_all(&host).unwrap();
    std::os::unix::fs::symlink(&host, r.join("escape")).unwrap();
    let inside_host = r.join(host.strip_prefix("/").unwrap());
    std::fs::create_dir_all(&inside_host).unwrap();
    let p = policy(&[&base, Path::new("/usr")]);
    let s = spec(
        &["/bin/sh", "-c", "echo hi > /escape/data/f && echo wrote"],
        Some(&r),
        vec![
            bind(Path::new("/usr"), "/usr", true),
            bind(&vol, "/escape/data", false),
        ],
    );
    let mut b = sandbox::spawn(&p, 0, &s).expect("spawn");
    let (out, code) = run(&mut b);
    assert_eq!(code, 0, "{out}");
    assert_eq!(std::fs::read_to_string(vol.join("f")).unwrap(), "hi\n");
    assert!(std::fs::read_dir(&host).unwrap().next().is_none());
    assert!(inside_host.join("data").is_dir());
    let _ = std::fs::remove_dir_all(&base);
}

/// An isolated workload execs confined, holding nothing of the provider's:
/// `no_new_privs`, the filter, and the OCI default set as its namespace's
/// uid 0; and stdio alone of the provider's descriptors.
#[test]
#[ignore = "needs root; sudo -n <testbin> --ignored --test-threads=1"]
fn an_isolated_workload_runs_confined_with_stdio_alone() {
    assert!(root());
    let base = scratch("confined");
    let r = rootfs(&base);
    let p = policy(&[&base, Path::new("/usr")]);
    let s = spec(
        &[
            "/bin/sh",
            "-c",
            "grep -E '^(NoNewPrivs|Seccomp|CapEff|CapBnd):' /proc/self/status; ls /proc/self/fd",
        ],
        Some(&r),
        vec![bind(Path::new("/usr"), "/usr", true)],
    );
    let mut b = sandbox::spawn(&p, 0, &s).expect("spawn");
    let (out, code) = run(&mut b);
    assert_eq!(code, 0, "{out}");
    let field = |name: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix(name))
            .map(|v| v.trim().to_string())
            .unwrap_or_default()
    };
    assert_eq!(field("NoNewPrivs:"), "1", "{out}");
    if fluxor_host_lane::confine::filter_available() {
        assert_eq!(field("Seccomp:"), "2", "{out}");
    }
    let eff = u64::from_str_radix(&field("CapEff:"), 16).unwrap();
    assert_eq!(eff, fluxor_host_lane::confine::DEFAULT_CAPS, "{out}");
    assert_eq!(
        u64::from_str_radix(&field("CapBnd:"), 16).unwrap(),
        fluxor_host_lane::confine::DEFAULT_CAPS
    );
    let fds: Vec<u32> = out.lines().filter_map(|l| l.trim().parse().ok()).collect();
    assert!(
        fds.iter().all(|&fd| fd <= 3),
        "stdio (and ls's own directory) alone: {fds:?}"
    );
    let _ = std::fs::remove_dir_all(&base);
}
