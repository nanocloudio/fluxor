//! An isolated workload on a `user` node, without root: the provider in
//! the node namespace (`fluxor_host_lane::node_ns`), every workload on its
//! one shared slice, no mount mapped, and the network declarations
//! realized in the workload's own namespace by the node's ownership of it
//! alone.
//!
//! The test makes the node namespace as the user running it (who needs a
//! `/etc/subuid` and `/etc/subgid` range of 65536; without one it is
//! skipped) and runs the provider's side in a copy of this test binary
//! that entered it, as the spawner starts the provider.

#![allow(
    unsafe_code,
    reason = "entering the node namespace and ending the sandbox are system calls"
)]

use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fluxor_abi::platform::linux::host_process::net;
use fluxor_host_lane::node_ns::{self, NodeNamespace};
use fluxor_provider_workload::netdecl::{Egress, Interface, NetDecls, Route};
use fluxor_provider_workload::plan::{ProcessParams, ResourceEnvelope, VolumeBind};
use fluxor_provider_workload::policy::{IdRange, Policy};
use fluxor_provider_workload::sandbox::{self, Spec};
use fluxor_provider_workload::session::LogRing;

/// Set in the copy that runs inside the node namespace: the scratch
/// directory the outer test made.
const INNER: &str = "FLUXOR_NODE_NS_TEST_BASE";

#[test]
fn a_user_node_runs_an_isolated_tunnelling_workload_without_root() {
    let plan = match node_ns::plan() {
        Ok(p) => p,
        Err(why) => {
            fluxor_host_lane::warn!("skipped: {why}");
            return;
        }
    };
    let ns = NodeNamespace::create(plan).expect("the node namespace");
    let base = PathBuf::from("/var/tmp").join(format!("fluxor-node-ns-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("root");
    std::fs::create_dir_all(root.join("proc")).unwrap();
    for (link, to) in [("bin", "usr/bin"), ("lib", "usr/lib"), ("sbin", "usr/sbin")] {
        std::os::unix::fs::symlink(to, root.join(link)).unwrap();
    }
    let (user, mnt) = (ns.user.as_raw_fd(), ns.mnt.as_raw_fd());
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.args([
        "--exact",
        "inside_the_node_namespace",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ])
    .env(INNER, &base);
    // SAFETY: setns on descriptors live across the fork; nothing else runs
    // between the fork and the exec.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setns(user, libc::CLONE_NEWUSER) != 0
                || libc::setns(mnt, libc::CLONE_NEWNS) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            // The workload provider's privileges, as the spawner grants
            // them, and the volume provider's file authority, to lay the
            // root out as `image_unpack` would.
            use fluxor_host_lane::privilege::{apply_in_child, named, Privilege};
            apply_in_child(
                Privilege::in_node_namespace(
                    named::ISOLATE | named::IDENTITY | named::FILE_AUTHORITY,
                ),
                None,
            )
        });
    }
    let out = cmd.output().unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    let _ = std::fs::remove_dir_all(&base);
    assert!(out.status.success(), "{text}");
    assert!(text.contains("1 passed"), "the inner proof ran: {text}");
}

/// The provider's side, in the node namespace (run by the test above).
#[test]
#[ignore = "run inside the node namespace by a_user_node_runs_an_isolated_tunnelling_workload_without_root"]
fn inside_the_node_namespace() {
    let Some(base) = std::env::var_os(INNER).map(PathBuf::from) else {
        return;
    };
    // SAFETY: geteuid has no preconditions.
    assert_eq!(unsafe { libc::geteuid() }, node_ns::NODE_ID);
    // The root as `image_unpack` leaves it, from inside the node namespace:
    // the workloads' ids on disk, as this namespace numbers them.
    let root = base.join("root");
    for p in ["", "proc", "bin", "lib", "sbin"] {
        std::os::unix::fs::lchown(root.join(p), Some(0), Some(0)).unwrap();
    }
    let policy = Policy {
        source_roots: vec![base.clone(), PathBuf::from("/usr")],
        ids: Some(IdRange {
            start: 0,
            count: 65536,
        }),
        null_sandboxes: false,
        cap_ceiling: 0,
        cgroup: None,
        builders: fluxor_provider_workload::policy::DEFAULT_BUILDERS,
        userns: true,
        privilege: Some(fluxor_host_lane::spawner::PrivilegeMode::User),
        node_namespace: Some(node_ns::NODE_ID),
    };
    let name = |n: &[u8]| {
        let mut b = [0u8; 16];
        b[..n.len()].copy_from_slice(n);
        b
    };
    let spec = Spec {
        argv: vec![
            "/usr/bin/python3".into(),
            "-c".into(),
            "import fcntl, os, struct\n\
             print('uid', os.getuid())\n\
             print(open('/proc/self/uid_map').read().split())\n\
             f = os.open('/dev/net/tun', os.O_RDWR)\n\
             fcntl.ioctl(f, 0x400454ca, struct.pack('16sH', b'tun0', 0x1001))\n\
             s = __import__('socket').socket(2, 2)\n\
             mtu = struct.unpack('16si12x', fcntl.ioctl(s, 0x8921, struct.pack('16si12x', b'tun0', 0)))[1]\n\
             print('attached', mtu)\n\
             print('forward', open('/proc/sys/net/ipv4/ip_forward').read().strip())\n\
             print([l.split()[:2] for l in open('/proc/net/route')][1:])\n"
                .into(),
        ],
        rootfs: Some(base.join("root").to_string_lossy().into_owned()),
        isolate: true,
        own_network: true,
        net: NetDecls {
            interfaces: vec![Interface {
                kind: net::TUN,
                mtu: 1400,
                addr: [10, 8, 0, 1],
                prefix: 24,
                name: name(b"tun0"),
            }],
            routes: vec![Route {
                addr: [10, 9, 0, 0],
                prefix: 16,
                via: name(b"tun0"),
            }],
            egress: vec![Egress {
                addr: [10, 9, 0, 0],
                prefix: 16,
            }],
        },
        binds: vec![VolumeBind {
            src: "/usr".into(),
            dst: "/usr".into(),
            ro: true,
        }],
        process: ProcessParams::default(),
        envelope: ResourceEnvelope::UNSET,
    };
    // Each step the spawn takes, on its own, so a refusal names its step.
    let ns = fluxor_provider_workload::userns::create(0).expect("a workload user namespace");
    for src in ["/usr".to_string(), root.to_string_lossy().into_owned()] {
        let (r, rel) = fluxor_provider_workload::plan::beneath(&src, &policy.source_roots)
            .expect("beneath a source root");
        fluxor_provider_workload::userns::mapped_tree(
            r,
            &rel,
            None,
            libc::MOUNT_ATTR_NODEV | libc::MOUNT_ATTR_NOSUID,
        )
        .unwrap_or_else(|e| panic!("an unmapped clone of {src}: {e}"));
    }
    drop(ns);
    let mut a = sandbox::spawn(&policy, 0, &spec).expect("spawn in the node namespace");
    // A second workload shares the slice.
    let mut b = sandbox::spawn(&policy, 1, &spec).expect("a second, on the same slice");
    let map = |pid: i32| std::fs::read_to_string(format!("/proc/{pid}/uid_map")).unwrap();
    assert_eq!(
        map(a.slot.container_pid)
            .split_whitespace()
            .collect::<Vec<_>>(),
        ["0", "0", "65536"]
    );
    assert_eq!(map(a.slot.container_pid), map(b.slot.container_pid));
    // SAFETY: the test's own sandbox.
    unsafe { sandbox::end(&mut b.slot) };

    let mut log = LogRing::default();
    assert_eq!(a.slot.start(), 0);
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut st = [0u8; 5];
    loop {
        log.drain(a.slot.out_r);
        a.slot.wait(&mut st);
        if st[0] != 0 && log.ended {
            break;
        }
        assert!(Instant::now() < deadline, "the workload did not end");
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut bytes = Vec::new();
    while !log.is_empty() {
        bytes.extend(log.take(4096));
    }
    let out = String::from_utf8_lossy(&bytes);
    let code = i32::from_le_bytes([st[1], st[2], st[3], st[4]]);
    assert_eq!(code, 0, "{out}");
    for want in [
        "uid 0",
        "['0', '0', '65536']",
        "attached 1400",
        "forward 1",
        "['tun0', '0000080A']",
        "['tun0', '0000090A']",
    ] {
        assert!(out.contains(want), "{want:?} in {out}");
    }
    assert!(Path::new(&base).exists());
}
