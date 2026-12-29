//! A workload's spawn as the provider plans it before the fork: the
//! volumes resolved against the root and the policy's source roots, the
//! envelope's control-group values, the identities a workload may name.
//!
//! Run with:
//!   cargo test -p fluxor-provider-workload --target aarch64-unknown-linux-gnu --test plan

#![allow(
    unsafe_code,
    reason = "a FIFO, the ids, and the sandboxes the proofs end are system calls"
)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use fluxor_abi::answer;
use fluxor_provider_workload::plan::{
    build_plan, cgroup_writes, envelope_cgroup_values, plan_binds_in, plan_process, Ids,
    ProcessParams, ResourceEnvelope, VolumeBind,
};

fn bind(src: &str, dst: &str) -> VolumeBind {
    VolumeBind {
        src: src.into(),
        dst: dst.into(),
        ro: false,
    }
}

/// A fresh scratch directory under the build's own temporary directory.
fn scratch(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("wlplan-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn a_volume_needs_a_root_to_land_in() {
    let d = scratch("noroot");
    let roots = [d.clone()];
    assert_eq!(
        plan_binds_in(None, &[bind(d.to_str().unwrap(), "/data")], &roots).err(),
        Some(answer::INVALID)
    );
    assert!(plan_binds_in(None, &[], &roots).unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_path_that_could_escape_is_refused() {
    let d = scratch("escape");
    let roots = [d.clone()];
    let src = d.to_str().unwrap();
    for dst in ["data", "/data/../../etc", "/", "/.", "//"] {
        assert_eq!(
            plan_binds_in(Some("/rootfs"), &[bind(src, dst)], &roots).err(),
            Some(answer::INVALID),
            "dst {dst:?}"
        );
    }
    assert_eq!(
        plan_binds_in(Some("/rootfs"), &[bind("relative/src", "/data")], &roots).err(),
        Some(answer::INVALID)
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// A source beneath none of the policy's roots is refused: nothing outside
/// them is mounted into a workload.
#[test]
fn a_source_outside_the_roots_is_refused() {
    let d = scratch("outside");
    let roots = [d.join("roots")];
    std::fs::create_dir_all(&roots[0]).unwrap();
    assert_eq!(
        plan_binds_in(Some("/rootfs"), &[bind("/etc", "/data")], &roots).err(),
        Some(answer::DENIED)
    );
    assert_eq!(
        plan_binds_in(
            Some("/rootfs"),
            &[bind(d.to_str().unwrap(), "/data")],
            &roots
        )
        .err(),
        Some(answer::DENIED),
        "a root's parent"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_missing_source_is_refused_not_created() {
    let d = scratch("missing");
    let roots = [d.clone()];
    let src = d.join("not/here");
    assert_eq!(
        plan_binds_in(
            Some("/rootfs"),
            &[bind(src.to_str().unwrap(), "/data")],
            &roots
        )
        .err(),
        Some(answer::NOT_FOUND)
    );
    assert!(!src.exists());
    let _ = std::fs::remove_dir_all(&d);
}

/// Beneath a source root — where workloads write — no symbolic link a
/// workload could have made is followed on the way to a source: one that
/// swapped a directory of its volume for a link cannot have the next spawn
/// bind what the link names. A link of the provider's own is, in a
/// directory nobody else can write.
#[test]
fn no_symlink_a_workload_could_make_reaches_a_source() {
    let d = scratch("beneath");
    let root = d.join("vols");
    std::fs::create_dir_all(root.join("vol/sub")).unwrap();
    std::fs::create_dir_all(root.join("own/sub")).unwrap();
    std::fs::create_dir_all(d.join("host-secret")).unwrap();
    std::os::unix::fs::symlink(d.join("host-secret"), root.join("vol/escape")).unwrap();
    std::os::unix::fs::symlink("sub", root.join("vol/inner")).unwrap();
    std::os::unix::fs::symlink(d.join("host-secret"), root.join("own/escape")).unwrap();
    std::os::unix::fs::symlink("sub", root.join("own/inner")).unwrap();
    let mode = |dir: &str, mode| {
        std::fs::set_permissions(root.join(dir), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode("vol", 0o777);
    mode("own", 0o755);
    let roots = [root.clone()];
    let plan = |src: &str| {
        plan_binds_in(
            Some("/rootfs"),
            &[bind(root.join(src).to_str().unwrap(), "/data")],
            &roots,
        )
        .map(drop)
    };
    assert_eq!(plan("vol/sub"), Ok(()), "a plain directory");
    assert_eq!(plan(""), Ok(()), "the root itself");
    assert_eq!(plan("vol/escape"), Err(answer::DENIED));
    assert_eq!(
        plan("vol/escape/x"),
        Err(answer::DENIED),
        "through a link out"
    );
    assert_eq!(
        plan("vol/inner"),
        Err(answer::DENIED),
        "even a link that stays inside"
    );
    assert_eq!(plan("own/inner"), Ok(()), "the provider's own link");
    assert_eq!(
        plan("own/escape"),
        Err(answer::DENIED),
        "the provider's own link out"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn directories_and_files_resolve_under_the_root() {
    let d = scratch("kinds");
    let dir = d.join("vol");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("cfg.txt");
    std::fs::write(&file, b"x").unwrap();
    let fifo = d.join("svc.fifo");
    let p = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    // SAFETY: a NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(p.as_ptr(), 0o600) }, 0);
    let planned = plan_binds_in(
        Some("/rootfs/"),
        &[
            bind(dir.to_str().unwrap(), "/var/data"),
            bind(file.to_str().unwrap(), "/etc/app/cfg.txt"),
            bind(fifo.to_str().unwrap(), "/run/svc.fifo"),
        ],
        std::slice::from_ref(&d),
    )
    .unwrap();
    assert_eq!(planned.len(), 3);
    let _ = std::fs::remove_dir_all(&d);
}

/// The envelope maps to the control-group interface files, and only what
/// is set produces a write.
#[test]
fn the_envelope_maps_to_cgroup_values() {
    let env = ResourceEnvelope {
        compute_milli: 500,
        memory_bytes: 64 << 20,
        max_tasks: 32,
    };
    let (mem, pids, cpu) = envelope_cgroup_values(&env);
    assert_eq!(mem.as_deref(), Some("67108864"));
    assert_eq!(pids.as_deref(), Some("32"));
    assert_eq!(cpu.as_deref(), Some("50000 100000"));
    assert_eq!(
        envelope_cgroup_values(&ResourceEnvelope::UNSET),
        (None, None, None)
    );
    let plan = build_plan(&["/bin/true"], None, false).unwrap();
    assert!(cgroup_writes(&plan).is_empty(), "no limits, no writes");
}

/// An id of 65536 or more is none a workload has; a null sandbox's ids are
/// its slice of the host's.
#[test]
fn the_identity_is_held_to_one_slice() {
    let d = scratch("ids");
    std::fs::create_dir_all(d.join("etc")).unwrap();
    std::fs::write(d.join("etc/passwd"), "app:x:1001:1002::/home/app:/bin/sh\n").unwrap();
    std::fs::write(d.join("etc/group"), "").unwrap();
    let root = d.to_str().unwrap();
    for (user, groups) in [("65536", vec![]), ("0:65536", vec![]), ("1", vec![70_000])] {
        let mut plan = build_plan(&["/bin/true"], Some(root), true).unwrap();
        let p = ProcessParams {
            user: user.into(),
            groups,
            ..ProcessParams::default()
        };
        assert_eq!(
            plan_process(&mut plan, &p, Ids::Namespace).err(),
            Some(answer::DENIED),
            "user {user}"
        );
    }
    let mut plan = build_plan(&["/bin/true"], Some(root), true).unwrap();
    let p = ProcessParams {
        user: "app".into(),
        ..ProcessParams::default()
    };
    assert_eq!(plan_process(&mut plan, &p, Ids::Namespace), Ok(()));
    // The isolation and the ids agree, or the plan is refused.
    let mut plan = build_plan(&["/bin/true"], Some(root), false).unwrap();
    assert_eq!(
        plan_process(&mut plan, &p, Ids::Namespace).err(),
        Some(answer::INVALID)
    );
    assert_eq!(
        plan_process(&mut plan, &p, Ids::Slice { base: 300_000 }),
        Ok(())
    );
    let _ = std::fs::remove_dir_all(&d);
}
