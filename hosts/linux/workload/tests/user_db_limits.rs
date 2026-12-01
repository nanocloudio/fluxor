//! The user databases the workload provider resolves an OCI user
//! against (`etc/passwd`, `etc/group` in the workload's root) at their size
//! limit, `USER_DB_MAX`, and with bytes that are not UTF-8.
//!
//! What is proved: a database larger than the limit refuses resolution with
//! `TOO_BIG` rather than being read in part, so a cut can neither drop entries
//! nor shorten the member name it falls in (`alice` read as `ali`, giving
//! `ali` alice's group); a database exactly at the limit is read whole; a
//! line that is not UTF-8 is skipped while the rest of the database still
//! resolves.
//!
//! Run with:
//!   cargo test -p fluxor-provider-workload --target aarch64-unknown-linux-gnu --test user_db_limits

use fluxor_abi::answer;
use fluxor_provider_workload::plan::{resolve_user, USER_DB_MAX};
use std::path::{Path, PathBuf};

/// A scratch root under the build's own temporary directory.
fn scratch_root(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("userdb-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("etc")).unwrap();
    d
}

fn root_str(p: &Path) -> String {
    p.to_str().unwrap().to_string()
}

/// `body` padded at its front with comment lines to exactly `len` bytes.
fn padded_to(len: usize, body: &[u8]) -> Vec<u8> {
    assert!(body.len() + 2 <= len);
    let mut out = Vec::with_capacity(len);
    let mut pad = len - body.len();
    while pad > 0 {
        // Every line is at least "#\n"; never leave a one-byte remainder.
        let line = match pad {
            0..=4096 => pad,
            4097 => 4000,
            _ => 4096,
        };
        out.push(b'#');
        out.extend(std::iter::repeat_n(b'x', line - 2));
        out.push(b'\n');
        pad -= line;
    }
    out.extend_from_slice(body);
    assert_eq!(out.len(), len);
    out
}

const PASSWD: &str = "app:x:1001:1001::/home/app:/bin/sh\n\
                      ali:x:2000:2000::/home/ali:/bin/sh\n\
                      alice:x:2001:2001::/home/alice:/bin/sh\n";

/// A group file one byte past the limit whose last line's member list is cut
/// by the limit inside `alice`, leaving `ali`. Read in part, `ali` would be
/// given gid 50; the whole database is refused instead.
#[test]
fn a_group_file_past_the_limit_is_refused_not_cut_into_a_member_name() {
    let d = scratch_root("group-cut");
    std::fs::write(d.join("etc/passwd"), PASSWD).unwrap();
    let cap = USER_DB_MAX as usize;
    // The limit falls after "staff:x:50:ali": the bytes "ce\n" are past it.
    let tail = b"staff:x:50:alice\n";
    let keep = tail.len() - 3;
    let mut group = padded_to(cap - keep, b"");
    group.extend_from_slice(tail);
    assert_eq!(group.len(), cap + 3);
    assert_eq!(&group[cap - 3..cap], b"ali");
    std::fs::write(d.join("etc/group"), &group).unwrap();

    let r = root_str(&d);
    for user in ["ali", "alice", "app", "root", "1001"] {
        // The groups appear in a failure: a cut database gives `ali` gid 50.
        assert_eq!(
            resolve_user(user, &r).map(|u| u.cred.map(|c| c.groups)),
            Err(answer::TOO_BIG),
            "{user}: resolved from part of an over-limit group file"
        );
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// A passwd file past the limit is refused for every user, `root` included;
/// one exactly at the limit is read to its last entry.
#[test]
fn a_passwd_file_past_the_limit_is_refused_and_one_at_it_is_read_whole() {
    let d = scratch_root("passwd-cap");
    let r = root_str(&d);
    let cap = USER_DB_MAX as usize;
    let last = b"late:x:3000:3000::/home/late:/bin/sh\n";
    std::fs::write(d.join("etc/passwd"), padded_to(cap, last)).unwrap();
    let late = resolve_user("late", &r).expect("an entry at the limit's last byte");
    assert_eq!(late.cred.map(|c| c.uid), Some(3000));
    assert_eq!(late.home, "/home/late");

    let mut over = padded_to(cap, last);
    over.push(b'\n');
    std::fs::write(d.join("etc/passwd"), &over).unwrap();
    for user in ["late", "root", "3000", ""] {
        assert_eq!(
            resolve_user(user, &r).err(),
            Some(answer::TOO_BIG),
            "{user:?}: resolved from an over-limit passwd file"
        );
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// A line that is not UTF-8 is skipped; the rest of the database resolves.
/// A multi-byte character split across the limit cannot empty the database
/// either: the file is refused whole (above), never decoded in part.
#[test]
fn a_line_that_is_not_utf8_is_skipped_not_the_whole_database() {
    let d = scratch_root("utf8");
    let mut pw = b"bad\xff\xfe:x:1500:1500::/home/bad:/bin/sh\n".to_vec();
    pw.extend_from_slice(PASSWD.as_bytes());
    std::fs::write(d.join("etc/passwd"), &pw).unwrap();
    std::fs::write(
        d.join("etc/group"),
        b"app:x:1001:\nodd\xc3:x:60:app\nstaff:x:50:app,\xe2\x82\nwheel:x:10:app\n",
    )
    .unwrap();
    let r = root_str(&d);
    let app = resolve_user("app", &r).expect("app survives a bad line");
    let c = app.cred.unwrap();
    assert_eq!((c.uid, c.gid), (1001, 1001));
    assert_eq!(
        c.groups,
        vec![1001, 10],
        "only the UTF-8 group lines grant membership"
    );
    assert_eq!(resolve_user("ali", &r).unwrap().cred.unwrap().uid, 2000);
    let _ = std::fs::remove_dir_all(&d);
}
