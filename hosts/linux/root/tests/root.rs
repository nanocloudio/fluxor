//! The host's root key: which source is used, what is refused, and what
//! making and recovering one leaves on the disk. `systemd-creds` is stood in
//! for by a script that encrypts to a "machine" file, so a test can lose the
//! machine; the last test uses the host's own tool where it has one.

use fluxor_host_root::{
    create, find, recover, renew_code, user_dir, Code, Key, Source, CREDENTIAL, CREDENTIALS_ENV,
    KEY_ENV, RECOVERY_FILE, ROOT_FILE, TOOL,
};
use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

fn raw() -> [u8; 32] {
    std::array::from_fn(|i| i as u8)
}

struct Host {
    dir: tempfile::TempDir,
}

impl Host {
    fn new() -> Self {
        let h = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        h.set_machine("machine-one");
        let tool = h.tool();
        std::fs::write(
            &tool,
            "#!/bin/sh\n\
             m=$(cat \"$(dirname \"$0\")/machine\")\n\
             [ \"$1\" = --user ] && [ \"$2\" = --name=fluxor-root ] || exit 9\n\
             case $3 in\n\
             encrypt) echo \"$m\"; od -An -v -tx1 | tr -d ' \\n' ;;\n\
             decrypt) read -r was; [ \"$was\" = \"$m\" ] || { echo 'wrong machine' >&2; exit 1; }\n\
             printf \"$(cat | sed 's/../\\\\x&/g')\" ;;\n\
             esac\n"
                .replace("#!/bin/sh", "#!/bin/bash"),
        )
        .unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        h
    }
    fn set_machine(&self, name: &str) {
        std::fs::write(self.dir.path().join("machine"), name).unwrap();
    }
    fn tool(&self) -> PathBuf {
        self.dir.path().join("creds")
    }
    fn root(&self) -> PathBuf {
        self.dir.path().join("data/fluxor")
    }
    fn env(&self, more: &[(&str, OsString)]) -> impl Fn(&str) -> Option<OsString> {
        let mut v: Vec<(String, OsString)> = more
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect();
        v.push(("XDG_DATA_HOME".into(), self.dir.path().join("data").into()));
        move |name| v.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
    }
    fn open(&self) -> Result<[u8; 32], String> {
        let found = find(&self.env(&[]), false)?.ok_or("no root")?;
        found.open(self.tool().as_os_str()).map(|k| *k.bytes())
    }
    fn make(&self, given: Option<[u8; 32]>) -> Code {
        create(&self.root(), given.map(Key::new), self.tool().as_os_str())
            .unwrap()
            .expect("made")
    }
}

fn refusal<T>(r: Result<T, String>) -> String {
    match r {
        Ok(_) => panic!("not refused"),
        Err(e) => e,
    }
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn the_first_source_present_is_the_one_used() {
    let h = Host::new();
    h.make(Some([9; 32]));
    let creds = h.dir.path().join("credentials");
    std::fs::create_dir(&creds).unwrap();
    let given = [(CREDENTIALS_ENV, creds.clone().into_os_string())];
    // A credentials directory that holds another service's credentials
    // names no root.
    let f = find(&h.env(&given), false).unwrap().unwrap();
    assert_eq!(
        *f.source(),
        Source::UserCredential(h.root().join(ROOT_FILE))
    );

    for text in [raw().to_vec(), format!("{HEX}\n").into_bytes()] {
        std::fs::write(creds.join(CREDENTIAL), text).unwrap();
        let f = find(&h.env(&given), false).unwrap().unwrap();
        assert_eq!(
            *f.source(),
            Source::ServiceCredential(creds.join(CREDENTIAL))
        );
        assert_eq!(*f.open(OsStr::new("/nonexistent")).unwrap().bytes(), raw());
    }

    let mut both = given.to_vec();
    both.push((KEY_ENV, "ff".repeat(32).into()));
    let f = find(&h.env(&both), false).unwrap().unwrap();
    assert_eq!(*f.source(), Source::Environment);
    assert_eq!(
        *f.open(OsStr::new("/nonexistent")).unwrap().bytes(),
        [0xFF; 32]
    );
}

#[test]
fn a_source_that_is_present_and_bad_is_refused_not_passed_over() {
    let h = Host::new();
    h.make(None);
    let bad = [(KEY_ENV, OsString::from("abc"))];
    assert!(refusal(find(&h.env(&bad), false)).contains(KEY_ENV));

    let creds = h.dir.path().join("credentials");
    std::fs::create_dir(&creds).unwrap();
    std::fs::write(creds.join(CREDENTIAL), b"short").unwrap();
    let bad = [(CREDENTIALS_ENV, creds.into_os_string())];
    assert!(refusal(find(&h.env(&bad), false)).contains("32 bytes"));

    h.set_machine("machine-two");
    let why = refusal(h.open());
    assert!(
        why.contains(ROOT_FILE) && why.contains("wrong machine"),
        "{why}"
    );
}

#[test]
fn a_system_service_never_looks_at_a_users_root() {
    let h = Host::new();
    h.make(None);
    assert!(find(&h.env(&[]), true).unwrap().is_none());
}

#[test]
fn an_absent_root_is_absent() {
    let h = Host::new();
    assert!(find(&h.env(&[]), false).unwrap().is_none());
    assert!(find(&|_| None, false).unwrap().is_none());
}

#[test]
fn the_directory_follows_the_xdg_base_directories() {
    let env = |pairs: &'static [(&'static str, &'static str)]| {
        move |n: &str| {
            pairs
                .iter()
                .find(|(k, _)| *k == n)
                .map(|(_, v)| OsString::from(v))
        }
    };
    let dir = user_dir(&env(&[("XDG_DATA_HOME", "/x"), ("HOME", "/h")]));
    assert_eq!(dir, Some("/x/fluxor".into()));
    let dir = user_dir(&env(&[("XDG_DATA_HOME", "rel"), ("HOME", "/h")]));
    assert_eq!(dir, Some("/h/.local/share/fluxor".into()));
    assert_eq!(user_dir(&env(&[])), None);
}

#[test]
fn a_root_is_made_once_and_kept_private() {
    let h = Host::new();
    h.make(None);
    let key = h.open().unwrap();
    assert_ne!(key, [0; 32]);
    let again = create(&h.root(), None, h.tool().as_os_str()).unwrap();
    assert!(again.is_none());
    assert_eq!(h.open().unwrap(), key);

    assert_eq!(mode(&h.root()), 0o700);
    let mut names: Vec<_> = std::fs::read_dir(h.root())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, [ROOT_FILE, RECOVERY_FILE]);
    for n in names {
        let p = h.root().join(n);
        assert_eq!(mode(&p), 0o600);
        let held = std::fs::read(p).unwrap();
        assert!(!held.windows(8).any(|w| w == &key[..8]));
    }
}

#[test]
fn of_two_making_a_root_one_does() {
    let h = Host::new();
    let made: usize = std::thread::scope(|s| {
        let ts: Vec<_> = (0..8)
            .map(|_| s.spawn(|| create(&h.root(), None, h.tool().as_os_str())))
            .collect();
        // A loser may instead find the winner between its two files, and
        // is refused; what matters is that one root was made.
        ts.into_iter()
            .map(|t| usize::from(matches!(t.join().unwrap(), Ok(Some(_)))))
            .sum()
    });
    assert_eq!(made, 1);
    h.open().unwrap();
}

#[test]
fn the_code_recovers_the_root_on_another_machine() {
    let h = Host::new();
    let code = h.make(Some(raw()));
    h.set_machine("machine-two");
    assert!(h.open().is_err());
    let typed = Code::parse(&code.text().to_lowercase().replace('-', " ")).unwrap();
    recover(&h.root(), &typed, h.tool().as_os_str()).unwrap();
    assert_eq!(h.open().unwrap(), raw());
    // It stays good.
    recover(&h.root(), &code, h.tool().as_os_str()).unwrap();
}

#[test]
fn a_lost_root_is_recovered_never_replaced() {
    let h = Host::new();
    let code = h.make(Some(raw()));
    std::fs::remove_file(h.root().join(ROOT_FILE)).unwrap();
    let why = refusal(create(&h.root(), None, h.tool().as_os_str()));
    assert!(why.contains("recover that root"), "{why}");
    recover(&h.root(), &code, h.tool().as_os_str()).unwrap();
    assert_eq!(h.open().unwrap(), raw());
}

#[test]
fn a_wrong_mistyped_or_replaced_code_opens_nothing() {
    let h = Host::new();
    let other = Host::new().make(None);
    let code = h.make(Some(raw()));
    let before = std::fs::read(h.root().join(ROOT_FILE)).unwrap();
    let why = refusal(recover(&h.root(), &other, h.tool().as_os_str()));
    assert!(why.contains("another root"), "{why}");
    assert_eq!(std::fs::read(h.root().join(ROOT_FILE)).unwrap(), before);

    let mut text = code.text().into_bytes();
    text[0] = if text[0] == b'7' { b'8' } else { b'7' };
    let text = String::from_utf8(text).unwrap();
    assert!(refusal(Code::parse(&text)).contains("mistyped"));
    assert!(refusal(Code::parse("ABCD")).contains("32"));

    let new = renew_code(&h.root(), h.tool().as_os_str()).unwrap();
    assert!(recover(&h.root(), &code, h.tool().as_os_str()).is_err());
    recover(&h.root(), &new, h.tool().as_os_str()).unwrap();
    assert_eq!(h.open().unwrap(), raw());
}

#[test]
fn a_host_without_the_tool_is_told_what_is_missing() {
    let h = Host::new();
    let why = refusal(create(&h.root(), None, OsStr::new("/nonexistent/creds")));
    assert!(why.contains("systemd 256"), "{why}");
    assert!(!h.root().join(ROOT_FILE).exists());
}

/// The host's own `systemd-creds`. Skips where it has none that serves users.
#[test]
fn the_hosts_own_tool_opens_what_it_made() {
    let h = Host::new();
    let code = match create(&h.root(), None, OsStr::new(TOOL)) {
        Ok(c) => c.expect("made"),
        Err(why) => {
            assert!(!h.root().join(ROOT_FILE).exists());
            let _ = writeln!(std::io::stderr(), "skipping: {why}");
            return;
        }
    };
    let open = || {
        let f = find(&h.env(&[]), false).unwrap().unwrap();
        *f.open(OsStr::new(TOOL)).unwrap().bytes()
    };
    let key = open();
    recover(&h.root(), &code, OsStr::new(TOOL)).unwrap();
    assert_eq!(open(), key);

    let path = h.root().join(ROOT_FILE);
    let mut bytes = std::fs::read(&path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] = if bytes[mid] == b'A' { b'B' } else { b'A' };
    std::fs::write(&path, bytes).unwrap();
    let f = find(&h.env(&[]), false).unwrap().unwrap();
    assert!(f.open(OsStr::new(TOOL)).is_err());
}
