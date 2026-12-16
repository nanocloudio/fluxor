//! The sealing root key of a Linux host: where it is kept, and how it is
//! opened, made and recovered.
//!
//! The root is 32 random bytes, the key `SEAL_KEY_DERIVE` answers from on a
//! process host. It is never kept readable: one of three sources supplies
//! it, and the first that is *present* is the one used ([`find`]).
//!
//! | Order | Source | For |
//! |---|---|---|
//! | 1 | `FLUXOR_SEAL_KEY`, 64 hex digits | CI, containers |
//! | 2 | `$CREDENTIALS_DIRECTORY/fluxor-root` | a system service (`LoadCredentialEncrypted=`) |
//! | 3 | `root.cred` in the user's data directory, opened by `systemd-creds --user` | applets and user services |
//!
//! A source that is present and does not open is an error. It never falls
//! to the next: a run under another root would seal records nothing opens
//! again.
//!
//! Source 3 calls `systemd-creds` itself, in a user service too: a service
//! manager of a user cannot read the host's credential key, so it cannot load
//! an encrypted credential, while the tool asks the system's credential
//! service to open it.
//!
//! Beside `root.cred` lies `root.recovery`: the same root sealed under a
//! random recovery code, which its owner keeps ([`recover`]). It opens the
//! root when the machine's own key is gone.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use fluxor_abi::wire::hex;
use fluxor_sdk::crypto::chacha20::{chacha20_poly1305_decrypt, chacha20_poly1305_encrypt};
use fluxor_sdk::crypto::hmac::{hkdf_expand, hkdf_extract, HashAlg};
use fluxor_sdk::crypto::sha256::Sha256;
use fluxor_sdk::crypto::zeroize::zeroize;

/// The environment variable that names the root outright.
pub const KEY_ENV: &str = "FLUXOR_SEAL_KEY";
/// The directory systemd gives a service's credentials in.
pub const CREDENTIALS_ENV: &str = "CREDENTIALS_DIRECTORY";
/// The credential's name, which its encryption is bound to.
pub const CREDENTIAL: &str = "fluxor-root";
/// The root, as `systemd-creds --user` encrypted it.
pub const ROOT_FILE: &str = "root.cred";
/// The root, sealed under the recovery code.
pub const RECOVERY_FILE: &str = "root.recovery";
/// The tool that opens and makes `root.cred`.
pub const TOOL: &str = "systemd-creds";

/// The root's length.
pub const KEY_LEN: usize = 32;

/// The root key, wiped when dropped.
pub struct Key([u8; KEY_LEN]);

impl Key {
    pub fn new(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}

/// Bytes wiped when dropped.
struct Wiped(Vec<u8>);

impl Drop for Wiped {
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}

/// Where a root comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// [`KEY_ENV`].
    Environment,
    /// A credential the service manager opened, at this path.
    ServiceCredential(PathBuf),
    /// [`ROOT_FILE`], at this path.
    UserCredential(PathBuf),
}

impl Source {
    /// Whether this is an account's root with no recovery file beside it, so
    /// that it is lost with the machine's own key: making it was cut short,
    /// or the file was removed. [`renew_code`] gives it one.
    pub fn lacks_recovery(&self) -> bool {
        matches!(self, Self::UserCredential(p) if !p.with_file_name(RECOVERY_FILE).exists())
    }
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Environment => write!(f, "{KEY_ENV}"),
            Self::ServiceCredential(p) => write!(f, "the service credential {}", p.display()),
            Self::UserCredential(p) => write!(f, "{}", p.display()),
        }
    }
}

enum Held {
    Key(Key),
    Encrypted(Vec<u8>),
}

/// A root that is present: its source, and the bytes it was found as.
pub struct Found {
    source: Source,
    held: Held,
}

/// The directory a user's root is kept in: `$XDG_DATA_HOME/fluxor` when that
/// is an absolute path, else `$HOME/.local/share/fluxor`. `None` with neither.
pub fn user_dir(env: &dyn Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    let absolute = |name: &str| env(name).map(PathBuf::from).filter(|p| p.is_absolute());
    absolute("XDG_DATA_HOME")
        .or_else(|| absolute("HOME").map(|h| h.join(".local/share")))
        .map(|d| d.join("fluxor"))
}

fn key_from_hex(text: &[u8]) -> Option<Key> {
    hex::decode_fixed::<KEY_LEN>(text.trim_ascii()).map(Key::new)
}

/// The key a service credential holds: its 32 bytes, or 64 hex digits.
fn key_from_credential(bytes: &[u8]) -> Option<Key> {
    match <[u8; KEY_LEN]>::try_from(bytes) {
        Ok(raw) => Some(Key::new(raw)),
        Err(_) => key_from_hex(bytes),
    }
}

/// `path`'s bytes; `None` when there is no such file.
fn read_present(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// The root this process is given, unopened; `None` when no source is
/// present. `env` answers its environment. `as_root` says the process
/// started as the host's root: it is a system service, whose root is given
/// to it, and no user's files are looked at.
pub fn find(
    env: &dyn Fn(&str) -> Option<OsString>,
    as_root: bool,
) -> Result<Option<Found>, String> {
    if let Some(text) = env(KEY_ENV).filter(|t| !t.is_empty()) {
        let key = text
            .to_str()
            .and_then(|t| key_from_hex(t.as_bytes()))
            .ok_or_else(|| format!("{KEY_ENV} is not 64 hex digits"))?;
        return Ok(Some(Found {
            source: Source::Environment,
            held: Held::Key(key),
        }));
    }
    if let Some(dir) = env(CREDENTIALS_ENV).filter(|d| !d.is_empty()) {
        let path = Path::new(&dir).join(CREDENTIAL);
        if let Some(bytes) = read_present(&path)?.map(Wiped) {
            let key = key_from_credential(&bytes.0)
                .ok_or_else(|| format!("{}: not 32 bytes or 64 hex digits", path.display()))?;
            return Ok(Some(Found {
                source: Source::ServiceCredential(path),
                held: Held::Key(key),
            }));
        }
    }
    if as_root {
        return Ok(None);
    }
    let Some(path) = user_dir(env).map(|d| d.join(ROOT_FILE)) else {
        return Ok(None);
    };
    Ok(read_present(&path)?.map(|bytes| Found {
        source: Source::UserCredential(path),
        held: Held::Encrypted(bytes),
    }))
}

impl Found {
    pub fn source(&self) -> &Source {
        &self.source
    }

    /// The key. An encrypted root is opened by `tool` ([`TOOL`]).
    pub fn open(self, tool: &OsStr) -> Result<Key, String> {
        let Self { source, held } = self;
        match held {
            Held::Key(k) => Ok(k),
            Held::Encrypted(bytes) => {
                let out = run_tool(tool, "decrypt", &bytes)
                    .map_err(|e| format!("{source} does not open: {e}"))?;
                <[u8; KEY_LEN]>::try_from(&out.0[..])
                    .map(Key::new)
                    .map_err(|_| format!("{source} holds {} bytes, not a root key", out.0.len()))
            }
        }
    }
}

/// `systemd-creds --user --name=fluxor-root <verb> - -` over `input`.
fn run_tool(tool: &OsStr, verb: &str, input: &[u8]) -> Result<Wiped, String> {
    let shown = tool.to_string_lossy();
    let mut child = Command::new(tool)
        .arg("--user")
        .arg(format!("--name={CREDENTIAL}"))
        .args([verb, "-", "-"])
        // Its words are read below.
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{shown} cannot run ({e}); it comes with systemd 256 or later"))?;
    // Both sides are far below a pipe's capacity, so the write cannot wait
    // on a reader that waits on it. A tool that refused its arguments has
    // closed its end: its status says why, not this write.
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input);
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("{shown}: {e}"))?;
    let stdout = Wiped(out.stdout);
    if out.status.success() {
        return Ok(stdout);
    }
    let why = String::from_utf8_lossy(&out.stderr);
    let why = why.trim();
    if why.contains("unrecognized option") {
        return Err(format!(
            "this host's {shown} has no --user; systemd 256 or later has"
        ));
    }
    Err(format!("{shown} {verb}: {why}"))
}

fn random(out: &mut [u8]) -> Result<(), String> {
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(out))
        .map_err(|e| format!("/dev/urandom: {e}"))
}

// ── The recovery code ───────────────────────────────────────────────────

/// Random bytes in a code, and the check bytes after them.
const CODE_RANDOM: usize = 16;
const CODE_CHECK: usize = 4;
const CODE_LEN: usize = CODE_RANDOM + CODE_CHECK;
/// Crockford's base 32: no I, L, O or U to misread.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A recovery code: 128 random bits, with a check that tells a mistyped code
/// from one that belongs to another root.
pub struct Code([u8; CODE_LEN]);

impl Drop for Code {
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}

fn code_check(random: &[u8]) -> [u8; CODE_CHECK] {
    let mut h = Sha256::new();
    h.update(b"fluxor/root/code");
    h.update(random);
    let d = h.finalize();
    [d[0], d[1], d[2], d[3]]
}

impl Code {
    fn make() -> Result<Self, String> {
        let mut c = [0u8; CODE_LEN];
        random(&mut c[..CODE_RANDOM])?;
        let check = code_check(&c[..CODE_RANDOM]);
        c[CODE_RANDOM..].copy_from_slice(&check);
        Ok(Self(c))
    }

    /// The code as it is written down: eight groups of four.
    pub fn text(&self) -> String {
        let mut out = String::with_capacity(39);
        for (i, five) in self.0.chunks_exact(5).enumerate() {
            let v = five.iter().fold(0u64, |v, b| (v << 8) | u64::from(*b));
            for j in 0..8 {
                if (i, j) != (0, 0) && j % 4 == 0 {
                    out.push('-');
                }
                let at = (v >> (35 - 5 * j)) & 31;
                out.push(char::from(ALPHABET[usize::try_from(at).unwrap_or(0)]));
            }
        }
        out
    }

    /// The code `text` writes, whatever its case and spacing.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut digits = Vec::with_capacity(32);
        for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
            let c = match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            };
            let v = ALPHABET
                .iter()
                .position(|a| char::from(*a) == c)
                .ok_or("a recovery code holds only letters and digits")?;
            digits.push(v as u64);
        }
        if digits.len() != 32 {
            return Err(format!(
                "a recovery code is 32 letters and digits, not {}",
                digits.len()
            ));
        }
        let mut c = Self([0; CODE_LEN]);
        for (out, eight) in c.0.chunks_exact_mut(5).zip(digits.chunks_exact(8)) {
            let v = eight.iter().fold(0u64, |v, d| (v << 5) | d);
            out.copy_from_slice(&v.to_be_bytes()[3..]);
        }
        digits.fill(0);
        if code_check(&c.0[..CODE_RANDOM]) != c.0[CODE_RANDOM..] {
            return Err("the recovery code is mistyped".into());
        }
        Ok(c)
    }

    /// The key the recovery file is sealed under. The code is 128 random
    /// bits, so no password stretching stands in front of it.
    fn key(&self) -> Key {
        let mut prk = [0u8; 32];
        let mut k = Key::new([0; KEY_LEN]);
        hkdf_extract(
            HashAlg::Sha256,
            b"fluxor/root/recovery",
            &self.0[..CODE_RANDOM],
            &mut prk,
        );
        hkdf_expand(HashAlg::Sha256, &prk, b"file", &mut k.0);
        zeroize(&mut prk);
        k
    }
}

/// `["FXRR"][nonce 12][root 32][tag 16]`, the magic its associated data.
const RECOVERY_MAGIC: &[u8; 4] = b"FXRR";
const RECOVERY_LEN: usize = 4 + 12 + KEY_LEN + 16;

fn seal_recovery(key: &Key, code: &Code) -> Result<[u8; RECOVERY_LEN], String> {
    let mut out = [0u8; RECOVERY_LEN];
    let mut nonce = [0u8; 12];
    random(&mut nonce)?;
    out[..4].copy_from_slice(RECOVERY_MAGIC);
    out[4..16].copy_from_slice(&nonce);
    out[16..48].copy_from_slice(key.bytes());
    let tag =
        chacha20_poly1305_encrypt(code.key().bytes(), &nonce, RECOVERY_MAGIC, &mut out[16..48]);
    out[48..].copy_from_slice(&tag);
    Ok(out)
}

fn open_recovery(file: &[u8], code: &Code) -> Result<Key, String> {
    if file.len() != RECOVERY_LEN || file[..4] != RECOVERY_MAGIC[..] {
        return Err("damaged, or not a recovery file".into());
    }
    let (mut nonce, mut key, mut tag) = ([0u8; 12], Key::new([0; KEY_LEN]), [0u8; 16]);
    nonce.copy_from_slice(&file[4..16]);
    key.0.copy_from_slice(&file[16..48]);
    tag.copy_from_slice(&file[48..]);
    if chacha20_poly1305_decrypt(code.key().bytes(), &nonce, RECOVERY_MAGIC, &mut key.0, &tag) {
        Ok(key)
    } else {
        // The seal cannot tell which.
        Err(
            "the recovery code does not open it: the code is another root's or was replaced, or \
             the file is damaged"
                .into(),
        )
    }
}

// ── Making and recovering a user's root ─────────────────────────────────

/// A file beside `path`, whole and on the disk, readable by its owner alone.
fn write_beside(path: &Path, bytes: &[u8]) -> Result<PathBuf, String> {
    let mut suffix = [0u8; 8];
    random(&mut suffix)?;
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".{:016x}", u64::from_le_bytes(suffix)));
    let tmp = PathBuf::from(name);
    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(bytes).and_then(|()| f.sync_all()));
    match written {
        Ok(()) => Ok(tmp),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(format!("{}: {e}", tmp.display()))
        }
    }
}

fn sync_dir(dir: &Path) -> Result<(), String> {
    fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("{}: {e}", dir.display()))
}

fn replace(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = write_beside(path, bytes)?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("{}: {e}", path.display())
    })
}

/// Encrypt `key` with `tool`, and read it back before it is relied on.
fn encrypt(key: &Key, tool: &OsStr) -> Result<Vec<u8>, String> {
    let sealed = run_tool(tool, "encrypt", key.bytes())?.0.clone();
    if run_tool(tool, "decrypt", &sealed)?.0 != key.bytes() {
        return Err("the root does not read back as it was encrypted".into());
    }
    Ok(sealed)
}

/// Make the user's root in `dir`: a new random key, or `given` (a root that
/// records are already sealed under). `None` when `dir` already holds one,
/// another process having perhaps made it meanwhile; it is left as it is.
/// Otherwise the recovery code, which nothing keeps.
pub fn create(dir: &Path, given: Option<Key>, tool: &OsStr) -> Result<Option<Code>, String> {
    let path = dir.join(ROOT_FILE);
    if read_present(&path)?.is_some() {
        return Ok(None);
    }
    let recovery = dir.join(RECOVERY_FILE);
    if read_present(&recovery)?.is_some() {
        // The root is there before its recovery file is, so one made since
        // the first look shows now.
        if read_present(&path)?.is_some() {
            return Ok(None);
        }
        return Err(format!(
            "{} is gone and {} is not: recover that root, since a new one would not open what it \
             sealed",
            path.display(),
            recovery.display()
        ));
    }
    let key = match given {
        Some(k) => k,
        None => {
            let mut k = Key::new([0; KEY_LEN]);
            random(&mut k.0)?;
            k
        }
    };
    let sealed = encrypt(&key, tool)?;
    let code = Code::make()?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let backup = seal_recovery(&key, &code)?;
    let tmp = write_beside(&path, &sealed)?;
    // A link, unlike a rename, never replaces: of two processes making a
    // root, one makes it.
    let made = fs::hard_link(&tmp, &path);
    let _ = fs::remove_file(&tmp);
    match made {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    }
    replace(&recovery, &backup)
        .and_then(|()| sync_dir(dir))
        .map_err(|e| {
            format!(
                "{e}; {} was made and has no recovery code: `fluxor vault recovery-code` makes one",
                path.display()
            )
        })?;
    Ok(Some(code))
}

/// Open the root in `dir` by its recovery code, and encrypt it to this
/// machine and user again. The code stays good.
pub fn recover(dir: &Path, code: &Code, tool: &OsStr) -> Result<(), String> {
    let recovery = dir.join(RECOVERY_FILE);
    let file =
        read_present(&recovery)?.ok_or_else(|| format!("{}: no such file", recovery.display()))?;
    let key = open_recovery(&file, code).map_err(|e| format!("{}: {e}", recovery.display()))?;
    let sealed = encrypt(&key, tool)?;
    replace(&dir.join(ROOT_FILE), &sealed)?;
    sync_dir(dir)
}

/// A new recovery code for the root in `dir`, in place of the one before it,
/// which opens nothing afterwards.
pub fn renew_code(dir: &Path, tool: &OsStr) -> Result<Code, String> {
    let path = dir.join(ROOT_FILE);
    let bytes = read_present(&path)?.ok_or_else(|| format!("{}: no such file", path.display()))?;
    let key = Found {
        source: Source::UserCredential(path),
        held: Held::Encrypted(bytes),
    }
    .open(tool)?;
    let code = Code::make()?;
    replace(&dir.join(RECOVERY_FILE), &seal_recovery(&key, &code)?)?;
    sync_dir(dir)?;
    Ok(code)
}
