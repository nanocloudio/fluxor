//! binding_compiler — an application's binding map in, the image
//! `input_binder` runs out (`abi::contracts::input::binding`).
//!
//! A build-time module: a graph's `map:` names it through the
//! `@binding_compiler` bound name, whose stack
//! (`packaging/stack/binding_compiler.yaml`) meets the build-step interface.
//! It reads the map named by `input` and the maps that one includes through
//! the FS contract (`yaml.rs`), checks every name, kind, number and device
//! path in them (`names.rs`, `compile.rs`), and writes the image to
//! `output`, or its errors to `diagnostics`, each with its file, line and
//! column; then the exit code to `exit`, and finishes.
//!
//! `elements` names the lists of the documents the map's `screen:` is held
//! to. With `map`, `input` holds one profile for that map, and the output is
//! the records a running binder takes on its `load` input.
//!
//! What a map says is in `docs/guides/input-maps.md`.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;
use core::ptr;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

use abi::contracts::input::binding::{self as b, MAP_MAX, MAX_PROFILES, MAX_SETS};
use abi::contracts::storage::fs;

#[path = "compile.rs"]
pub mod compile;
#[path = "curve.rs"]
pub mod curve;
#[path = "names.rs"]
pub mod names;
#[path = "yaml.rs"]
pub mod yaml;

use compile::{Compiler, Diag, Tables, MAX_FILES};
use yaml::{At, Node, Nodes};

/// The heap's cap: the files, the nodes they are read into, the working
/// tables and the image.
const ARENA_BYTES: u32 = 32 * 1024 * 1024;
const MAX_PATH: usize = 240;
/// `elements` is a list, so chunked across entries.
const ELEMENTS_MAX: usize = 2048;
const READ_CHUNK: usize = 16 * 1024;
/// The longest file read. A map is text a person wrote.
const FILE_MAX: usize = 1024 * 1024;
/// A channel write is whole or nothing, so it must fit the channel.
const WRITE_CHUNK: usize = 4096;
const DIAG_BYTES: usize = 16 * 1024;
/// Values of all the files.
const YAML_NODES: usize = 64 * 1024;
/// A profile's records are sixteen bytes a node, where the image has twelve.
const OUT_BYTES: usize = 2 * MAP_MAX;

const PH_READ: u8 = 0;
const PH_COMPILE: u8 = 1;
const PH_WRITE: u8 = 2;
const PH_EXIT: u8 = 3;
const PH_DONE: u8 = 4;

/// What a file is read as.
const FILE_MAP: u8 = 0;
const FILE_PROFILE: u8 = 1;
const FILE_ELEMENTS: u8 = 2;

/// One file: its path, its text on the heap, and the node of what it holds.
#[repr(C)]
#[derive(Clone, Copy)]
struct File {
    path: [u8; MAX_PATH],
    path_len: usize,
    buf: *mut u8,
    len: usize,
    cap: usize,
    root: u32,
    /// The file that includes it, plus one; 0 for a param's.
    parent: u8,
    what: u8,
}

#[repr(C)]
pub struct State {
    syscalls: *const SyscallTable,
    output: i32,
    diagnostics: i32,
    exit: i32,
    input: [u8; MAX_PATH],
    input_len: usize,
    map: [u8; MAX_PATH],
    map_len: usize,
    elements: [u8; ELEMENTS_MAX],
    elements_len: usize,
    /// A string param was longer than its buffer.
    overlong: bool,
    phase: u8,
    code: i32,
    handle: i32,
    files: [File; MAX_FILES],
    file_count: usize,
    /// The file being read.
    reading: usize,
    nodes: *mut Node,
    nodes_len: usize,
    out: *mut u8,
    out_len: usize,
    sent: usize,
    exit_sent: usize,
    diag: [u8; DIAG_BYTES],
    diag_len: usize,
}

fluxor_rt::module_facts! { state: State, arena: ARENA_BYTES }

mod params_def {
    use super::*;

    fluxor_rt::define_params! {
        State;

        1, input, str, 0, max MAX_PATH
            => |s, d, len| { s.input_len = copy(&mut s.input, 0, d, len, &mut s.overlong); };
        2, elements, str_chunked, 0, max ELEMENTS_MAX
            => |s, d, len| {
                s.elements_len = copy(&mut s.elements, s.elements_len, d, len, &mut s.overlong);
            };
        3, map, str, 0, max MAX_PATH
            => |s, d, len| { s.map_len = copy(&mut s.map, 0, d, len, &mut s.overlong); };
    }
}

/// Copy a string param into `dst` from `at`: its new length.
fn copy(dst: &mut [u8], at: usize, d: *const u8, n: usize, overlong: &mut bool) -> usize {
    let Some(to) = dst.get_mut(at..at + n) else {
        *overlong = true;
        return at;
    };
    for (i, b) in to.iter_mut().enumerate() {
        // SAFETY: the TLV parser gives `n` readable bytes at `d`.
        *b = unsafe { *d.add(i) };
    }
    at + n
}

impl State {
    fn diag(&mut self) -> Diag<'_> {
        let len = self.diag_len;
        Diag::new(&mut self.diag, len)
    }

    /// Report `what` about the file at `path`, and stop.
    fn fail(&mut self, path: &[u8], what: &[u8]) {
        let mut diag = self.diag();
        diag.file(path).s(what).end();
        self.diag_len = diag.len;
        self.refuse();
    }

    fn refuse(&mut self) {
        self.code = 1;
        self.phase = PH_WRITE;
    }
}

/// `path` as `from`'s directory sees it, without `.` and `..` segments: its
/// length in `out`, or `None` when it does not fit.
fn join(from: &[u8], path: &[u8], out: &mut [u8; MAX_PATH]) -> Option<usize> {
    let mut len = 0;
    if path.first() != Some(&b'/') {
        let dir = from.iter().rposition(|c| *c == b'/').map_or(0, |i| i + 1);
        out.get_mut(..dir)?.copy_from_slice(from.get(..dir)?);
        len = dir;
    }
    for segment in path.split(|c| *c == b'/') {
        match segment {
            b"" => {
                if len == 0 {
                    *out.get_mut(0)? = b'/';
                    len = 1;
                }
            }
            b"." => {}
            b".." => {
                // Drop the last segment, unless there is none to drop.
                let before = out.get(..len.saturating_sub(1))?;
                let cut = before.iter().rposition(|c| *c == b'/').map_or(0, |i| i + 1);
                if len == 0 || out.get(cut..len) == Some(b"../") {
                    out.get_mut(len..len + 3)?.copy_from_slice(b"../");
                    len += 3;
                } else if len > 1 || out.first() != Some(&b'/') {
                    len = cut;
                }
            }
            _ => {
                let end = len + segment.len();
                out.get_mut(len..end)?.copy_from_slice(segment);
                *out.get_mut(end)? = b'/';
                len = end + 1;
            }
        }
    }
    len.checked_sub(1)
}

/// Add the file at `path` to those to read; `None` when there is no room
/// for it. Two paths to one file make it one.
fn add_file(s: &mut State, path: &[u8], parent: u8, what: u8) -> Option<usize> {
    let count = s.file_count;
    let known = s
        .files
        .iter()
        .take(count)
        .position(|f| f.what == what && f.path.get(..f.path_len) == Some(path));
    if known.is_some() {
        return known;
    }
    let file = s.files.get_mut(count)?;
    file.path.get_mut(..path.len())?.copy_from_slice(path);
    file.path_len = path.len();
    file.parent = parent;
    file.what = what;
    s.file_count = count + 1;
    Some(count)
}

/// The files the params name: the map first, then a profile for it, then
/// the lists of elements.
fn start(s: &mut State) {
    let (input, map, elements) = (s.input, s.map, s.elements);
    let input = input.get(..s.input_len).unwrap_or(&[]);
    let map = map.get(..s.map_len).unwrap_or(&[]);
    if s.overlong {
        s.fail(input, b"a param longer than the compiler takes");
        return;
    }
    if input.is_empty() {
        s.fail(b"binding_compiler", b"no `input`");
        return;
    }
    let mut room = if map.is_empty() {
        add_file(s, input, 0, FILE_MAP).is_some()
    } else {
        add_file(s, map, 0, FILE_MAP).is_some() && add_file(s, input, 0, FILE_PROFILE).is_some()
    };
    for path in elements
        .get(..s.elements_len)
        .unwrap_or(&[])
        .split(|c| *c == b',')
    {
        let path = path.trim_ascii();
        if !path.is_empty() {
            room &= add_file(s, path, 0, FILE_ELEMENTS).is_some();
        }
    }
    if !room {
        s.fail(input, b"more files than the compiler takes");
    }
}

/// Read one piece of the file in hand. `Ok(true)` once it is whole.
fn read(s: &mut State, sys: &SyscallTable) -> Result<bool, &'static [u8]> {
    let Some(file) = s.files.get_mut(s.reading) else {
        return Err(b"no file");
    };
    if s.handle < 0 {
        let mut path = [0u8; MAX_PATH + 1];
        path[..MAX_PATH].copy_from_slice(&file.path);
        // SAFETY: FS OPEN reads `path_len` bytes of `path`.
        let handle = unsafe {
            (sys.provider_call)(
                -1,
                fs::OPEN,
                path.as_mut_ptr(),
                file.path_len,
                ptr::null_mut(),
                0,
            )
        };
        if handle < 0 {
            return Err(b"cannot be opened");
        }
        s.handle = handle;
        file.cap = READ_CHUNK * 2;
        // SAFETY: a plain heap allocation, checked for null.
        file.buf = unsafe { (sys.heap_alloc)(file.cap as u32) };
        if file.buf.is_null() {
            return Err(b"does not fit the compiler's heap");
        }
    }
    if file.len + READ_CHUNK > file.cap {
        let cap = file.cap * 2;
        if cap > FILE_MAX {
            return Err(b"longer than a map can be");
        }
        // SAFETY: `buf` is this file's own block.
        let buf = unsafe { (sys.heap_realloc)(file.buf, cap as u32) };
        if buf.is_null() {
            return Err(b"does not fit the compiler's heap");
        }
        file.buf = buf;
        file.cap = cap;
    }
    // SAFETY: `READ_CHUNK` bytes past `len` lie inside the block, as made
    // sure above.
    let n = unsafe {
        (sys.provider_call)(
            s.handle,
            fs::READ,
            ptr::null_mut(),
            0,
            file.buf.add(file.len),
            READ_CHUNK,
        )
    };
    if n > 0 {
        file.len += n as usize;
        return Ok(false);
    }
    if n == abi::answer::RETRY {
        return Ok(false);
    }
    // SAFETY: closes the handle opened above.
    unsafe { (sys.provider_call)(s.handle, fs::CLOSE, ptr::null_mut(), 0, ptr::null_mut(), 0) };
    s.handle = -1;
    if n < 0 {
        return Err(b"cannot be read");
    }
    Ok(true)
}

/// The text of file `i`.
fn text(s: &State, i: usize) -> &'static [u8] {
    match s.files.get(i) {
        // SAFETY: a file's block is written only while it is read, and is
        // never freed.
        Some(f) if !f.buf.is_null() => unsafe { core::slice::from_raw_parts(f.buf, f.len) },
        _ => &[],
    }
}

fn step_read(s: &mut State, sys: &SyscallTable) {
    if s.file_count == 0 {
        start(s);
        if s.phase != PH_READ {
            return;
        }
        // SAFETY: a plain heap allocation, checked for null.
        s.nodes = unsafe {
            (sys.heap_alloc)((YAML_NODES * core::mem::size_of::<Node>()) as u32) as *mut Node
        };
        if s.nodes.is_null() {
            s.fail(
                b"binding_compiler",
                b"the working tables do not fit the heap",
            );
            return;
        }
        // SAFETY: a fresh block of `YAML_NODES` nodes, for which all zero is
        // the empty value.
        unsafe { ptr::write_bytes(s.nodes, 0, YAML_NODES) };
    }
    match read(s, sys) {
        Ok(false) => return,
        Ok(true) => {}
        Err(why) => {
            let (path, len) = s
                .files
                .get(s.reading)
                .map_or(([0; MAX_PATH], 0), |f| (f.path, f.path_len));
            s.fail(path.get(..len).unwrap_or(&[]), why);
            return;
        }
    }
    if !parse(s) {
        s.refuse();
        return;
    }
    s.reading += 1;
    if s.reading == s.file_count {
        s.phase = PH_COMPILE;
    }
}

/// Read the values of the file in hand, and add what it includes to the
/// files to read. `false` when it is refused, which is reported.
fn parse(s: &mut State) -> bool {
    let at = s.reading;
    let Some(file) = s.files.get(at).copied() else {
        return false;
    };
    if file.what == FILE_ELEMENTS {
        return true;
    }
    let body = text(s, at);
    let path = file.path.get(..file.path_len).unwrap_or(&[]);
    let mut nodes = Nodes {
        // SAFETY: the block of `YAML_NODES` nodes, read and written by one
        // `Nodes` at a time.
        rows: unsafe { core::slice::from_raw_parts_mut(s.nodes, YAML_NODES) },
        len: s.nodes_len,
    };
    let root = match yaml::parse(body, at as u8, &mut nodes) {
        Ok(root) => root,
        Err(fault) => {
            let mut diag = s.diag();
            diag.at(path, fault.at)
                .s(yaml::YAML_FAULTS.get(usize::from(fault.what)))
                .end();
            s.diag_len = diag.len;
            return false;
        }
    };
    s.nodes_len = nodes.len;
    if let Some(f) = s.files.get_mut(at) {
        f.root = root;
    }
    // `include:` is a path or a list of them, each the file it names, plus
    // one, in its node's `first`.
    let mut entry = nodes.get(root).first;
    while entry != 0 && nodes.get(entry).key.of(body) != b"include" {
        entry = nodes.get(entry).next;
    }
    if entry == 0 || file.what != FILE_MAP {
        return true;
    }
    let list = nodes.get(entry).kind == yaml::LIST;
    let mut item = if list { nodes.get(entry).first } else { entry };
    while item != 0 {
        let node = nodes.get(item);
        let mut joined = [0u8; MAX_PATH];
        let what: &[u8] = match (
            node.kind,
            join(path, node.text.of(body), &mut joined).filter(|n| *n > 0),
        ) {
            (yaml::SCALAR, Some(len)) => {
                let child = joined.get(..len).unwrap_or(&[]);
                if includes_itself(s, at, child) {
                    b"a map that includes itself"
                } else {
                    match add_file(s, child, at as u8 + 1, FILE_MAP) {
                        Some(i) => {
                            if let Some(n) = nodes.rows.get_mut(item as usize) {
                                n.first = i as u32 + 1;
                            }
                            b""
                        }
                        None => b"more files than the compiler takes",
                    }
                }
            }
            _ => b"`include` is a path, or a list of them",
        };
        if !what.is_empty() {
            report(s, path, node.at, what);
            return false;
        }
        item = if list { node.next } else { 0 };
    }
    true
}

/// Whether `path` is file `at`, or one that brought it in.
fn includes_itself(s: &State, at: usize, path: &[u8]) -> bool {
    let mut up = at + 1;
    // As many levels as there are files.
    for _ in 0..MAX_FILES {
        let Some(file) = up.checked_sub(1).and_then(|i| s.files.get(i)) else {
            return false;
        };
        if file.path.get(..file.path_len) == Some(path) {
            return true;
        }
        up = usize::from(file.parent);
    }
    true
}

fn report(s: &mut State, path: &[u8], at: At, what: &[u8]) {
    let mut diag = s.diag();
    diag.at(path, at).s(what).end();
    s.diag_len = diag.len;
}

/// Working rows on the heap, all zero, or `None` when they do not fit.
fn rows<T: Copy>(sys: &SyscallTable, n: usize) -> Option<&'static mut [T]> {
    // SAFETY: a fresh block of `n` rows of a `repr(C)` or integer type whose
    // zero is a value, held to the module's end.
    unsafe {
        let p = (sys.heap_alloc)((n * core::mem::size_of::<T>()) as u32) as *mut T;
        if p.is_null() {
            return None;
        }
        ptr::write_bytes(p, 0, n);
        Some(core::slice::from_raw_parts_mut(p, n))
    }
}

fn tables(sys: &SyscallTable) -> Option<Tables<'static>> {
    use compile::*;
    Some(Tables {
        controls: Table::new(rows(sys, MAX_CONTROLS)?),
        sets: Table::new(rows(sys, MAX_SETS)?),
        profiles: Table::new(rows(sys, MAX_PROFILES)?),
        screen: Table::new(rows(sys, MAX_SCREEN)?),
        items: Table::new(rows(sys, MAX_ITEMS)?),
        links: Table::new(rows(sys, MAX_LINKS)?),
        bindings: Table::new(rows(sys, MAX_BINDINGS)?),
        nodes: Table::new(rows(sys, MAX_NODES)?),
        curves: Table::new(rows(sys, MAX_CURVES)?),
        seat_rows: Table::new(rows(sys, MAX_SEAT_ROWS)?),
    })
}

fn step_compile(s: &mut State, sys: &SyscallTable) {
    let (Some(tables), Some(out)) = (tables(sys), rows::<u8>(sys, OUT_BYTES)) else {
        s.fail(
            b"binding_compiler",
            b"the working tables do not fit the heap",
        );
        return;
    };
    let files = s.files;
    let mut texts: [&[u8]; MAX_FILES] = [&[]; MAX_FILES];
    let mut paths: [&[u8]; MAX_FILES] = [&[]; MAX_FILES];
    let mut roots = [0u32; MAX_FILES];
    let mut lists = 0;
    for (i, file) in files.iter().enumerate().take(s.file_count) {
        texts[i] = text(s, i);
        paths[i] = file.path.get(..file.path_len).unwrap_or(&[]);
        roots[i] = file.root;
        lists += usize::from(file.what == FILE_ELEMENTS);
    }
    // The lists of elements follow the params' maps, and included maps
    // follow them: the compiler takes the lists as a range.
    let first_list = files
        .iter()
        .position(|f| f.what == FILE_ELEMENTS)
        .unwrap_or(0);
    let count = s.file_count;
    let nodes = Nodes {
        // SAFETY: the block of `YAML_NODES` nodes, read and written by one
        // `Nodes` at a time.
        rows: unsafe { core::slice::from_raw_parts_mut(s.nodes, YAML_NODES) },
        len: s.nodes_len,
    };
    let diag_len = s.diag_len;
    let mut c = Compiler::new(
        texts.get(..count).unwrap_or(&[]),
        paths.get(..count).unwrap_or(&[]),
        nodes,
        tables,
        Diag::new(&mut s.diag, diag_len),
    );
    let loaded = files.get(1).is_some_and(|f| f.what == FILE_PROFILE) && count > 1;
    c.merge(&roots, 0);
    let mut profile = None;
    if loaded {
        profile = c.profile_file(&roots, 1);
    }
    c.include_sets();
    if lists > 0 {
        c.elements(first_list..first_list + lists);
    }
    let len = if loaded {
        profile.and_then(|p| {
            c.bindings(Some(p));
            c.records(paths[1], p, out)
        })
    } else {
        c.bindings(None);
        c.image(paths[0], out)
    };
    let (errors, diag_len) = (c.diag.errors, c.diag.len);
    s.diag_len = diag_len;
    match len {
        Some(len) if errors == 0 => {
            s.out = out.as_mut_ptr();
            s.out_len = len;
            s.phase = PH_WRITE;
        }
        _ => s.refuse(),
    }
}

/// Write what is left of `buf`; true once all of it is out.
fn send(sys: &SyscallTable, chan: i32, buf: &[u8], sent: &mut usize) -> bool {
    while let Some(rest) = buf.get(*sent..).filter(|r| !r.is_empty()) {
        // SAFETY: writes from `rest`, at most its length.
        let w = unsafe { (sys.channel_write)(chan, rest.as_ptr(), rest.len().min(WRITE_CHUNK)) };
        if w <= 0 {
            return false;
        }
        *sent += w as usize;
    }
    true
}

/// `module_new`: read the params; the work starts at the first step.
///
/// # Safety
/// The kernel loader's contract: `state` is this module's zeroed block of
/// `state_size` bytes, `params` its `params_len` bytes.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_new")]
pub unsafe extern "C" fn module_new(
    _in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if syscalls.is_null() || state.is_null() || state_size < core::mem::size_of::<State>() {
        return abi::answer::INVALID;
    }
    ptr::write_bytes(state, 0, core::mem::size_of::<State>());
    let s = &mut *(state as *mut State);
    s.syscalls = syscalls as *const SyscallTable;
    s.output = out_chan;
    s.diagnostics = dev_channel_port(&*s.syscalls, 1, 1);
    s.exit = dev_channel_port(&*s.syscalls, 1, 2);
    s.handle = -1;
    if !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01 {
        params_def::parse_tlv(s, params, params_len);
    } else {
        params_def::set_defaults(s);
    }
    0
}

/// `module_step`.
///
/// # Safety
/// The kernel's contract: `state` is the block `module_new` set up.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_step")]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    if state.is_null() {
        return StepReturn::error(abi::answer::FAILED);
    }
    let s = &mut *(state as *mut State);
    let sys = &*s.syscalls;
    match s.phase {
        PH_READ => {
            step_read(s, sys);
            dev_wake_self(sys);
        }
        PH_COMPILE => {
            step_compile(s, sys);
            dev_wake_self(sys);
        }
        PH_WRITE => {
            let done = if s.code == 0 {
                let out = core::slice::from_raw_parts(s.out, s.out_len);
                s.output < 0 || send(sys, s.output, out, &mut s.sent)
            } else if s.diagnostics >= 0 {
                let diag = s.diag.get(..s.diag_len).unwrap_or(&[]);
                send(sys, s.diagnostics, diag, &mut s.sent)
            } else {
                dev_log(sys, 1, s.diag.as_ptr(), s.diag_len);
                true
            };
            if done {
                s.phase = PH_EXIT;
                dev_wake_self(sys);
            }
        }
        PH_EXIT => {
            let code = s.code.to_le_bytes();
            if s.exit < 0 || send(sys, s.exit, &code, &mut s.exit_sent) {
                s.phase = PH_DONE;
                return StepReturn::Done;
            }
        }
        _ => return StepReturn::Done,
    }
    StepReturn::Continue
}

const _: () = assert!(MAX_PROFILES <= b::LOADED_PROFILE as usize);

fluxor_rt::wasm_entry!();
