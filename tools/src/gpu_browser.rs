//! The browser's WebGPU provider in a real browser: the GPU conformance
//! script, and `draw_raster`'s `gpu` build drawing the `VideoDraw` vectors.
//!
//! `tests/host/gpu_conformance_browser/gpu_conformance.yaml` wires the
//! `gpu_conformance` fixture to the browser's WebGPU provider. This builds
//! that graph, serves its document root on a loopback port, loads it in a
//! headless Chromium whose WebGPU adapter is SwiftShader, and reads the one
//! verdict line the fixture logs to the console, with the line naming the
//! page's adapter. The native suite runs the same script on Mesa's
//! lavapipe; the `gpu-browser` ci phase requires both to pass the script's
//! oracle, which is the cross-provider image comparison the GPU contract
//! asks for: one image within the oracle's declared edge band. Their
//! digests, of the whole image, band included, are reported beside it.
//!
//! `tests/host/draw_raster_gpu_browser/` holds four graphs of the `gpu`
//! build, one whose frames the page's display takes on the GPU's side, one
//! whose frames are read back, one with a second client on the page's GPU,
//! which does wrong on purpose, and one whose picture lies over two others,
//! that client's among them, and the page that runs them (`driver.html`):
//! each vector shows the picture its file states, and the GPU drew every
//! frame of it (`draw_in_browser`). Over others, each of those lies where the
//! frame that is shown says, also while the holes move and the picture
//! changes size, on a page with no GPU, and as the GPU is taken away.
//!
//! What is served is plain files, `phone.html` among them: a page that runs
//! the last graph on a phone, from `target/scenarios/draw_raster_gpu/serve`
//! over HTTPS.
//!
//! A page is served the browser host files of the tree, whatever a kernel
//! build left beside the kernel (`place_host_files`).
//!
//! The browser is found, never fetched: `FLUXOR_WEBGPU_BROWSER` names one,
//! or the newest Playwright Chromium under `~/.cache/ms-playwright`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use fluxor_abi::contracts::video_draw::vector::Vector;
use serde_json::{json, Value};

use crate::store_publish::{WASM_HOST_FILES, WASM_HOST_SOURCE};

/// The conformance graph, from the project root.
pub const GRAPH: &str = "tests/host/gpu_conformance_browser/gpu_conformance.yaml";
/// The scenario that graph names: its document root is
/// `target/scenarios/<SCENARIO>/root`.
const SCENARIO: &str = "gpu_conformance";
/// What starts the fixture's verdict, inside a console line.
const VERDICT: &str = "[gpu_conformance] ";
/// What starts the browser provider's line naming its adapter.
const ADAPTER: &str = "[gpu] device ready";
/// How long the page has to log a verdict: the kernel boots, the adapter
/// opens, two shaders compile on a software device.
const DEADLINE: Duration = Duration::from_secs(90);
/// The flags that give headless Chromium a WebGPU adapter with no GPU:
/// SwiftShader's Vulkan, enabled outside a secure origin's usual checks. The
/// browser's own drawing is on the same Vulkan, as a canvas a page presents
/// on with WebGPU is shared between the two: with either elsewhere, the first
/// frame presented loses the device.
const BROWSER_FLAGS: &[&str] = &[
    "--headless=new",
    "--ozone-platform=headless",
    "--no-sandbox",
    "--no-first-run",
    "--disable-extensions",
    "--use-angle=swiftshader",
    "--enable-unsafe-swiftshader",
    "--enable-unsafe-webgpu",
    "--enable-features=Vulkan",
    "--use-vulkan=swiftshader",
    "--use-webgpu-adapter=swiftshader",
    "--enable-logging=stderr",
    "--v=0",
];

/// The graphs of `draw_raster`'s `gpu` build and the page that runs them,
/// from the project root.
const DRAW_DIR: &str = "tests/host/draw_raster_gpu_browser";
/// The graph whose document root the page runs in, and its scenario.
const DRAW_PRESENT: &str = "present";
const DRAW_SCENARIO: &str = "draw_raster_gpu";
/// The graph whose frames are read back.
const DRAW_READ_BACK: &str = "read_back";
/// The graph with a second client, `gpu_neighbour`.
const DRAW_TWO_CLIENTS: &str = "two_clients";
/// The graph whose picture lies over two others, one of them that client's.
const DRAW_LAYERED: &str = "layered";
/// Each graph and its scenario.
const DRAW_GRAPHS: &[(&str, &str)] = &[
    (DRAW_PRESENT, DRAW_SCENARIO),
    (DRAW_READ_BACK, "draw_raster_gpu_read_back"),
    (DRAW_TWO_CLIENTS, "draw_raster_gpu_two_clients"),
    (DRAW_LAYERED, "draw_raster_gpu_layered"),
];
/// The page, the script it puts ahead of the shell's own, and the page for a
/// phone.
const DRAW_PAGE: &str = "driver.html";
const DRAW_PROBE: &str = "probe.js";
const DRAW_PHONE: &str = "phone.html";
/// The vector whose layers move, which is in `DRAW_DIR`: `moving.vdv`, and
/// what each of its frames shows, `moving.json`.
const MOVING: &str = "moving";
/// What the other vectors drawn over layers show, from the project root and
/// beside the page.
const PLACED: (&str, &str) = ("tests/fixtures/video_draw_placed.json", "placed.json");
/// The vectors, from the project root.
const VECTORS: &[&str] = &[
    "tests/fixtures/video_draw",
    "tests/fixtures/video_draw_amendment_c",
];
/// What starts each line the page logs.
const DRAW_TAG: &str = "[draw_raster_gpu] ";
/// How long the page has for one run: it waits up to 30 s for each thing that
/// has to come, up to thirteen of them where two clients lose their GPU, and
/// says so itself when one does not.
const DRAW_DEADLINE: Duration = Duration::from_secs(420);

/// The vectors drawn a second time, read back: one of several frames, two
/// whose pictures come back in more than one record, one of each source the
/// shader reads (a colour, texels, marks), and one each of groups and clip
/// paths.
const READ_BACK: &[&str] = &[
    "frames",
    "alpha_ramp_border",
    "coverage_ramp_glyphs",
    "fill_rects",
    "pixmaps",
    "glyph_runs",
    "c_groups",
    "c_clip_paths",
];
/// The runs with the graph in a Worker, by graph and vector.
const IN_WORKER: &[(&str, &str)] = &[
    (DRAW_PRESENT, "glyph_runs"),
    (DRAW_PRESENT, "borders"),
    (DRAW_PRESENT, "c_groups"),
    (DRAW_READ_BACK, "pixmaps"),
];
/// The runs whose GPU is taken away once the picture shows.
const LOST: &[(&str, &str)] = &[
    (DRAW_PRESENT, "glyph_runs"),
    (DRAW_PRESENT, "c_groups"),
    (DRAW_READ_BACK, "glyph_runs"),
];

/// A run beside a second client.
struct Beside {
    vector: &'static str,
    /// What that client does wrong before the vector is sent, by its number
    /// in the manifest of `gpu_neighbour`; 0 for nothing.
    fault: u8,
    worker: bool,
    /// Both clients' GPU is taken away before the vector is sent.
    lose: bool,
}

/// The runs beside a second client: one for each fault, one for none, and one
/// that costs both their GPU.
const BESIDE: &[Beside] = &[
    beside("glyph_runs", 0, true, false),
    beside("c_groups", 1, false, false),
    beside("pixmaps", 2, false, false),
    beside("borders", 3, false, false),
    beside("c_clip_paths", 4, false, false),
    beside("glyph_runs", 0, false, true),
];

const fn beside(vector: &'static str, fault: u8, worker: bool, lose: bool) -> Beside {
    Beside {
        vector,
        fault,
        worker,
        lose,
    }
}

/// A run of the picture over two others.
struct Layered {
    /// A vector of `PLACED`, or `MOVING`.
    vector: &'static str,
    on: On,
    /// Both clients' GPU is taken away: once the picture shows, or while the
    /// layers move.
    lose: bool,
}

/// What a page runs the graph on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum On {
    Page,
    Worker,
    /// A page of a browser without WebGPU, where the processor draws.
    PageWithoutGpu,
}

/// The runs over two other pictures. The moving one changes size as it goes,
/// so each of its runs crosses that too: drawn by the GPU, by the processor,
/// and by the two in turn.
const LAYERED: &[Layered] = &[
    layered("surfaces", On::Page, false),
    layered("surfaces", On::Worker, false),
    layered("surfaces", On::Page, true),
    layered("shell", On::Page, false),
    layered("shell", On::Worker, false),
    layered("shell", On::Page, true),
    layered("shell", On::Worker, true),
    layered(MOVING, On::Page, false),
    layered(MOVING, On::Worker, false),
    layered(MOVING, On::PageWithoutGpu, false),
    layered(MOVING, On::Page, true),
    layered(MOVING, On::Worker, true),
];

const fn layered(vector: &'static str, on: On, lose: bool) -> Layered {
    Layered { vector, on, lose }
}

/// One run's verdict, as the fixture logged it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// The line after the fixture's tag.
    pub line: String,
    pub passed: bool,
    /// The image's SHA-256, hex.
    pub digest: String,
    /// The page's adapter, as its provider named it.
    pub adapter: String,
}

impl Verdict {
    /// The value of `key=` in the line.
    #[must_use]
    pub fn field(&self, key: &str) -> Option<&str> {
        self.line
            .split_whitespace()
            .find_map(|w| w.strip_prefix(key)?.strip_prefix('='))
    }
}

/// The verdict in one console line, if it holds one. The fixture's text
/// runs to the closing quote Chromium puts around a console message.
#[must_use]
pub fn verdict_in(line: &str) -> Option<Verdict> {
    let text = said_by(VERDICT, line)?;
    let digest = text
        .split_whitespace()
        .find_map(|w| w.strip_prefix("digest="))
        .unwrap_or_default()
        .to_string();
    Some(Verdict {
        passed: text.starts_with("PASS "),
        line: text.to_string(),
        digest,
        adapter: String::new(),
    })
}

/// The adapter a console line names, if it is the provider's ready line.
fn adapter_in(line: &str) -> Option<String> {
    let at = line.find(ADAPTER)?;
    let rest = line.get(at..)?;
    let text = rest.split('"').next().unwrap_or(rest);
    Some(
        text.split_once(": adapter ")
            .map_or("unnamed", |(_, a)| a)
            .trim()
            .to_string(),
    )
}

/// The browser to run: `FLUXOR_WEBGPU_BROWSER`, or the newest Playwright
/// Chromium.
#[must_use]
pub fn browser() -> Option<PathBuf> {
    if let Some(named) = std::env::var_os("FLUXOR_WEBGPU_BROWSER") {
        let named = PathBuf::from(named);
        return named.is_file().then_some(named);
    }
    let inside = crate::hosts::PLAYWRIGHT_CHROMIUM?;
    let cache = PathBuf::from(std::env::var_os("HOME")?).join(".cache/ms-playwright");
    let mut found: Vec<PathBuf> = std::fs::read_dir(cache)
        .ok()?
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("chromium-"))
        .map(|e| e.path().join(inside))
        .filter(|p| p.is_file())
        .collect();
    found.sort_by_key(|p| revision(p));
    found.pop()
}

/// A Playwright Chromium's revision, from `chromium-<n>`.
fn revision(chrome: &Path) -> u64 {
    chrome
        .ancestors()
        .filter_map(|d| d.file_name()?.to_str()?.strip_prefix("chromium-"))
        .find_map(|n| n.parse().ok())
        .unwrap_or(0)
}

/// Build the graph, serve it, load it in `browser` and answer the verdict.
/// `fluxor` makes a command that runs this CLI.
pub fn run_in_browser(
    project_root: &Path,
    browser: &Path,
    fluxor: &dyn Fn() -> Command,
    verbose: bool,
) -> Result<Verdict, String> {
    let serve = stage(project_root, fluxor, GRAPH, SCENARIO)?;
    bundle(project_root, fluxor, GRAPH, &serve.join("fluxor.wasm"))?;
    let mut adapter = None;
    follow(browser, &serve, "", DEADLINE, &mut |line| {
        if let Some(mut v) = verdict_in(line) {
            v.adapter = adapter.take().unwrap_or_default();
            return Heard::Last(v);
        }
        if let Some(a) = adapter_in(line) {
            if verbose {
                eprintln!("[ci] gpu-browser: adapter {a}");
            }
            adapter = Some(a);
        }
        Heard::Nothing
    })
}

/// What the page of `draw_in_browser` drew.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drawn {
    pub runs: usize,
    /// The vectors a page has not the bytes for, which were not run.
    pub left_out: Vec<String>,
}

/// Draw the vectors with `draw_raster`'s `gpu` build in `browser`: all of
/// them presented, some read back, some in a Worker, some through the loss of
/// the page's GPU, some beside a second client, and some over its picture. An
/// error names each run whose picture was not the vector's, of which the GPU
/// did not draw every frame, or whose layers were not in their holes.
pub fn draw_in_browser(
    project_root: &Path,
    browser: &Path,
    fluxor: &dyn Fn() -> Command,
    verbose: bool,
) -> Result<Drawn, String> {
    let graph = |name: &str| format!("{DRAW_DIR}/{name}.yaml");
    let serve = stage(project_root, fluxor, &graph(DRAW_PRESENT), DRAW_SCENARIO)?;
    for (name, scenario) in DRAW_GRAPHS {
        // Beside each bundle, what its page looks like: which displays it has.
        let root = document_root(project_root, fluxor, &graph(name), scenario)?;
        copy(
            &root.join("scenario.json"),
            &serve.join(format!("{name}.json")),
        )?;
        bundle(
            project_root,
            fluxor,
            &graph(name),
            &serve.join(bundle_of(name)),
        )?;
    }
    let files = [DRAW_PAGE, DRAW_PROBE, DRAW_PHONE].map(str::to_string);
    let moving = [format!("{MOVING}.vdv"), format!("{MOVING}.json")];
    for name in files.iter().chain(&moving) {
        copy(&project_root.join(DRAW_DIR).join(name), &serve.join(name))?;
    }
    let (placed, beside_the_page) = PLACED;
    copy(&project_root.join(placed), &serve.join(beside_the_page))?;
    let shell = serve.join("index.html");
    let page = std::fs::read_to_string(&shell).map_err(|e| format!("{}: {e}", shell.display()))?;
    let probed = page.replacen(
        "<head>",
        &format!("<head><script src=\"{DRAW_PROBE}\"></script>"),
        1,
    );
    if probed == page {
        return Err(format!("{}: no <head> for the probe", shell.display()));
    }
    std::fs::write(&shell, probed).map_err(|e| format!("{}: {e}", shell.display()))?;

    let Vectors { drawn, left_out } = vectors(project_root)?;
    let mut names = Vec::new();
    for (name, file) in drawn {
        copy(&file, &serve.join(format!("{name}.vdv")))?;
        names.push(name);
    }
    let list = runs_of(&names)?;
    let runs = list.len();
    let at = serve.join("runs.json");
    std::fs::write(&at, Value::Array(list).to_string())
        .map_err(|e| format!("{}: {e}", at.display()))?;

    let mut adapter = None;
    let (passed, line) = follow(browser, &serve, DRAW_PAGE, DRAW_DEADLINE, &mut |line| {
        adapter = adapter_in(line).or(adapter.take());
        let Some(said) = said_by(DRAW_TAG, line) else {
            return Heard::Nothing;
        };
        if let Some(passed) = passed(said) {
            return Heard::Last((passed, said.to_string()));
        }
        if verbose {
            eprintln!("[ci] gpu-browser: {said}");
        }
        Heard::More
    })?;
    if !passed {
        return Err(line.split("; ").collect::<Vec<_>>().join("\n    "));
    }
    let want = format!("PASS runs={runs} failed=0");
    if line != want {
        return Err(format!("the page says `{line}` and not `{want}`"));
    }
    let adapter = adapter.unwrap_or_default();
    if !is_swiftshader(&adapter) {
        return Err(format!(
            "the page's adapter is not SwiftShader but `{adapter}`"
        ));
    }
    Ok(Drawn { runs, left_out })
}

/// Whether an adapter is the one `BROWSER_FLAGS` ask for.
#[must_use]
pub fn is_swiftshader(adapter: &str) -> bool {
    adapter.to_ascii_lowercase().contains("swiftshader")
}

/// The file name of a graph's bundle beside the page.
fn bundle_of(graph: &str) -> String {
    format!("{graph}.wasm")
}

/// The vectors, by whether a page can be given them.
struct Vectors {
    /// Each one's name and file.
    drawn: Vec<(String, PathBuf)>,
    /// Those whose streams name byte strings by digest (RES_REF) for the
    /// consumer to hold: the graphs hold none.
    left_out: Vec<String>,
}

/// Every vector there is.
fn vectors(project_root: &Path) -> Result<Vectors, String> {
    let (mut drawn, mut left_out) = (Vec::new(), Vec::new());
    for dir in VECTORS {
        let dir = project_root.join(dir);
        let entries = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries {
            let file = entry.map_err(|e| e.to_string())?.path();
            if file.extension().is_none_or(|e| e != "vdv") {
                continue;
            }
            let bytes = std::fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let (Some(name), Some(vector)) = (
                file.file_stem().and_then(|n| n.to_str()),
                Vector::decode(&bytes),
            ) else {
                return Err(format!("{}: not a vector file", file.display()));
            };
            if vector.blobs == 0 {
                drawn.push((name.to_string(), file.clone()));
            } else {
                left_out.push(name.to_string());
            }
        }
    }
    drawn.sort();
    left_out.sort();
    Ok(Vectors { drawn, left_out })
}

/// The page's list of runs over the vectors `names`: all of them presented,
/// then `READ_BACK`, `IN_WORKER`, `LOST`, `BESIDE` and `LAYERED`. An error for
/// one of those that is no vector: a renamed file does not take its run away
/// unseen.
fn runs_of(names: &[String]) -> Result<Vec<Value>, String> {
    let run = |graph: &str, vector: &str, worker: bool, lose: bool| {
        json!({
            "vector": vector,
            "bundle": bundle_of(graph),
            "worker": worker,
            "lose": lose,
        })
    };
    let chosen = IN_WORKER.iter().chain(LOST).map(|(_, v)| v);
    let chosen = chosen.chain(BESIDE.iter().map(|b| &b.vector));
    let over = LAYERED.iter().map(|l| &l.vector);
    let chosen = chosen.chain(over.filter(|v| **v != MOVING));
    for vector in READ_BACK.iter().chain(chosen) {
        if !names.iter().any(|n| n == vector) {
            return Err(format!("no vector `{vector}` a page can draw"));
        }
    }
    let mut runs = Vec::new();
    runs.extend(names.iter().map(|v| run(DRAW_PRESENT, v, false, false)));
    runs.extend(
        READ_BACK
            .iter()
            .map(|v| run(DRAW_READ_BACK, v, false, false)),
    );
    runs.extend(
        IN_WORKER
            .iter()
            .map(|(graph, v)| run(graph, v, true, false)),
    );
    runs.extend(LOST.iter().map(|(graph, v)| run(graph, v, false, true)));
    runs.extend(BESIDE.iter().map(|b| {
        let mut run = run(DRAW_TWO_CLIENTS, b.vector, b.worker, b.lose);
        run["fault"] = b.fault.into();
        run
    }));
    runs.extend(LAYERED.iter().map(|l| {
        let mut run = run(DRAW_LAYERED, l.vector, l.on == On::Worker, l.lose);
        let kind = if l.vector == MOVING {
            "moving"
        } else {
            "still"
        };
        run["layered"] = kind.into();
        if l.on == On::PageWithoutGpu {
            run["gpu"] = "none".into();
        }
        run
    }));
    Ok(runs)
}

/// What a console line says after `tag`, up to the closing quote Chromium
/// puts around a console message.
fn said_by<'a>(tag: &str, line: &'a str) -> Option<&'a str> {
    let rest = line.get(line.find(tag)? + tag.len()..)?;
    Some(rest.split('"').next().unwrap_or(rest).trim())
}

/// The verdict of what the page said, if that is one.
fn passed(said: &str) -> Option<bool> {
    if said.starts_with("PASS ") {
        Some(true)
    } else if said.starts_with("FAIL ") {
        Some(false)
    } else {
        None
    }
}

/// Copy a file, saying which one could not be.
fn copy(from: &Path, to: &Path) -> Result<(), String> {
    std::fs::copy(from, to)
        .map(|_| ())
        .map_err(|e| format!("{}: {e}", from.display()))
}

/// Write the document root of `graph`, whose scenario is `scenario`, and copy
/// it to a directory of its own, `target/scenarios/<scenario>/serve`, which
/// is answered. The bundles go beside it (`bundle`).
pub(crate) fn stage(
    project_root: &Path,
    fluxor: &dyn Fn() -> Command,
    graph: &str,
    scenario: &str,
) -> Result<PathBuf, String> {
    let serve = scenario_dir(project_root, scenario).join("serve");
    if serve.exists() {
        std::fs::remove_dir_all(&serve).map_err(|e| format!("{}: {e}", serve.display()))?;
    }
    std::fs::create_dir_all(&serve).map_err(|e| format!("{}: {e}", serve.display()))?;
    place_host_files(project_root)?;
    // Its bundle links point into the shared target tree, so the regular files
    // alone are copied.
    let root = document_root(project_root, fluxor, graph, scenario)?;
    for entry in std::fs::read_dir(&root).map_err(|e| format!("{}: {e}", root.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        if entry.file_type().map_err(|e| e.to_string())?.is_file() {
            copy(&entry.path(), &serve.join(entry.file_name()))?;
        }
    }
    Ok(serve)
}

/// What a run of the scenario `scenario` keeps under `target/`.
fn scenario_dir(project_root: &Path, scenario: &str) -> PathBuf {
    project_root.join("target/scenarios").join(scenario)
}

/// Write the document root of `graph`, whose scenario is `scenario`: a side
/// effect of synthesising it. Answers where that is.
fn document_root(
    project_root: &Path,
    fluxor: &dyn Fn() -> Command,
    graph: &str,
    scenario: &str,
) -> Result<PathBuf, String> {
    cli(fluxor, project_root, &["run", "--print-synthesised", graph])?;
    Ok(scenario_dir(project_root, scenario).join("root"))
}

/// Build `graph` into the bundle `out`.
pub(crate) fn bundle(
    project_root: &Path,
    fluxor: &dyn Fn() -> Command,
    graph: &str,
    out: &Path,
) -> Result<(), String> {
    cli(
        fluxor,
        project_root,
        &["build", graph, "-o", &out.to_string_lossy()],
    )
}

/// Put the tree's browser host files beside its wasm kernel, where a document
/// root takes them from. A kernel build puts them there too, but they are no
/// part of what cargo builds: one edited since is served as it was then.
fn place_host_files(project_root: &Path) -> Result<(), String> {
    let source = project_root.join(WASM_HOST_SOURCE);
    if !source.is_dir() {
        // A tree on a pinned kernel, whose files `fluxor sync` installed.
        return Ok(());
    }
    let beside = project_root.join("target/wasm32-unknown-unknown/release");
    std::fs::create_dir_all(&beside).map_err(|e| format!("{}: {e}", beside.display()))?;
    for name in WASM_HOST_FILES {
        copy(&source.join(name), &beside.join(name))?;
    }
    Ok(())
}

/// What a page's console line means to who follows it.
enum Heard<T> {
    /// Nothing: the page has no more time for it.
    Nothing,
    /// The page is getting on, and has its time again.
    More,
    /// The page is done.
    Last(T),
}

/// Serve the directory `serve`, load its `page` in `browser` and give `hear`
/// each line of the browser's log until it has heard the last. An error when
/// the page has nothing to say for `patience`, or the browser exits.
fn follow<T>(
    browser: &Path,
    serve: &Path,
    page: &str,
    patience: Duration,
    hear: &mut dyn FnMut(&str) -> Heard<T>,
) -> Result<T, String> {
    let server = Server::start(serve)?;
    let url = format!("http://127.0.0.1:{}/{page}", server.port);
    let profile = serve.join("profile");
    let mut command = Command::new(browser);
    // Its own process group, so its GPU, renderer and zygote processes go
    // with it.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    let mut child = command
        .args(BROWSER_FLAGS)
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg(&url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{}: {e}", browser.display()))?;
    let Some(stderr) = child.stderr.take() else {
        stop(&mut child);
        return Err("the browser's stderr".to_string());
    };
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });

    let mut deadline = Instant::now() + patience;
    let mut tail: Vec<String> = Vec::new();
    let found = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(line) => {
                match hear(&line) {
                    Heard::Last(found) => break Ok(found),
                    Heard::More => deadline = Instant::now() + patience,
                    Heard::Nothing => {}
                }
                if line.contains("CONSOLE") || line.contains("ERROR") {
                    tail.push(line);
                    if tail.len() > 12 {
                        tail.remove(0);
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                break Err(format!("no verdict within {}s", patience.as_secs()));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                break Err("the browser exited before the page logged a verdict".to_string());
            }
        }
    };
    stop(&mut child);
    drop(server);
    found.map_err(|why| format!("{why}; the page's last lines:\n    {}", tail.join("\n    ")))
}

/// End the browser and every process of its group.
pub(crate) fn stop(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{}", child.id())])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Run this CLI in the project root, failing with its stderr's tail.
pub(crate) fn cli(fluxor: &dyn Fn() -> Command, root: &Path, args: &[&str]) -> Result<(), String> {
    let out = fluxor()
        .args(args)
        .current_dir(root)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("fluxor {}: {e}", args.join(" ")))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let tail: Vec<&str> = stderr.lines().rev().take(8).collect();
    Err(format!(
        "fluxor {} failed:\n    {}",
        args.join(" "),
        tail.into_iter().rev().collect::<Vec<_>>().join("\n    ")
    ))
}

/// The digest the native suite prints for the script's image, run on the
/// adapter `VK_DRIVER_FILES` names; an error when the script does not pass
/// there.
pub fn native_digest(gpu_host: &Path, triple: &str, icd: &Path) -> Result<String, String> {
    let out = Command::new("timeout")
        .arg("600")
        .arg("cargo")
        .args([
            "test",
            "--release",
            "--target",
            triple,
            "--test",
            "native",
            "the_conformance_script",
            "--",
            "--nocapture",
        ])
        .current_dir(gpu_host)
        .env("VK_DRIVER_FILES", icd)
        .env("FLUXOR_GPU_ADAPTER", "llvmpipe")
        .output()
        .map_err(|e| format!("cargo: {e}"))?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        let tail: Vec<&str> = stderr.lines().rev().take(12).collect();
        return Err(format!(
            "the native conformance script failed:\n    {}",
            tail.into_iter().rev().collect::<Vec<_>>().join("\n    ")
        ));
    }
    stderr
        .lines()
        .find_map(|l| l.trim().strip_prefix("digest "))
        .map(str::to_string)
        .ok_or_else(|| "the native conformance script printed no digest".to_string())
}

/// A static file server on a loopback port, for one directory, until it is
/// dropped.
pub(crate) struct Server {
    pub(crate) port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    pub(crate) fn start(dir: &Path) -> Result<Server, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind: {e}"))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("listener: {e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let dir = dir.to_path_buf();
        let thread = std::thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let dir = dir.clone();
                        std::thread::spawn(move || serve_one(stream, &dir));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        Ok(Server {
            port,
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Answer one request: a file directly under `dir`, or 404.
fn serve_one(mut stream: TcpStream, dir: &Path) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 16 * 1024 {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return,
        }
    }
    let head = String::from_utf8_lossy(&head);
    let path = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/");
    let name = path
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_start_matches('/');
    let name = if name.is_empty() { "index.html" } else { name };
    let file = (!name.contains('/') && !name.contains(".."))
        .then(|| std::fs::read(dir.join(name)).ok())
        .flatten();
    let reply = match file {
        Some(body) => {
            let kind = match Path::new(name).extension().and_then(|e| e.to_str()) {
                Some("html") => "text/html; charset=utf-8",
                Some("js") => "application/javascript",
                Some("json") => "application/json",
                Some("wasm") => "application/wasm",
                _ => "application/octet-stream",
            };
            let mut r = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            r.extend_from_slice(&body);
            r
        }
        None => {
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
        }
    };
    let _ = stream.write_all(&reply);
}

#[cfg(test)]
mod tests {
    use super::*;
    use fluxor_abi::contracts::video_draw::{parse, Parse, Record};

    #[test]
    fn a_console_line_yields_the_fixtures_verdict() {
        let line = r#"[1:1:1209/162210.111805:INFO:CONSOLE:2336] "[info] [gpu_conformance] PASS mismatches=0 features=a01ffda7 indexed=1 first_instance=1 mixed=same uploaded=16 read_back=32768 digest=0564cf2e", source: http://127.0.0.1:9879/host_shims.js (2336)"#;
        let v = verdict_in(line).expect("a verdict");
        assert!(v.passed);
        assert_eq!(v.digest, "0564cf2e");
        assert_eq!(v.field("indexed"), Some("1"));
        assert_eq!(v.field("mismatches"), Some("0"));
        assert_eq!(v.field("index"), None);
        assert!(v.line.ends_with("digest=0564cf2e"));

        let fail = r#"INFO:CONSOLE:1] "[info] [gpu_conformance] FAIL step=13 reason=8 mismatches=4294967295 digest=00", source: x"#;
        let v = verdict_in(fail).expect("a verdict");
        assert!(!v.passed);

        assert_eq!(
            verdict_in(r#"INFO:CONSOLE:1] "[info] [gpu] device ready""#),
            None
        );
    }

    #[test]
    fn the_ready_line_names_the_adapter() {
        let line = r#"INFO:CONSOLE:4580] "[gpu] device ready (shared by every GPU surface on the page): adapter google / swiftshader (fallback)", source: x"#;
        assert_eq!(
            adapter_in(line).as_deref(),
            Some("google / swiftshader (fallback)")
        );
        let old =
            r#"INFO:CONSOLE:1] "[gpu] device ready (shared by every GPU surface on the page)""#;
        assert_eq!(adapter_in(old).as_deref(), Some("unnamed"));
        assert_eq!(adapter_in("nothing"), None);
    }

    #[test]
    fn the_page_says_each_run_and_then_the_verdict() {
        let line = r#"[1:1:1231/122807.7:INFO:CONSOLE:99] "[draw_raster_gpu] drew clips (present.wasm)", source: http://127.0.0.1:9/driver.html (99)"#;
        let said = said_by(DRAW_TAG, line).expect("the page's line");
        assert_eq!(said, "drew clips (present.wasm)");
        assert_eq!(passed(said), None);
        assert_eq!(passed("PASS runs=53 failed=0"), Some(true));
        assert_eq!(
            passed("FAIL runs=53 failed=1 clips (present.wasm): no picture"),
            Some(false)
        );
        assert_eq!(
            said_by(DRAW_TAG, r#"INFO:CONSOLE:1] "[draw_raster] the GPU draws""#),
            None
        );
        assert!(is_swiftshader("google / swiftshader (fallback)"));
        assert!(!is_swiftshader(""));
    }

    #[test]
    fn every_vector_a_page_can_be_given_is_presented() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let Vectors { drawn, left_out } = vectors(&root).expect("the vectors");
        let names: Vec<String> = drawn.into_iter().map(|(name, _)| name).collect();
        assert!(names.len() > left_out.len() && !left_out.is_empty());
        let runs = runs_of(&names).expect("every chosen vector is there");
        let count = |bundle: &str, key: &str| {
            let of = |r: &&Value| r["bundle"] == bundle && (key.is_empty() || r[key] == true);
            runs.iter().filter(of).count()
        };
        let in_worker = |graph: &str| IN_WORKER.iter().filter(|(g, _)| *g == graph).count();
        let lost = |graph: &str| LOST.iter().filter(|(g, _)| *g == graph).count();
        for (graph, plain) in [
            (DRAW_PRESENT, names.len()),
            (DRAW_READ_BACK, READ_BACK.len()),
        ] {
            let bundle = bundle_of(graph);
            assert_eq!(count(&bundle, "worker"), in_worker(graph));
            assert_eq!(count(&bundle, "lose"), lost(graph));
            assert_eq!(count(&bundle, ""), plain + in_worker(graph) + lost(graph));
        }
        assert!(runs_of(&names[1..2]).is_err());
    }

    #[test]
    fn each_graph_is_of_the_gpu_build_and_has_the_scenario_named_for_it() {
        for (graph, scenario) in DRAW_GRAPHS {
            let text = graph_text(graph);
            assert!(text.contains("variant: gpu\n") && text.contains("target: wasm\n"));
            assert!(text.contains(&format!("name: {scenario}\n")), "{graph}");
        }
    }

    /// Every fault has its run, and so have none and a lost GPU; the graph
    /// gives each client a part of the memory.
    #[test]
    fn a_second_client_does_each_wrong_once() {
        let names: Vec<String> = READ_BACK
            .iter()
            .copied()
            .chain(IN_WORKER.iter().chain(LOST).map(|(_, v)| *v))
            .chain(BESIDE.iter().map(|b| b.vector))
            .chain(LAYERED.iter().map(|l| l.vector))
            .map(str::to_string)
            .collect();
        let runs = runs_of(&names).expect("every chosen vector is there");
        let two = bundle_of(DRAW_TWO_CLIENTS);
        let (two, one): (Vec<&Value>, Vec<&Value>) = runs.iter().partition(|r| r["bundle"] == two);
        assert!(one.iter().all(|r| r.get("fault").is_none()));
        let faults = |lose: bool| {
            let of = two.iter().filter(|r| r["lose"] == lose);
            let mut faults: Vec<u64> = of.filter_map(|r| r["fault"].as_u64()).collect();
            faults.sort_unstable();
            faults
        };
        assert_eq!(faults(false), [0, 1, 2, 3, 4]);
        assert_eq!(faults(true), [0]);
        let in_worker: Vec<_> = two.iter().filter(|r| r["worker"] == true).collect();
        assert!(in_worker.len() == 1 && in_worker[0]["lose"] == false);

        let text = graph_text(DRAW_TWO_CLIENTS);
        assert_eq!(text.matches("type: wasm_browser_compute\n").count(), 2);
        assert_eq!(text.matches("type: gpu_neighbour\n").count(), 1);
        assert!(text.contains("resident_mb: 96\n") && text.contains("resident_mb: 32\n"));
    }

    /// What `run` is of the picture over two others: its vector, and whether
    /// it is in a Worker, loses its GPU and has one.
    fn over(run: &Value) -> (&str, bool, bool, bool) {
        let is = |key: &str| run[key] == true;
        let vector = run["vector"].as_str().expect("a vector");
        (vector, is("worker"), is("lose"), run["gpu"] != "none")
    }

    /// Each vector whose layers a file states is held on the page, in a Worker
    /// and through the loss of the GPU, and the moving one on every path a
    /// frame and its layers take to the page.
    #[test]
    fn a_picture_over_two_others_is_held_on_each_path() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let text = std::fs::read_to_string(root.join(PLACED.0)).expect("the placed file");
        let placed: serde_json::Map<String, Value> = serde_json::from_str(&text).expect("json");
        let names: Vec<String> = vectors(&root)
            .expect("the vectors")
            .drawn
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        let runs = runs_of(&names).expect("every chosen vector is there");
        let bundle = bundle_of(DRAW_LAYERED);
        let (layered, others): (Vec<&Value>, Vec<&Value>) =
            runs.iter().partition(|r| r["bundle"] == bundle);
        assert!(others.iter().all(|r| r.get("layered").is_none()));
        let of = |kind: &str| -> Vec<_> {
            let of = layered.iter().filter(|r| r["layered"] == kind);
            of.map(|r| over(r)).collect()
        };
        let (still, moving) = (of("still"), of("moving"));
        assert_eq!(still.len() + moving.len(), layered.len());
        assert!(still
            .iter()
            .all(|(vector, ..)| placed.contains_key(*vector)));
        for vector in placed.keys() {
            for (worker, lose) in [(false, false), (true, false), (false, true)] {
                let run = (vector.as_str(), worker, lose, true);
                assert!(still.contains(&run), "{run:?}");
            }
        }
        for run in [
            (MOVING, false, false, true),
            (MOVING, true, false, true),
            (MOVING, false, false, false),
            (MOVING, false, true, true),
            (MOVING, true, true, true),
        ] {
            assert!(moving.contains(&run), "{run:?}");
        }
    }

    /// The interface has a hole for each input, the scene in one of them comes
    /// from a client with a provider of its own, and the layers of the
    /// processor's frames go to the display that shows those.
    #[test]
    fn the_layered_graph_has_a_display_for_each_input() {
        let text = graph_text(DRAW_LAYERED);
        assert!(text.contains("placed: 1\n") && text.contains("surfaces: 2\n"));
        assert_eq!(text.matches("surface_input: ").count(), 2);
        assert!(text.contains("surface_input: 0\n") && text.contains("surface_input: 1\n"));
        assert_eq!(text.matches("type: wasm_browser_compute\n").count(), 2);
        assert_eq!(text.matches("type: gpu_neighbour\n").count(), 1);
        assert!(text.contains("from: raster.placement\n    to: canvas.placement\n"));
    }

    /// `moving.vdv` is one picture at two sizes, and `moving.json` has a row
    /// for each of its frames.
    #[test]
    fn the_moving_vector_changes_size_and_has_a_row_a_frame() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join(DRAW_DIR);
        let file = std::fs::read(dir.join(format!("{MOVING}.vdv"))).expect("the vector");
        let vector = Vector::decode(&file).expect("a vector file");
        assert_eq!((vector.surfaces, vector.blobs), (2, 0));
        let (mut at, mut sizes, mut frames) = (0, Vec::new(), 0);
        while let Some(rest) = vector.stream.get(at..).filter(|r| !r.is_empty()) {
            let Parse::Record { record, consumed } = parse(rest, usize::MAX) else {
                panic!("no record at {at}");
            };
            match record {
                Record::Stream(open) => sizes.push((open.width, open.height)),
                Record::Commit { .. } => frames += 1,
                _ => {}
            }
            at += consumed;
        }
        assert!(sizes.len() == 2 && sizes[0] != sizes[1], "{sizes:?}");
        let rows = std::fs::read_to_string(dir.join(format!("{MOVING}.json"))).expect("its rows");
        let rows: Vec<Value> = serde_json::from_str(&rows).expect("json");
        assert_eq!(rows.len(), frames);
        assert!(rows
            .iter()
            .all(|r| r["rgba8"].is_string() && r["placement"].is_string()));
    }

    fn graph_text(graph: &str) -> String {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join(DRAW_DIR);
        std::fs::read_to_string(dir.join(format!("{graph}.yaml"))).expect("the graph")
    }

    /// The runs of the `gpu-browser` phase that draw the vectors, alone: with
    /// the modules as built, and the `fluxor` that `FLUXOR_BIN` names.
    #[test]
    #[ignore = "launches Chromium: FLUXOR_BIN=<fluxor> cargo test --lib -- --ignored --nocapture pages_gpu"]
    fn the_pages_gpu_draws_every_vector() {
        let Some(browser) = browser() else {
            eprintln!("no Chromium: not run");
            return;
        };
        let fluxor = std::env::var_os("FLUXOR_BIN").expect("FLUXOR_BIN names a fluxor");
        let root = std::fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join(".."))
            .expect("the project root");
        let drawn = draw_in_browser(&root, &browser, &|| Command::new(&fluxor), true)
            .unwrap_or_else(|why| panic!("{why}"));
        eprintln!("{} runs; left out: {:?}", drawn.runs, drawn.left_out);
    }

    #[test]
    fn the_newest_playwright_chromium_is_the_one_run() {
        assert_eq!(revision(Path::new("/c/chromium-1223/chrome/chrome")), 1223);
        assert_eq!(revision(Path::new("/c/chromium_headless_shell-9/x")), 0);
    }
}
