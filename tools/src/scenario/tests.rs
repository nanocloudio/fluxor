// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// Create a temp scenario tree, a project of its own so the work dir
    /// lands inside it:
    ///   <tmp>/fluxor.toml, <tmp>/.fluxor
    ///   <tmp>/scenario.yaml
    ///   <tmp>/viewer/graph.yaml        target: wasm
    ///   <tmp>/viewer/viewer.html
    ///   <tmp>/assets/                  (an empty dir)
    /// Returns `(TempDir, scenario_path)` — the caller must hold the
    /// `TempDir` for the lifetime of the test so the on-disk tree is
    /// cleaned up automatically when the test ends.
    /// The tree's browser host files, installed in `dir` where `fluxor sync`
    /// installs the pinned copies: beside the wasm kernel.
    fn install_host_files(dir: &Path) {
        let tree = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join(fluxor_tools::store_publish::WASM_HOST_SOURCE);
        let release = dir.join("target/wasm32-unknown-unknown/release");
        fs::create_dir_all(&release).unwrap();
        for file in fluxor_tools::store_publish::WASM_HOST_FILES {
            fs::copy(tree.join(file), release.join(file)).unwrap();
        }
    }

    fn make_temp_tree(name: &str, scenario_yaml: &str) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::Builder::new()
            .prefix(&format!("fluxor_scenario_test_{name}_"))
            .tempdir()
            .expect("temp dir");
        let dir = tmp.path();
        fs::write(
            dir.join("fluxor.toml"),
            "[project]\nname = \"scn\"\nversion = \"0\"\n",
        )
        .unwrap();
        fs::write(dir.join(".fluxor"), b"").unwrap();
        install_host_files(dir);
        fs::create_dir_all(dir.join("viewer")).unwrap();
        fs::create_dir_all(dir.join("assets")).unwrap();
        let graph = dir.join("viewer/graph.yaml");
        write!(
            fs::File::create(&graph).unwrap(),
            "target: wasm\nmodules: []\nwiring: []\n"
        )
        .unwrap();
        write!(
            fs::File::create(dir.join("viewer/viewer.html")).unwrap(),
            "<html></html>"
        )
        .unwrap();
        let scenario = dir.join("scenario.yaml");
        write!(fs::File::create(&scenario).unwrap(), "{scenario_yaml}").unwrap();
        (tmp, scenario)
    }

    #[test]
    fn minimal_wasm_scenario_round_trips() {
        let (_tmp, path) = make_temp_tree(
            "round_trip",
            "\
kind: scenario
name: viewer
components:
  viewer:
    graph: viewer/graph.yaml
    host_page: viewer/viewer.html
host:
  port: 9876
bindings:
  - serve: viewer
  - list: assets
    formats: [.png, .jpg]
",
        );
        let s = parse(&path).unwrap();
        assert_eq!(s.kind, "scenario");
        assert_eq!(s.name, "viewer");
        assert_eq!(s.components.len(), 1);
        assert_eq!(s.bindings.len(), 2);
        validate(&s, &path).unwrap();
    }

    #[test]
    fn wasm_without_origin_is_rejected() {
        let (_tmp, path) = make_temp_tree(
            "no_origin",
            "\
kind: scenario
name: viewer
components:
  viewer:
    graph: viewer/graph.yaml
    host_page: viewer/viewer.html
bindings:
  - serve: viewer
",
        );
        let s = parse(&path).unwrap();
        let err = validate(&s, &path).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("`host:`") || msg.contains("origin"),
            "expected host-missing error, got: {msg}"
        );
    }

    /// A sequential scenario runs each component to completion in turn, so
    /// it takes no host — which also rules out bindings and wasm — and a
    /// wasm component takes no `duration:` (it is served, not spawned).
    #[test]
    fn sequential_takes_no_host_and_wasm_takes_no_duration() {
        let (_tmp, path) = make_temp_tree(
            "seq_host",
            "\
kind: scenario
name: viewer
sequential: true
components:
  viewer:
    graph: viewer/graph.yaml
host:
  port: 9876
bindings:
  - serve: viewer
",
        );
        let e = validate(&parse(&path).unwrap(), &path)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("a sequential scenario takes no `host:` block"),
            "{e}"
        );

        let (_tmp, path) = make_temp_tree(
            "seq_wasm",
            "kind: scenario\nname: viewer\nsequential: true\ncomponents:\n  viewer:\n    \
             graph: viewer/graph.yaml\n",
        );
        let e = validate(&parse(&path).unwrap(), &path)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("a sequential scenario takes no `host:` block"),
            "{e}"
        );

        let (_tmp, path) = make_temp_tree(
            "wasm_duration",
            "\
kind: scenario
name: viewer
components:
  viewer:
    graph: viewer/graph.yaml
    duration: 30
host:
  port: 9876
",
        );
        let e = validate(&parse(&path).unwrap(), &path)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("declares `duration:`, but it targets wasm"),
            "{e}"
        );
    }

    #[test]
    fn runtime_override_wasm_is_rejected() {
        let (_tmp, path) = make_temp_tree(
            "override_wasm",
            "\
kind: scenario
name: viewer
components:
  viewer:
    graph: viewer/graph.yaml
    runtime_override: wasm
    host_page: viewer/viewer.html
host:
  port: 9876
bindings:
  - serve: viewer
",
        );
        let s = parse(&path).unwrap();
        let err = validate(&s, &path).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("runtime_override") && msg.contains("wasm"),
            "expected runtime_override: wasm rejection, got: {msg}"
        );
    }

    #[test]
    fn missing_kind_is_rejected_with_helpful_message() {
        let _tmp = tempfile::Builder::new()
            .prefix("fluxor_scenario_test_mk_")
            .tempdir()
            .unwrap();
        let dir = _tmp.path();
        let path = dir.join("not_a_scenario.yaml");
        write!(
            fs::File::create(&path).unwrap(),
            "{}",
            crate::test_host::sub("target: $HOST\nmodules: []\n")
        )
        .unwrap();
        let err = parse(&path).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("graph YAML") || msg.contains("kind"),
            "expected helpful kind: error, got: {msg}"
        );
    }

    #[test]
    fn missing_graph_file_is_rejected() {
        let _tmp = tempfile::Builder::new()
            .prefix("fluxor_scenario_test_nograph_")
            .tempdir()
            .unwrap();
        let dir = _tmp.path();
        let path = dir.join("scenario.yaml");
        write!(
            fs::File::create(&path).unwrap(),
            "\
kind: scenario
name: x
components:
  viewer:
    graph: missing/graph.yaml
host:
  port: 9876
"
        )
        .unwrap();
        let s = parse(&path).unwrap();
        let err = validate(&s, &path).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("does not exist") && msg.contains("missing"),
            "expected missing-graph error, got: {msg}"
        );
    }

    #[test]
    fn print_synthesised_includes_the_bound_file_server() {
        let _g = cwd_lock();
        let (tmp, path) = make_temp_tree(
            "synth",
            "\
kind: scenario
name: viewer
components:
  viewer:
    graph: viewer/graph.yaml
    host_page: viewer/viewer.html
host:
  port: 9876
bindings:
  - serve: viewer
  - list: assets
    formats: [.png, .jpg]
",
        );
        let s = parse(&path).unwrap();
        let yaml = render_synthesised_host(&s, &path).unwrap().unwrap();
        assert!(
            yaml.contains(&crate::test_host::sub("target: $HOST")),
            "{yaml}"
        );
        assert!(yaml.contains("stack: '@file_server'"), "{yaml}");
        assert!(yaml.contains("port: 9876"), "{yaml}");
        let root = tmp
            .path()
            .canonicalize()
            .unwrap()
            .join("target/scenarios/viewer/root");
        assert!(
            yaml.contains(&format!("root: {}", root.display())),
            "{yaml}"
        );
        // No module, route or listing handler of any provider's.
        for absent in ["http", "routes", "fs_list", "fs_path", "modules"] {
            assert!(!yaml.contains(absent), "`{absent}` in {yaml}");
        }
    }

    #[test]
    fn render_synthesised_returns_none_without_host() {
        let _tmp = tempfile::Builder::new()
            .prefix("fluxor_scenario_test_nosynth_")
            .tempdir()
            .unwrap();
        let dir = _tmp.path();
        fs::create_dir_all(dir.join("decoder")).unwrap();
        write!(
            fs::File::create(dir.join("decoder/graph.yaml")).unwrap(),
            "{}",
            crate::test_host::sub("target: $HOST\nmodules: []\nwiring: []\n")
        )
        .unwrap();
        let path = dir.join("scenario.yaml");
        write!(
            fs::File::create(&path).unwrap(),
            "\
kind: scenario
name: headless
components:
  decoder:
    graph: decoder/graph.yaml
    port: 8080
"
        )
        .unwrap();
        let s = parse(&path).unwrap();
        validate(&s, &path).unwrap();
        assert_eq!(s.components["decoder"].port, Some(8080));
        assert!(render_synthesised_host(&s, &path).unwrap().is_none());
    }

    #[test]
    fn a_binding_takes_no_on_key() {
        let (_tmp, path) = make_temp_tree(
            "on_gone",
            "\
kind: scenario
name: viewer
components:
  viewer:
    graph: viewer/graph.yaml
host:
  port: 9876
bindings:
  - serve: viewer
    on: decoder.http
",
        );
        assert!(parse(&path).is_err());
    }

    #[test]
    fn list_scenarios_finds_and_filters() {
        let _tmp = tempfile::Builder::new()
            .prefix("fluxor_scenario_test_list_")
            .tempdir()
            .unwrap();
        let dir = _tmp.path();
        // A real scenario.
        write!(
            fs::File::create(dir.join("foo.scenario.yaml")).unwrap(),
            "kind: scenario\nname: foo\ncomponents:\n  x:\n    graph: x.yaml\nhost:\n  port: 80\n"
        )
        .unwrap();
        // Another, with .yml extension.
        write!(
            fs::File::create(dir.join("bar.scenario.yml")).unwrap(),
            "kind: scenario\nname: bar\ncomponents:\n  x:\n    graph: x.yaml\nhost:\n  port: 80\n"
        )
        .unwrap();
        // A plain YAML — should NOT show up.
        writeln!(
            fs::File::create(dir.join("not_a_scenario.yaml")).unwrap(),
            "{}",
            crate::test_host::sub("target: $HOST")
        )
        .unwrap();
        // A graph YAML carrying an inline `scenario:` block — listed
        // under the inline block's name.
        write!(
            fs::File::create(dir.join("inline.yaml")).unwrap(),
            "{}", crate::test_host::sub("target: $HOST\nscenario:\n  name: inline_baz\n  host:\n    port: 80\n  bindings:\n    - serve: main\n")
        )
        .unwrap();
        // A scenario with a parse error — still listed.
        write!(
            fs::File::create(dir.join("broken.scenario.yaml")).unwrap(),
            "kind: scenario\nname: [["
        )
        .unwrap();
        let mut out = list_scenarios(dir).unwrap();
        out.sort();
        let names: Vec<&str> = out.iter().map(|(_, n)| n.as_str()).collect();
        assert!(names.contains(&"foo"));
        assert!(names.contains(&"bar"));
        assert!(names.contains(&"inline_baz"));
        assert!(names.iter().any(|n| n.contains("parse error")));
        assert!(!names.iter().any(|n| n.contains("not_a_scenario")));
    }

    // -------------------------------------------------------------
    // Synthesiser shape and the document root.
    // -------------------------------------------------------------

    fn make_split_tree(
        name: &str,
        decoder_yaml: &str,
        scenario_yaml: &str,
    ) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::Builder::new()
            .prefix(&format!("fluxor_scenario_test_{name}_"))
            .tempdir()
            .unwrap();
        let dir = tmp.path();
        fs::write(
            dir.join("fluxor.toml"),
            "[project]\nname = \"scn\"\nversion = \"0\"\n",
        )
        .unwrap();
        fs::write(dir.join(".fluxor"), b"").unwrap();
        install_host_files(dir);
        fs::create_dir_all(dir.join("decoder")).unwrap();
        fs::create_dir_all(dir.join("viewer")).unwrap();
        write!(
            fs::File::create(dir.join("decoder/graph.yaml")).unwrap(),
            "{decoder_yaml}"
        )
        .unwrap();
        write!(
            fs::File::create(dir.join("viewer/graph.yaml")).unwrap(),
            "target: wasm\nmodules: []\nwiring: []\n"
        )
        .unwrap();
        write!(
            fs::File::create(dir.join("viewer/viewer.html")).unwrap(),
            "<html></html>"
        )
        .unwrap();
        let scenario = dir.join("scenario.yaml");
        write!(fs::File::create(&scenario).unwrap(), "{scenario_yaml}").unwrap();
        (tmp, scenario)
    }

    #[test]
    fn synthesised_host_opts_into_accept_cycles() {
        // The synthesised host's `web <-> <net module>` wiring is a
        // 2-cycle the scheduler rejects unless the graph attests to it,
        // so the synthesiser sets `scheduler.accept_cycles: true`.
        let _g = cwd_lock();
        let (_tmp, path) = make_temp_tree(
            "synth_accept_cycles",
            "\
kind: scenario
name: viewer
components:
  viewer:
    graph: viewer/graph.yaml
    host_page: viewer/viewer.html
host:
  port: 9876
bindings:
  - serve: viewer
",
        );
        let s = parse(&path).unwrap();
        let config = synthesise_host_config(&s, &path).unwrap().unwrap();
        let scheduler = config.get("scheduler").expect("scheduler block missing");
        let accept = scheduler
            .get("accept_cycles")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        assert!(
            accept,
            "synthesised host must opt into accept_cycles, got: {scheduler:?}"
        );
    }

    #[test]
    fn synthesised_host_has_canonical_shape() {
        let _g = cwd_lock();
        let (_tmp, path) = make_temp_tree(
            "synth_shape",
            "\
kind: scenario
name: viewer
components:
  viewer:
    graph: viewer/graph.yaml
host:
  port: 9876
bindings:
  - serve: viewer
",
        );
        let s = parse(&path).unwrap();
        let config = synthesise_host_config(&s, &path).unwrap().unwrap();
        assert_eq!(config["target"], crate::test_host::host());
        assert!(config["platform"]["net"].is_object());
        assert!(config.get("modules").is_none());
        let include = config["include"].as_array().unwrap();
        assert_eq!(include.len(), 1);
        assert_eq!(include[0]["stack"], "@file_server");
        assert_eq!(include[0]["as"], "web");
        assert_eq!(include[0]["params"]["port"], 9876);
        let root = PathBuf::from(include[0]["params"]["root"].as_str().unwrap());
        assert!(root.is_absolute() && root.is_dir(), "{}", root.display());
        let wiring: Vec<(&str, &str)> = config["wiring"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| (w["from"].as_str().unwrap(), w["to"].as_str().unwrap()))
            .collect();
        assert_eq!(
            wiring,
            [
                (crate::test_host::sub("$NET.net_out").as_str(), "web.net_in"),
                ("web.net_out", crate::test_host::sub("$NET.net_in").as_str())
            ]
        );
    }

    /// The document root holds every file the host serves: the shell, the
    /// bundle link, the shims, `scenario.json`, and for a `list:` binding
    /// `fluxor-manifest.json` plus the directory linked at its `path`.
    #[test]
    fn the_document_root_holds_what_the_host_serves() {
        let _g = cwd_lock();
        let (tmp, path) = make_temp_tree(
            "docroot",
            "\
kind: scenario
name: viewer
components:
  viewer:
    graph: viewer/graph.yaml
host:
  port: 9876
bindings:
  - serve: viewer
  - list: assets
    formats: [.png]
",
        );
        fs::write(tmp.path().join("assets/a.png"), b"png").unwrap();
        fs::write(tmp.path().join("assets/b.txt"), b"txt").unwrap();
        let s = parse(&path).unwrap();
        validate(&s, &path).unwrap();
        let root = write_document_root(&s, &path).unwrap();
        let project = tmp.path().canonicalize().unwrap();
        assert_eq!(root, project.join("target/scenarios/viewer/root"));
        let index = fs::read_to_string(root.join("index.html")).unwrap();
        assert!(!index.contains(OVERLAY_MARKER), "overlay not inlined");
        assert!(
            !index.contains(SURFACE_MARKER),
            "surface runtime not inlined"
        );
        assert!(index.contains("window.FluxorOverlay"));
        let surface = index.find("root.FluxorSurface = api").unwrap();
        let overlay = index.find("root.FluxorOverlay = api").unwrap();
        assert!(
            surface < overlay,
            "the overlay needs the surface runtime first"
        );
        assert_eq!(
            fs::read_link(root.join("fluxor.wasm")).unwrap(),
            project.join("target/wasm/graph.wasm")
        );
        assert_eq!(
            fs::read_link(root.join("fluxor.wasm.gz")).unwrap(),
            project.join("target/wasm/graph.wasm.gz")
        );
        let synced = project.join("target/wasm32-unknown-unknown/release");
        for file in ["host_shims.js", "fluxor-worker.js", "gamepads.txt"] {
            assert_eq!(
                fs::read(root.join(file)).unwrap(),
                fs::read(synced.join(file)).unwrap(),
                "{file}"
            );
        }
        let scenario: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(root.join("scenario.json")).unwrap()).unwrap();
        assert_eq!(scenario["bundle"], "/fluxor.wasm.gz");
        assert_eq!(scenario["playlist"]["source"], "/api/list");
        assert_eq!(scenario["playlist"]["filter"], "image");
        let manifest: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(root.join("fluxor-manifest.json")).unwrap())
                .unwrap();
        let keys: Vec<&str> = manifest
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["key"].as_str().unwrap())
            .collect();
        assert_eq!(keys, ["api/list/a.png"]);
        // The key is the URL the file is served at.
        assert_eq!(fs::read(root.join(keys[0])).unwrap(), b"png");

        // Rewritten afresh: a run never serves a stale file, and clearing
        // the root never reaches through a link.
        fs::write(root.join("stale"), b"x").unwrap();
        write_document_root(&s, &path).unwrap();
        assert!(!root.join("stale").exists());
        assert!(tmp.path().join("assets/a.png").is_file());
    }

    /// A launch's page is written where the launch says, beside the graph
    /// it rendered: its root links the bundle built there and holds the
    /// browser host files of the project it launches for, whose own tree it
    /// leaves alone.
    #[test]
    fn a_launched_pages_root_is_the_launchs_own() {
        let (project, _) = make_temp_tree("page_project", "");
        let launch = tempfile::tempdir().unwrap();
        let dir = launch.path().canonicalize().unwrap();
        let graph = dir.join("graph.yaml");
        fs::write(
            &graph,
            "target: wasm\nscenario:\n  name: page\n  host: { port: 9876 }\n  bindings:\n    \
             - serve: main\nmodules: []\nwiring: []\n",
        )
        .unwrap();
        let root = write_page_root(&graph, project.path(), &dir).unwrap();
        assert_eq!(root, dir.join("root"));
        assert_eq!(
            fs::read_link(root.join("fluxor.wasm")).unwrap(),
            dir.join("graph.wasm")
        );
        let scenario: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(root.join("scenario.json")).unwrap()).unwrap();
        assert_eq!(scenario["scenario"], "page");
        assert_eq!(
            fs::read(root.join("host_shims.js")).unwrap(),
            fs::read(
                project
                    .path()
                    .join("target/wasm32-unknown-unknown/release/host_shims.js")
            )
            .unwrap()
        );
        assert!(!project.path().join("target/scenarios").exists());

        // The graph that serves it runs on the host named, on its port.
        let host = host_graph(crate::test_host::host(), 9876, &root);
        assert_eq!(host["target"], crate::test_host::host());
        assert_eq!(host["include"][0]["stack"], "@file_server");
        assert_eq!(host["include"][0]["params"]["port"], 9876);
        assert_eq!(
            host["include"][0]["params"]["root"],
            root.display().to_string()
        );

        fs::write(&graph, "target: wasm\nmodules: []\nwiring: []\n").unwrap();
        let e = write_page_root(&graph, project.path(), &dir)
            .unwrap_err()
            .to_string();
        assert!(e.contains("inline `scenario:` block"), "{e}");
    }

    /// A wasm graph that says nothing about where it is served is a scenario
    /// of its page alone, at the root of a free port; one that says, and a
    /// graph for anything but a browser, is not.
    #[test]
    fn a_wasm_graph_with_no_scenario_runs_as_its_page() {
        let (project, _) = make_temp_tree("bare_page", "");
        let graph = project.path().join("viewer/graph.yaml");
        assert!(synthesize_from_graph(&graph).unwrap().is_none());
        let page = page_from_graph(&graph).unwrap().unwrap();
        validate(&page, &graph).unwrap();
        assert_eq!(page.name, "graph");
        let port = page.host.as_ref().unwrap().port;
        assert!(port != 0 && std::net::TcpListener::bind(("127.0.0.1", port)).is_ok());
        let root = write_document_root(&page, &graph).unwrap();
        for file in [
            "index.html",
            "host_shims.js",
            "fluxor-worker.js",
            "scenario.json",
        ] {
            assert!(root.join(file).is_file(), "{file}");
        }
        assert_eq!(
            fs::read_link(root.join("fluxor.wasm")).unwrap().file_name(),
            Some("graph.wasm".as_ref())
        );

        for other in [
            "target: pi5\nmodules: []\nwiring: []\n",
            "modules: []\nwiring: []\n",
            "target: wasm\nscenario:\n  name: said\n  host: { port: 9876 }\n  bindings:\n    \
             - serve: main\nmodules: []\nwiring: []\n",
        ] {
            fs::write(&graph, other).unwrap();
            assert!(page_from_graph(&graph).unwrap().is_none(), "{other}");
        }
    }

    /// A graph that says one thing of its page has the default for the rest:
    /// the page has a display to draw on whatever else is declared.
    #[test]
    fn a_presentation_that_names_no_surface_has_the_default_one() {
        let (project, _) = make_temp_tree("bare_presentation", "");
        let graph = project.path().join("viewer/graph.yaml");
        let presentation = |block: &str| {
            fs::write(
                &graph,
                format!("target: wasm\n{block}modules: []\nwiring: []\n"),
            )
            .unwrap();
            let page = page_from_graph(&graph).unwrap().unwrap();
            let root = write_document_root(&page, &graph).unwrap();
            let json: serde_json::Value =
                serde_json::from_str(&fs::read_to_string(root.join("scenario.json")).unwrap())
                    .unwrap();
            json["presentation"].clone()
        };
        let default = presentation("");
        assert_eq!(default["surfaces"][0]["role"], "display");
        let coloured = presentation("presentation:\n  page_color: \"#102030\"\n");
        assert_eq!(coloured["surfaces"], default["surfaces"]);
        assert_eq!(coloured["page_color"], "#102030");
        let named = presentation(
            "presentation:\n  surfaces:\n    - { id: mine, role: display, module: out }\n",
        );
        assert_eq!(named["surfaces"][0]["id"], "mine");
        assert_eq!(named["surfaces"].as_array().unwrap().len(), 1);
    }

    /// The page's colour is in the page itself, over the style sheet's
    /// default, so it is there at the first paint; `scenario.json` says it
    /// too, for a component's own `host_page`. Nothing but a colour gets in.
    #[test]
    fn the_page_colour_is_in_the_page_and_in_the_scenario() {
        let (project, _) = make_temp_tree("page_color", "");
        let graph = project.path().join("viewer/graph.yaml");
        let root = |block: &str| {
            fs::write(
                &graph,
                format!("target: wasm\n{block}modules: []\nwiring: []\n"),
            )
            .unwrap();
            let page = page_from_graph(&graph).unwrap().unwrap();
            write_document_root(&page, &graph)
        };
        let index = |root: &Path| fs::read_to_string(root.join("index.html")).unwrap();
        let said = "<style>:root { --page-color: #0F1410; }</style>";

        let at = root("presentation: { page_color: \"#0F1410\" }\n").unwrap();
        let page = index(&at);
        let default = page.find("--page-color: var(--bg-canvas);").unwrap();
        assert!(default < page.find(said).unwrap());
        assert!(page.find(said).unwrap() < page.find("<body>").unwrap());
        assert!(!page.contains(PAGE_COLOR_MARKER));
        let scenario: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(at.join("scenario.json")).unwrap()).unwrap();
        assert_eq!(scenario["presentation"]["page_color"], "#0F1410");

        let page = index(&root("").unwrap());
        assert_eq!(page.matches("--page-color:").count(), 1, "the default");
        assert!(!page.contains(PAGE_COLOR_MARKER));

        let e = root("presentation: { page_color: \"red; } body { display: none\" }\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("presentation.page_color"), "{e}");
    }

    /// The page is served with the host files installed beside the wasm
    /// kernel in the scenario's project, the pinned ones in a consumer, not
    /// a copy the CLI carries; without them the root is refused, naming the
    /// file and how to install it.
    #[test]
    fn the_document_root_serves_the_host_files_beside_the_kernel() {
        let _g = cwd_lock();
        let yaml = "\
kind: scenario
name: viewer
components:
  viewer:
    graph: viewer/graph.yaml
host:
  port: 9876
bindings:
  - serve: viewer
";
        let (tmp, path) = make_temp_tree("synced_host", yaml);
        let release = tmp.path().join("target/wasm32-unknown-unknown/release");
        fs::write(release.join("host_shims.js"), "// the pinned shims\n").unwrap();
        fs::write(release.join("fluxor-worker.js"), "// the pinned worker\n").unwrap();
        fs::write(
            release.join("runtime.html"),
            format!("<html>{SURFACE_MARKER}{OVERLAY_MARKER}</html>"),
        )
        .unwrap();
        fs::write(release.join("surface_runtime.js"), "/* surface */").unwrap();
        fs::write(release.join("browser_overlay_runtime.js"), "/* overlay */").unwrap();
        fs::write(release.join("gamepads.txt"), "# the pinned table\n").unwrap();
        let s = parse(&path).unwrap();
        let root = write_document_root(&s, &path).unwrap();
        assert_eq!(
            fs::read_to_string(root.join("host_shims.js")).unwrap(),
            "// the pinned shims\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("fluxor-worker.js")).unwrap(),
            "// the pinned worker\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("gamepads.txt")).unwrap(),
            "# the pinned table\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("index.html")).unwrap(),
            "<html><script>\n/* surface */\n</script><script>\n/* overlay */\n</script></html>"
        );

        fs::remove_file(release.join("host_shims.js")).unwrap();
        let e = write_document_root(&s, &path).unwrap_err().to_string();
        assert!(
            e.contains("host_shims.js") && e.contains("`fluxor sync`"),
            "{e}"
        );
    }

    /// Every `serve:` lands on the host: each prefix is a directory of the
    /// root holding that component's page, and two prefixes must differ.
    #[test]
    fn serve_bindings_land_under_distinct_prefixes() {
        let _g = cwd_lock();
        let yaml = |second: &str| {
            format!(
                "\
kind: scenario
name: two
components:
  viewer:
    graph: viewer/graph.yaml
    host_page: viewer/viewer.html
  other:
    graph: viewer/graph.yaml
host:
  port: 9876
bindings:
  - serve: viewer
    prefix: /viewer
  - serve: other
    prefix: {second}
"
            )
        };
        let (tmp, path) = make_temp_tree("prefixes", &yaml("/"));
        let s = parse(&path).unwrap();
        validate(&s, &path).unwrap();
        let root = write_document_root(&s, &path).unwrap();
        assert_eq!(
            fs::read_link(root.join("viewer/index.html")).unwrap(),
            tmp.path()
                .canonicalize()
                .unwrap()
                .join("viewer/viewer.html")
        );
        let scenario: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(root.join("viewer/scenario.json")).unwrap())
                .unwrap();
        assert_eq!(scenario["bundle"], "/viewer/fluxor.wasm.gz");
        assert!(root.join("index.html").is_file());

        let (_tmp, path) = make_temp_tree("prefixes_same", &yaml("/viewer/"));
        let s = parse(&path).unwrap();
        let e = validate(&s, &path).unwrap_err().to_string();
        assert!(e.contains("both serve at `prefix: /viewer/`"), "{e}");
        let e = write_document_root(&s, &path).unwrap_err().to_string();
        assert!(e.contains("share `prefix: /viewer/`"), "{e}");
    }

    /// A `list:` directory is linked beside every served page, so a manifest
    /// key — relative to the page — resolves under any `prefix`; a prefix
    /// landing on a linked directory is refused rather than written into it.
    #[test]
    fn list_keys_resolve_beside_the_page_under_any_prefix() {
        let _g = cwd_lock();
        let yaml = |prefix: &str| {
            format!(
                "\
kind: scenario
name: viewer
components:
  viewer:
    graph: viewer/graph.yaml
host:
  port: 9876
bindings:
  - serve: viewer
    prefix: {prefix}
  - list: assets
    path: /media
"
            )
        };
        let (tmp, path) = make_temp_tree("list_prefix", &yaml("/viewer"));
        fs::write(tmp.path().join("assets/a.png"), b"png").unwrap();
        let s = parse(&path).unwrap();
        validate(&s, &path).unwrap();
        let root = write_document_root(&s, &path).unwrap();
        let manifest: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(root.join("viewer/fluxor-manifest.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(manifest[0]["key"], "media/a.png");
        assert_eq!(fs::read(root.join("viewer/media/a.png")).unwrap(), b"png");
        assert!(!root.join("media").exists());

        // Two components, the second's prefix on the first's linked list.
        let (tmp, path) = make_temp_tree(
            "list_prefix_clash",
            "\
kind: scenario
name: viewer
components:
  viewer:
    graph: viewer/graph.yaml
  other:
    graph: viewer/graph.yaml
host:
  port: 9876
bindings:
  - serve: viewer
  - serve: other
    prefix: /media
  - list: assets
    path: /media
",
        );
        let s = parse(&path).unwrap();
        validate(&s, &path).unwrap();
        let e = write_document_root(&s, &path).unwrap_err().to_string();
        assert!(
            e.contains("`prefix: /media` is where the document root links a `list:`")
                || e.contains("`list: assets` is placed at `/media`"),
            "{e}"
        );
        assert!(!tmp.path().join("assets/scenario.json").exists());
        assert!(!tmp.path().join("assets/host_shims.js").exists());
    }

    /// A name placed inside a linked `list:` directory is refused rather
    /// than written into the user's tree.
    #[test]
    fn nothing_is_placed_through_a_list_link() {
        let _g = cwd_lock();
        let (tmp, path) = make_temp_tree(
            "through_link",
            "\
kind: scenario
name: nested
components:
  viewer:
    graph: viewer/graph.yaml
host:
  port: 9876
bindings:
  - list: assets
    path: /media
  - list: viewer
    path: /media/inner
",
        );
        let s = parse(&path).unwrap();
        validate(&s, &path).unwrap();
        let e = write_document_root(&s, &path).unwrap_err().to_string();
        assert!(
            e.contains("lies inside a `list:` binding's directory"),
            "{e}"
        );
        assert!(!tmp.path().join("assets/inner").exists());
    }

    #[test]
    fn bindings_or_wasm_need_a_host_and_wasm_takes_no_port() {
        let (_tmp, path) = make_temp_tree(
            "need_host",
            "\
kind: scenario
name: viewer
components:
  viewer:
    graph: viewer/graph.yaml
",
        );
        let e = validate(&parse(&path).unwrap(), &path)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("declares a wasm component but no `host:`"),
            "{e}"
        );

        let (_tmp, path) = make_temp_tree(
            "wasm_port",
            "\
kind: scenario
name: viewer
components:
  viewer:
    graph: viewer/graph.yaml
    port: 9000
host:
  port: 9876
",
        );
        let e = validate(&parse(&path).unwrap(), &path)
            .unwrap_err()
            .to_string();
        assert!(e.contains("declares `port:`, but it targets wasm"), "{e}");
    }

    /// `@file_server` resolves against the scenario's project: unbound, the
    /// error names the line to add; bound, the include expands onto the
    /// stack's exports.
    #[test]
    fn the_host_include_resolves_through_the_scenarios_project() {
        let _g = cwd_lock();
        let (tmp, path) = make_temp_tree(
            "bound_host",
            "\
kind: scenario
name: viewer
components:
  viewer:
    graph: viewer/graph.yaml
host:
  port: 9876
bindings:
  - serve: viewer
",
        );
        let s = parse(&path).unwrap();
        let e = revalidate_all(&s, &path).unwrap_err().to_string();
        assert!(
            e.contains(
                "include 'web' (`@file_server`): `file_server` is not bound — add \
                        `file_server = \"<stack>\"` under [uses.stacks]"
            ),
            "{e}"
        );

        fs::write(
            tmp.path().join("fluxor.toml"),
            "[project]\nname = \"scn\"\nversion = \"0\"\n\n[uses.stacks]\n\
             file_server = \"fixture_files\"\n",
        )
        .unwrap();
        fs::create_dir_all(tmp.path().join("packaging/stack")).unwrap();
        fs::write(
            tmp.path().join("packaging/stack/fixture_files.yaml"),
            "\
stack: fixture_files
version: 0.1.0
params:
  port: { type: integer, required: true, example: 8080 }
  root: { type: string, required: true, example: /srv }
  index: { type: string, default: index.html }
exports:
  net_in: srv.net_in
  net_out: srv.net_out
modules:
  - name: srv
    type: fixture_server
    port: ${param:port}
    root: ${param:root}
    index: ${param:index}
",
        )
        .unwrap();
        let mut host = synthesise_host_config(&s, &path).unwrap().unwrap();
        let project = crate::project::root_for_config(&path);
        crate::stack::expand_includes(
            &mut host,
            &crate::stack::IncludeContext {
                graph_dir: &scenario_work_dir(&s, &path),
                project_root: &project,
                store_root: None,
                params: &BTreeMap::new(),
            },
        )
        .unwrap();
        let srv = &host["modules"][0];
        assert_eq!(srv["name"], "web_srv");
        assert_eq!(srv["type"], "fixture_server");
        assert_eq!(srv["port"], 9876);
        assert!(srv["root"]
            .as_str()
            .unwrap()
            .ends_with("target/scenarios/viewer/root"));
        let wiring: Vec<(&str, &str)> = host["wiring"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| (w["from"].as_str().unwrap(), w["to"].as_str().unwrap()))
            .collect();
        let net_out = crate::test_host::sub("$NET.net_out");
        let net_in = crate::test_host::sub("$NET.net_in");
        assert!(wiring.contains(&(net_out.as_str(), "web_srv.net_in")));
        assert!(wiring.contains(&("web_srv.net_out", net_in.as_str())));
    }

    /// A component's config is its graph with its `runtime_override:`
    /// applied; the scenario adds nothing else.
    #[test]
    fn component_config_applies_the_runtime_override_only() {
        let (_tmp, path) = make_split_tree(
            "comp_config",
            "\
target: pi5
modules:
  - name: ip
  - name: web
wiring:
  - from: ip.net_out
    to: web.net_in
",
            &crate::test_host::sub(
                "\
kind: scenario
name: split
components:
  decoder:
    graph: decoder/graph.yaml
    runtime_override: $HOST
    port: 8080
",
            ),
        );
        let s = parse(&path).unwrap();
        validate(&s, &path).unwrap();
        let config = component_config("decoder", &s, &path).unwrap();
        assert_eq!(config["target"], crate::test_host::host());
        assert_eq!(
            config["wiring"][0]["from"],
            crate::test_host::sub("$NET.net_out")
        );
        assert_eq!(config["modules"].as_array().unwrap().len(), 2);
    }

    // -------------------------------------------------------------
    // effective_target, write_component_yaml.
    // -------------------------------------------------------------

    #[test]
    fn effective_target_honours_runtime_override() {
        let (_tmp, path) = make_split_tree(
            "et_override",
            "target: pi5\nmodules: []\nwiring: []\n",
            &crate::test_host::sub(
                "\
kind: scenario
name: split
components:
  decoder:
    graph: decoder/graph.yaml
    runtime_override: $HOST
  viewer:
    graph: viewer/graph.yaml
    host_page: viewer/viewer.html
host:
  port: 9876
bindings:
  - serve: viewer
",
            ),
        );
        let s = parse(&path).unwrap();
        let decoder = s.components.get("decoder").unwrap();
        let viewer = s.components.get("viewer").unwrap();
        assert_eq!(effective_target(&path, decoder), crate::test_host::host());
        assert_eq!(effective_target(&path, viewer), "wasm");
    }

    /// The crate's one lock for the process working directory.
    ///
    /// The working directory is process-global: a test that changes it moves
    /// it for every other test running at that moment, and a test that writes
    /// or reads a relative path — `target/scenarios/…`, `modules/…` — lands
    /// wherever the last change left it. So every test that changes it AND
    /// every test that depends on it hold the same lock. A lock of its own in
    /// one module would exclude that module's tests from each other and from
    /// nothing else: a change made under `project`'s lock would still move the
    /// directory out from under a test here, and that surfaced as a merged YAML
    /// written into a temporary root another test had just removed.
    fn cwd_lock() -> crate::project::test_env::EnvLockGuard {
        crate::project::test_env::ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[test]
    fn write_component_yaml_lands_under_the_scenarios_project() {
        // The component YAML lands under `target/scenarios/<name>/` of the
        // scenario's project, whatever the working directory.
        let _g = cwd_lock();
        let (tmp, path) = make_split_tree(
            "wc_yaml",
            &crate::test_host::sub("target: $HOST\nmodules:\n  - name: srv\n"),
            "\
kind: scenario
name: write_component_test
components:
  decoder:
    graph: decoder/graph.yaml
",
        );
        let s = parse(&path).unwrap();
        let out = write_component_yaml("decoder", &s, &path).unwrap();
        assert_eq!(
            out,
            tmp.path()
                .canonicalize()
                .unwrap()
                .join("target/scenarios/write_component_test/decoder.yaml")
        );
        let parsed: serde_json::Value =
            serde_yaml::from_str(&fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(parsed["target"], crate::test_host::host());
    }

    // -------------------------------------------------------------
    // target_aliases, manifest hardware_targets check.
    // -------------------------------------------------------------

    #[test]
    fn target_aliases_table_is_sensible() {
        let fluxor = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let aliases = |t: &str| target_aliases(t, &fluxor);
        // A target places exactly the modules that name its runtime: the
        // process host shares bcm2712's module ABI, not its contracts, so a
        // bare-metal `["bcm2712"]` module is not placed under it.
        let host = crate::test_host::host();
        assert_eq!(
            aliases(host),
            vec![crate::test_host::host_runtime().to_string()]
        );
        // A board resolves to its silicon's runtime; the board id itself is
        // NOT a legal `hardware_targets` token.
        assert_eq!(aliases("pi5"), vec!["bcm2712".to_string()]);
        assert_eq!(aliases("pico2w"), vec!["rp2350".to_string()]);
        assert_eq!(aliases("wasm"), vec!["wasm".to_string()]);
        // Unknown target → empty (no aliases means strict
        // never-matches; the build path will surface this with its
        // own error).
        assert!(aliases("definitely-not-a-real-target").is_empty());
    }

    #[test]
    fn a_resolved_manifest_names_the_runtimes_it_places_on() {
        // The runtimes the check compares are the resolved artefact's,
        // read from its manifest's `hardware_targets`.
        let fluxor = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let r = crate::module_resolver::ModuleResolver::for_project(
            &fluxor,
            crate::module_resolver::Abi::Unplaced,
            None,
        )
        .unwrap();
        let wifi = r.require("wifi", "wifi", None).unwrap();
        let runtimes: Vec<&str> = crate::runtime_abi::runtimes_in(wifi.manifest.hardware_targets)
            .map(|rt| rt.id)
            .collect();
        assert!(
            !runtimes.is_empty() && !runtimes.contains(&crate::test_host::host_runtime()),
            "{runtimes:?}"
        );
    }

    #[test]
    fn validate_module_targets_rejects_silicon_mismatch_with_actionable_error() {
        // A real process host scenario that lists a rp2350-only module —
        // should be rejected. We use `wifi` (CYW43-only RP module)
        // because its hardware_targets manifest definitely doesn't
        // include a process host or bcm2712.
        let _tmp = tempfile::Builder::new()
            .prefix("fluxor_scenario_test_mask_")
            .tempdir()
            .unwrap();
        let dir = _tmp.path();
        let graph = dir.join("graph.yaml");
        write!(
            fs::File::create(&graph).unwrap(),
            "{}",
            crate::test_host::sub("target: $HOST\nmodules:\n  - name: wifi\nwiring: []\n")
        )
        .unwrap();
        let scenario = dir.join("scenario.yaml");
        write!(
            fs::File::create(&scenario).unwrap(),
            "kind: scenario\nname: test\ncomponents:\n  c:\n    graph: graph.yaml\n"
        )
        .unwrap();
        let s = parse(&scenario).unwrap();

        // Run from the repo root: a graph outside any project resolves its
        // modules in the working directory's project.
        let _g = cwd_lock();
        let repo_root = std::env::current_dir().unwrap();
        let project_root = if repo_root.ends_with("tools") {
            repo_root.parent().unwrap().to_path_buf()
        } else {
            repo_root.clone()
        };
        // Swap CWD so the graph resolves in Fluxor's own project.
        std::env::set_current_dir(&project_root).unwrap();
        let res = validate_module_targets(&s, &scenario);
        std::env::set_current_dir(&repo_root).unwrap();

        let err = match res {
            Ok(()) => {
                // If wifi's manifest isn't in this tree, we can't
                // exercise the check — skip without failing.
                let manifest = project_root.join("modules/foundation/wifi/manifest.toml");
                if !manifest.is_file() {
                    eprintln!("skipping: {} not present", manifest.display());
                    return;
                }
                panic!("expected mismatch error, got Ok");
            }
            Err(e) => format!("{e}"),
        };
        assert!(
            err.contains("hardware_targets") && err.contains("effective target"),
            "expected helpful mask error, got: {err}"
        );
        assert!(
            err.contains("modules/foundation/wifi/manifest.toml") || err.contains("wifi"),
            "expected manifest path / module name cited, got: {err}"
        );
    }

    #[test]
    fn validate_module_targets_accepts_bcm2712_under_a_process_host_override() {
        // The split-decoder pattern: a pi5 graph using foundation/http
        // (hardware_targets = ["rp2350", "bcm2712"]) coerced to a process
        // host — should pass because its target aliases include
        // "bcm2712".
        let _tmp = tempfile::Builder::new()
            .prefix("fluxor_scenario_test_mask_ok_")
            .tempdir()
            .unwrap();
        let dir = _tmp.path();
        let graph = dir.join("graph.yaml");
        write!(
            fs::File::create(&graph).unwrap(),
            "target: pi5\nmodules:\n  - name: http\n    port: 9090\nwiring: []\n"
        )
        .unwrap();
        let scenario = dir.join("scenario.yaml");
        write!(
            fs::File::create(&scenario).unwrap(),
            "{}", crate::test_host::sub("kind: scenario\nname: test\ncomponents:\n  c:\n    graph: graph.yaml\n    runtime_override: $HOST\n")
        )
        .unwrap();
        let s = parse(&scenario).unwrap();

        let _g = cwd_lock();
        let repo_root = std::env::current_dir().unwrap();
        let project_root = if repo_root.ends_with("tools") {
            repo_root.parent().unwrap().to_path_buf()
        } else {
            repo_root.clone()
        };
        std::env::set_current_dir(&project_root).unwrap();
        let res = validate_module_targets(&s, &scenario);
        std::env::set_current_dir(&repo_root).unwrap();

        match res {
            Ok(()) => {}
            Err(e) => panic!("expected pass under a process host runtime_override, got: {e}"),
        }
    }
}
