//! `fluxor-provider-net`: serve the node's network — its control plane and,
//! when its argument names them, its host sockets — on the lane the runtime
//! started it with, or — run by hand with no lane, as
//! `fluxor-provider-net reclaim` — collect every dead instance's host
//! objects (a service manager's post-stop hook).
//!
//! `reclaim [--instance <tag>] [--state-dir <dir>] [--run-dir <dir>]
//! [--tunable-dir <dir>]`: with the instance named (by tag or by the state
//! directory the runtime held), reports whether that tag was reclaimed. Exit 0 when it was (or
//! there was nothing to reclaim), 2 when the named instance is still live,
//! 1 on an error or a reclaim left pending.

use std::io::Write as _;

use fluxor_host_lane::provider::{self, Provider};
use fluxor_provider_net::settings::{self, Settings};
use fluxor_provider_net::{instance, serve};

fn reclaim() -> i32 {
    use instance::Reclaimed;
    let list = |v: &[String]| {
        if v.is_empty() {
            "none".to_string()
        } else {
            v.join(" ")
        }
    };
    let mut out = std::io::stdout();
    match instance::reclaim_named() {
        Ok(Reclaimed::All(done)) => {
            let _ = writeln!(out, "reclaim: collected {}", list(&done));
            0
        }
        Ok(Reclaimed::Tag(tag, done)) => {
            let _ = writeln!(
                out,
                "reclaim: instance {tag} reclaimed; collected {}",
                list(&done)
            );
            0
        }
        Ok(Reclaimed::Live(tag, done)) => {
            let _ = writeln!(
                out,
                "reclaim: instance {tag} is live; collected {}",
                list(&done)
            );
            2
        }
        Ok(Reclaimed::Pending(tag, done)) => {
            let _ = writeln!(
                out,
                "reclaim: instance {tag} left pending (see the log); collected {}",
                list(&done)
            );
            1
        }
        Err(e) => {
            fluxor_host_lane::error!("reclaim: host registry unavailable (answer {e})");
            1
        }
    }
}

/// The reclaim command's flags, as the settings they name.
fn reclaim_flags(args: &[String]) -> Result<Settings, String> {
    let mut words = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let key = match args[i].as_str() {
            "--instance" => "instance",
            "--state-dir" => "state_dir",
            "--run-dir" => "run_dir",
            "--tunable-dir" => "tunable_dir",
            other => return Err(format!("unknown argument: {other}")),
        };
        let v = args
            .get(i + 1)
            .ok_or_else(|| format!("{} requires a value", args[i]))?;
        words.push((key.to_string(), v.clone()));
        i += 2;
    }
    Settings::from_words(&words)
}

fn main() {
    fluxor_host_lane::log::install_log();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !provider::lane_given() {
        if args.first().map(String::as_str) == Some("reclaim") {
            match reclaim_flags(&args[1..]) {
                Ok(s) => {
                    let _ = settings::install(s);
                    std::process::exit(reclaim());
                }
                Err(why) => {
                    fluxor_host_lane::error!("{why}");
                }
            }
        }
        fluxor_host_lane::error!(
            "usage: fluxor-provider-net reclaim [--instance <tag>] [--state-dir <dir>] \
             [--run-dir <dir>] [--tunable-dir <dir>] (serving needs the lane a runtime starts \
             it with)"
        );
        std::process::exit(1);
    }
    match provider::told().and_then(|t| Settings::from_words(&t)) {
        Ok(s) => {
            // The domain first, before any thread: its broker is forked
            // from this one.
            if let Err(why) = fluxor_provider_net::domain::install(s.node_ns) {
                let _ = provider::unable(&format!("its network domain: {why}"));
                std::process::exit(1);
            }
            let _ = settings::install(s);
        }
        Err(why) => {
            let _ = provider::unable(&format!("what the runtime told it is refused: {why}"));
            std::process::exit(1);
        }
    }
    let args = match serve::Args::parse(&provider::args()) {
        Ok(a) => a,
        Err(why) => {
            let _ = provider::unable(&format!("argument refused: {why}"));
            std::process::exit(1);
        }
    };
    let mut h = match serve::Net::new(&args) {
        Ok(h) => h,
        Err(why) => {
            let _ = provider::unable(&why);
            std::process::exit(1);
        }
    };
    if let Err(why) = instance::start() {
        let _ = provider::unable(&why);
        std::process::exit(1);
    }
    let mut p = match Provider::connect(&serve::lane_identity(&args.contracts, args.ports())) {
        Ok(p) => p,
        Err(e) => {
            log::error!("{e}");
            std::process::exit(2);
        }
    };
    // Owner facts come over the link the spawner made with the workload
    // provider, when the image declares the pair; never from the runtime.
    if let Some(link) = fluxor_host_lane::link::Link::given() {
        p.receive_link(link);
    }
    instance::set_incarnation(&p.incarnation());
    // The node namespace's uplink, held for the provider's life.
    let _uplink = match fluxor_provider_net::domain::start_uplink() {
        Ok(u) => u,
        Err(why) => {
            log::error!("[net] {why}: the node's network reaches nothing beyond it");
            None
        }
    };
    serve::start();
    let r = p.serve(&mut h);
    if p.stop_asked() {
        // The runtime's ordered stop: the node's network goes with it.
        instance::shutdown();
    } else {
        // The runtime is gone without a stop (killed or crashed): what this
        // instance set up on the host stays, under a tag no live process
        // holds, for the next start's collection to reclaim — as if this
        // provider had been killed with the runtime, which it is a moment
        // later by the spawner's end.
        log::warn!(
            "[net] the runtime is gone without a stop: the host's state is left to the next \
             collection"
        );
        instance::abandon(if r.is_ok() { 0 } else { 1 });
    }
    if let Err(e) = r {
        log::error!("{e}");
        std::process::exit(1);
    }
}
