//! `fluxor-provider-volume`: serve the node's volumes — `host_mount`, and
//! `fs` over the volume roots — on the lane the spawner started it with.
//!
//! Its policy (the mount root, the volume roots, the mount namespace) is
//! what the spawner told it; the node volumes are its argument, from the
//! image's own record. Neither is ever the runtime's word.

use fluxor_host_lane::provider::{self, Provider};
use fluxor_provider_volume::files::Server;
use fluxor_provider_volume::landlock::Confined;
use fluxor_provider_volume::mount::HostMount;
use fluxor_provider_volume::policy::Policy;
use fluxor_provider_volume::serve::{contracts_of, identity, Volume};
use fluxor_provider_volume::trees::TreeServer;

fn refuse(why: &str) -> ! {
    let _ = provider::unable(why);
    std::process::exit(1);
}

fn main() {
    fluxor_host_lane::log::install_log();
    let told = provider::told().unwrap_or_else(|why| refuse(&format!("its told words: {why}")));
    let args = fluxor_contracts::provider_args::parse(&provider::args())
        .unwrap_or_else(|why| refuse(&format!("its argument: {why}")));
    let policy = Policy::from_words(&told, &args)
        .unwrap_or_else(|why| refuse(&format!("its policy is refused: {why}")));
    let contracts =
        contracts_of(&args, policy.tree_root.is_some()).unwrap_or_else(|why| refuse(&why));
    if let Err(why) = policy.check_mount_ns() {
        refuse(&why);
    }
    match &policy.tool_dir {
        Some(dir) => {
            if let Err(why) = fluxor_provider_volume::mount::check_tool_dir(dir) {
                refuse(&format!("its tool directory: {why}"));
            }
        }
        None => log::info!("[volume] no tool directory: this node runs no device op"),
    }
    let files = Server::start(&policy.volume_roots)
        .unwrap_or_else(|why| refuse(&format!("the file server: {why}")));
    match files.confined {
        Confined::InForce(abi) => {
            log::info!("[volume] files confined to the volume roots by Landlock ABI {abi}");
        }
        Confined::Unavailable(e) => log::warn!(
            "[volume] this host has no Landlock (errno {e}): files are confined to the volume \
             roots by openat2 alone"
        ),
    }
    let trees = match &policy.tree_root {
        Some(root) if contracts.contains(&fluxor_abi::registry::host_tree::ID) => {
            let t = TreeServer::start(root)
                .unwrap_or_else(|why| refuse(&format!("the tree server: {why}")));
            match t.confined {
                Confined::InForce(abi) => log::info!(
                    "[volume] trees confined to {} by Landlock ABI {abi}",
                    root.display()
                ),
                Confined::Unavailable(_) => log::warn!(
                    "[volume] trees are confined to {} by openat2 alone",
                    root.display()
                ),
            }
            if !t.nosuid {
                log::warn!(
                    "[volume] the tree root {} is not on a nosuid filesystem: its trees hold \
                     setuid files owned by sandbox ids, reachable by the provider identity alone",
                    root.display()
                );
            }
            if t.swept > 0 {
                log::info!("[volume] {} leftover builds queued for removal", t.swept);
            }
            Some(t)
        }
        _ => None,
    };
    let mut h = Volume {
        mount: HostMount::new(policy),
        files,
        trees,
    };
    let mut p = match Provider::connect(&identity(&contracts)) {
        Ok(p) => p,
        Err(e) => {
            log::error!("{e}");
            std::process::exit(2);
        }
    };
    if let Err(e) = p.serve(&mut h) {
        log::error!("{e}");
        std::process::exit(1);
    }
}
