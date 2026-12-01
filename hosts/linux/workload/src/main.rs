//! `fluxor-provider-workload`: run workloads as host processes on the lane
//! the spawner started it with.
//!
//! Its policy (the source roots, the ids, the capability ceiling, null
//! sandboxes, its control-group subtree) is what the spawner told it; the
//! link to the network provider, when the image declares the pair, is the
//! spawner's too. Neither is ever the runtime's word. Before it serves it
//! sweeps what an earlier start left in its control-group subtree.

use fluxor_host_lane::provider::{self, Provider};
use fluxor_provider_workload::policy::Policy;
use fluxor_provider_workload::sandbox;
use fluxor_provider_workload::serve::{identity, WorkloadProvider};

fn refuse(why: &str) -> ! {
    let _ = provider::unable(why);
    std::process::exit(1);
}

fn main() {
    fluxor_host_lane::log::install_log();
    let told = provider::told().unwrap_or_else(|why| refuse(&format!("its told words: {why}")));
    let args = fluxor_contracts::provider_args::parse(&provider::args())
        .unwrap_or_else(|why| refuse(&format!("its argument: {why}")));
    let mut policy = Policy::from_words(&told, &args)
        .unwrap_or_else(|why| refuse(&format!("its policy is refused: {why}")));
    policy.userns = policy
        .slice_base(0)
        .is_some_and(fluxor_provider_workload::userns::available);
    if policy.ids.is_some() && !policy.userns {
        log::warn!(
            "[workload] this host makes no user namespace of the policy's ids: isolated \
             workloads are refused"
        );
    }
    let swept = sandbox::sweep(&policy);
    if swept > 0 {
        log::info!("[workload] swept {swept} sandbox group(s) an earlier start left");
    }
    let link = fluxor_host_lane::link::Link::given();
    if link.is_none() {
        log::info!(
            "[workload] no link to a network provider: workloads with a network of their own \
             get no address"
        );
    }
    let mut h = WorkloadProvider::new(policy, link);
    let mut p = match Provider::connect(&identity()) {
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
