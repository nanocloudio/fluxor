//! The kernel's owner admission for an op that admits one (the registry's
//! `admits_owner`: `workload::CREATE`), served by a provider other than the
//! kernel's own.
//!
//! Before such a call reaches its provider, the kernel resolves the
//! identity the call's `arg` begins with (16 bytes) to the owner the work is
//! for, and checks it may be admitted:
//!
//! - the null identity names no one (`INVALID`), and an identity the kernel's
//!   own graph backend holds is that backend's (`EXISTS`);
//! - an owner the plan allocated is the one, while it admits new work (its
//!   lease: `authorize_admit`, else `DENIED`);
//! - any other identity is given a new owner, in [`OwnerState::Creating`]
//!   (`NO_MEMORY` with every owner slot taken);
//! - the ledger: the workloads admitted this way and not yet released are
//!   held to the plan's `sandboxes` ceiling (`NO_MEMORY` past it, the denial
//!   counted).
//!
//! The provider is told the owner ([`current`], which the host lane frames
//! into the call), checks the call against its own policy and answers. A
//! refusal releases an owner this admission made. An answered call leaves
//! the owner admitted: the provider reports it realised ([`settle`] with
//! success: a `Creating` owner becomes `Active`) or failed ([`settle`] with
//! a reason: an owner this admission made is released through the normal
//! path, `free_owner`). A call answered "not yet" (`RETRY`, the lane's
//! resumable rule) keeps the admission, and the identical repeat finds it
//! again rather than a second owner. While admitted and not yet settled, the
//! identity is the caller's owner's: another owner's admission of it is
//! `DENIED`.
//!
//! The admission is policy for scheduling and accounting, never the
//! security boundary: the provider enforces its own policy on every call.
//! A provider that is gone takes its admissions with it
//! ([`provider_gone`]): an owner this admission made is released.

use crate::abi::contracts::resource::POOL_SANDBOXES;
use crate::kernel::exec::scheduler;
use crate::kernel::sys::answer;
use crate::kernel::sys::resource_ledger as ledger;
use crate::kernel::workload::owner::{OwnerHandle, OwnerState};

/// Admissions held at once: every owner slot on a process host, whose
/// workload provider seats as many workloads as the plan has owners; a few
/// elsewhere, where a module provider of such an op is the exception.
#[cfg(feature = "process-host")]
const ADMITTED_MAX: usize = crate::kernel::workload::owner::MAX_OWNERS;
#[cfg(not(feature = "process-host"))]
const ADMITTED_MAX: usize = 16;

/// One admitted owner, until it is released.
#[derive(Clone, Copy)]
struct Admitted {
    owner: OwnerHandle,
    /// The owner of the module whose call admitted it.
    by: OwnerHandle,
    /// The provider module the call went to.
    provider: usize,
    /// This admission allocated the owner (it was not the plan's).
    allocated: bool,
    /// The provider answered a call for it (the work is under way): a
    /// later refusal of another call naming the identity leaves it.
    answered: bool,
    /// The provider has reported it realised.
    settled: bool,
}

/// The admitted owners, a slot per owner slot at most.
static mut ADMITTED: [Option<Admitted>; ADMITTED_MAX] = [None; ADMITTED_MAX];

/// The owner admitted for the call in flight, for its provider's framing.
static mut CURRENT: Option<OwnerHandle> = None;

fn table() -> &'static mut [Option<Admitted>; ADMITTED_MAX] {
    // SAFETY: admission runs on the scheduler thread alone, as every
    // provider dispatch does; no reference outlives the call that took it.
    unsafe { &mut *core::ptr::addr_of_mut!(ADMITTED) }
}

/// The owner the kernel admitted for the call now being delivered to its
/// provider, if that call's op admits one.
pub fn current() -> Option<OwnerHandle> {
    // SAFETY: scheduler-thread read of a word written on the same thread.
    unsafe { *core::ptr::addr_of!(CURRENT) }
}

/// Workloads admitted and not yet released: what the `sandboxes` pool
/// counts.
pub fn held() -> usize {
    table().iter().flatten().count()
}

fn find(owner: OwnerHandle) -> Option<usize> {
    table()
        .iter()
        .position(|a| a.is_some_and(|a| a.owner == owner))
}

/// Admit the owner `arg` names for a call to provider module `provider` by
/// a module of owner `by`: a new admission, or the one a repeat of the call
/// finds.
fn admit(arg: &[u8], by: OwnerHandle, provider: usize) -> Result<OwnerHandle, i32> {
    let Some(uid) = arg.get(..16) else {
        return Err(answer::INVALID);
    };
    let mut identity = [0u8; 16];
    identity.copy_from_slice(uid);
    if identity == [0u8; 16] {
        return Err(answer::INVALID);
    }
    if crate::kernel::workload::workload_graph::holds_identity(&identity) {
        return Err(answer::EXISTS);
    }
    let by_node = scheduler::owners().authority_of(by).is_node();
    if let Some(owner) = scheduler::owners().find_by_uid(identity) {
        if let Some(i) = find(owner) {
            let a = table()[i].unwrap_or_else(|| unreachable!());
            if a.settled || a.provider != provider {
                // Admitted and realised, or another provider's: one identity
                // is one workload.
                return Err(answer::EXISTS);
            }
            // The identical repeat of a call still out, or its continuation
            // by the node's authority.
            return if a.by == by || by_node {
                Ok(owner)
            } else {
                Err(answer::DENIED)
            };
        }
        if !scheduler::owners().authorize_admit(owner) {
            return Err(answer::DENIED);
        }
        let Some(slot) = table().iter().position(Option::is_none) else {
            return Err(answer::NO_MEMORY);
        };
        if !ledger::enforced_allows(POOL_SANDBOXES, (held() + 1) as u64) {
            ledger::deny_said(POOL_SANDBOXES, "at its enforced limit");
            return Err(answer::NO_MEMORY);
        }
        table()[slot] = Some(Admitted {
            owner,
            by,
            provider,
            allocated: false,
            answered: false,
            settled: false,
        });
        return Ok(owner);
    }
    if !ledger::enforced_allows(POOL_SANDBOXES, (held() + 1) as u64) {
        ledger::deny_said(POOL_SANDBOXES, "at its enforced limit");
        return Err(answer::NO_MEMORY);
    }
    let Some(slot) = table().iter().position(Option::is_none) else {
        return Err(answer::NO_MEMORY);
    };
    let Some(owner) = scheduler::owners_mut().alloc(identity) else {
        return Err(answer::NO_MEMORY);
    };
    scheduler::owners_mut().set_state(owner, OwnerState::Creating);
    table()[slot] = Some(Admitted {
        owner,
        by,
        provider,
        allocated: true,
        answered: false,
        settled: false,
    });
    Ok(owner)
}

/// Withdraw the admission at `i`: an owner it made is released through the
/// normal path (which forgets the admission, [`owner_released`]); a plan's
/// owner is only forgotten.
fn withdraw(i: usize) {
    let Some(a) = table()[i].take() else {
        return;
    };
    if a.allocated {
        if let Err(e) = scheduler::free_owner(a.owner) {
            crate::warn!(
                "[admission] owner slot {} could not be released ({e:?})",
                a.owner.slot
            );
        }
    }
}

/// Deliver `call` (an op that admits an owner, `arg` its record) to
/// provider module `provider`, admitting the owner first: the call is made
/// with the owner named ([`current`]), and an admission this call made is
/// withdrawn when the provider refuses it. `RETRY` (not yet answered)
/// keeps it for the repeat.
pub fn deliver(arg: &[u8], provider: usize, call: impl FnOnce() -> i32) -> i32 {
    let by = scheduler::caller_owner();
    let owner = match admit(arg, by, provider) {
        Ok(owner) => owner,
        Err(e) => return e,
    };
    // SAFETY: scheduler thread; restored below, so a nested call sees its
    // own.
    let saved = unsafe { core::ptr::addr_of_mut!(CURRENT).replace(Some(owner)) };
    let rc = call();
    // SAFETY: as above.
    unsafe { core::ptr::addr_of_mut!(CURRENT).write(saved) };
    if let Some(i) = find(owner) {
        if rc >= 0 {
            if let Some(a) = table()[i].as_mut() {
                a.answered = true;
            }
        } else if rc != answer::RETRY && table()[i].is_some_and(|a| !a.answered) {
            // Refused before any call was answered (a first call, or the
            // repeat that collects it): the work it was for will not be
            // done. A refusal of another CREATE of an identity whose work
            // is under way (EXISTS) leaves that work alone.
            withdraw(i);
        }
    }
    rc
}

/// The provider `provider` reports the workload of `owner` realised
/// (`rc == 0`) or failed (`rc` the negative answer). A `Creating` owner
/// becomes `Active`; a failed one this admission made is released through
/// the normal path. An owner the provider was never admitted for is
/// ignored.
pub fn settle(provider: usize, owner: OwnerHandle, rc: i32) {
    let Some(i) = find(owner) else {
        return;
    };
    let Some(a) = table()[i] else {
        return;
    };
    if a.provider != provider {
        return;
    }
    if rc == 0 {
        if a.allocated {
            scheduler::owners_mut().set_state(owner, OwnerState::Active);
        }
        if let Some(e) = table()[i].as_mut() {
            e.settled = true;
        }
        return;
    }
    crate::warn!(
        "[admission] owner slot {} generation {}: its workload could not be realised (rc={rc})",
        owner.slot,
        owner.generation
    );
    withdraw(i);
}

/// `owner` is released, by whatever path: its admission is over.
pub fn owner_released(owner: OwnerHandle) {
    if let Some(i) = find(owner) {
        table()[i] = None;
    }
}

/// Provider module `provider` is gone (its process ended or it was
/// stopped): every workload it ran went with it, so every admission it
/// held is withdrawn, an owner it made released.
pub fn provider_gone(provider: usize) {
    for i in 0..ADMITTED_MAX {
        if table()[i].is_some_and(|a| a.provider == provider) {
            withdraw(i);
        }
    }
}

/// Every admission is forgotten: the owners table was reset with the graph.
pub fn reset() {
    for a in table().iter_mut() {
        *a = None;
    }
}
