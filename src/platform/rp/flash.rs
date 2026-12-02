//! RP flash support.

pub mod store {
    //! Runtime parameter store — boot scan, merge, and flash hardware bridge.
    //!
    //! The store occupies the last 4KB sector of flash. At boot, `boot_scan()`
    //! reads the sector, and `runtime_params()` merges a module's matching
    //! entries over its compiled params (borrowed from flash) into
    //! `MERGE_BUFFER` before its `module_new()`. A module with no stored
    //! override is handed its compiled params in place, with no copy.
    //!
    //! The provisioning record (`flash_layout::PROVISION_SIZE` bytes below the
    //! data store) is read on the same boot path: a module whose params carry
    //! `${provision:<key>}` references has them resolved from it
    //! (`fluxor_contracts::provision::resolve`) into `MERGE_BUFFER` before its
    //! overrides are merged. The kernel never writes the record.
    //!
    //! Domain logic (store, delete, clear, compact) lives in the flash PIC module.
    //! The kernel provides raw flash erase/program bridge syscalls and a dispatch
    //! shim that forwards PARAM_STORE/DELETE/CLEAR_ALL to the flash module's
    //! registered dispatch function.

    use crate::abi::platform::rp::flash_layout;

    // ============================================================================
    // Constants
    // ============================================================================

    /// The board's partition (`chip::GRAPH_FLASH`).
    const LAYOUT: flash_layout::GraphFlash = crate::platform::chip::GRAPH_FLASH;
    const STORE_XIP: *const u8 = (flash_layout::XIP_BASE + LAYOUT.param_store) as *const u8;
    const SECTOR_SIZE: usize = flash_layout::PARAM_STORE_SIZE; // 4096
    const HEADER_SIZE: usize = 8;
    const ENTRY_HEADER_SIZE: usize = 4; // module_id + tag + flags + value_len
    const PAGE_SIZE: usize = 256;

    /// Most override entries tracked at boot.
    const MAX_OVERRIDES: usize = 32;

    /// Arena for copying override values from XIP into RAM.
    /// Used at boot so values survive any later flash writes.
    const OVERRIDE_ARENA_SIZE: usize = 368;

    // Entry flags
    const FLAG_TOMBSTONE: u8 = 0x01;
    const FLAG_CLEAR_ALL: u8 = 0x02;

    // ============================================================================
    // Static storage
    // ============================================================================

    /// Boot-time override table: populated by boot_scan(), consumed during merge.
    static mut BOOT_OVERRIDES: OverrideTable = OverrideTable::empty();

    /// Arena for override value copies (so they survive any later flash writes).
    static mut OVERRIDE_ARENA: [u8; OVERRIDE_ARENA_SIZE] = [0u8; OVERRIDE_ARENA_SIZE];
    static mut OVERRIDE_ARENA_OFFSET: usize = 0;

    /// Cached free offset within the sector (set by boot_scan).
    static mut FREE_OFFSET: usize = 0;

    /// Where a module's compiled params and its stored overrides are merged,
    /// one instance at a time. Only an instance that HAS an override is
    /// copied here; every other module borrows its params from flash. Sized
    /// from the silicon TOML (`[kernel] config_buffer_kb`).
    const MERGE_BUFFER_SIZE: usize = crate::kernel::config::MAX_MODULE_CONFIG_SIZE;
    static mut MERGE_BUFFER: [u8; MERGE_BUFFER_SIZE] = [0u8; MERGE_BUFFER_SIZE];

    /// The provisioning record's sector, XIP-mapped.
    const PROVISION_XIP: *const u8 = (flash_layout::XIP_BASE + LAYOUT.provision) as *const u8;

    /// The provisioning record, as `boot_scan` found it: `None` when the
    /// sector holds none that decodes. It points into XIP flash, which the
    /// kernel never writes.
    static mut PROVISION_RECORD: Option<fluxor_contracts::provision::Record<'static>> = None;

    /// Read the provisioning record once, at boot.
    fn provision_scan() {
        // SAFETY: the sector is XIP-mapped flash for the life of the
        // program and nothing on the board writes it; called once at boot,
        // before any module reads PROVISION_RECORD.
        unsafe {
            let sector =
                core::slice::from_raw_parts(PROVISION_XIP, flash_layout::PROVISION_SIZE as usize);
            let record = fluxor_contracts::provision::Record::decode(sector);
            match &record {
                Some(r) => crate::info!("[provision] record holds {} key(s)", r.len()),
                None if sector[..4] == [0xFF; 4] => {}
                None => crate::warn!(
                    "[provision] the provisioning record does not decode; none is used"
                ),
            }
            PROVISION_RECORD = record;
        }
    }

    /// Bytes the stored overrides for `module_id` add to its params: each
    /// entry's `[tag][len][value]`, plus a TLV header and the end marker.
    /// 0 when it has none.
    fn override_bytes(module_id: u8) -> usize {
        // SAFETY: BOOT_OVERRIDES is written once by boot_scan, before any
        // module is instantiated; this is a read on the instantiating core.
        unsafe {
            let table = &raw const BOOT_OVERRIDES;
            if !(*table).valid {
                return 0;
            }
            let mut bytes = 0usize;
            let mut i = 0;
            while i < (*table).count {
                let e = &(*table).entries[i];
                if e.module_id == module_id {
                    bytes += 2 + e.value_len as usize;
                }
                i += 1;
            }
            if bytes == 0 {
                0
            } else {
                // A v1 header and terminator the compiled params may lack
                // (`params_tlv::merge_room`).
                bytes + 4 + 2
            }
        }
    }

    /// The params a module is handed: its compiled params in place, or in
    /// `MERGE_BUFFER` its compiled params with its provisioned params
    /// resolved and then the stored overrides for `module_id` merged over
    /// them (`kernel::sys::hal::RuntimeParams`). `module_id` is `None` for a
    /// module the store cannot address, which has no override.
    pub fn runtime_params(
        module_id: Option<u8>,
        compiled: &[u8],
    ) -> crate::kernel::sys::hal::RuntimeParams {
        use crate::kernel::sys::hal::RuntimeParams;
        use fluxor_contracts::provision;
        let extra = module_id.map_or(0, override_bytes);
        let provisioned = provision::has_refs(compiled);
        if extra == 0 && !provisioned {
            return RuntimeParams::Compiled;
        }
        // SAFETY: written once by boot_scan, before any module is
        // instantiated; a read on the instantiating core.
        let record = unsafe { *core::ptr::addr_of!(PROVISION_RECORD) };
        let resolved = if provisioned {
            provision::resolved_bound(compiled, record.as_ref())
        } else {
            compiled.len()
        };
        let need = resolved + extra;
        if need > MERGE_BUFFER_SIZE {
            return RuntimeParams::TooLarge(need);
        }
        // SAFETY: one instantiation at a time on the scheduler core; the
        // previous merge's consumer has finished with the buffer (see
        // `RuntimeParams::Merged`). `need <= MERGE_BUFFER_SIZE` checked above.
        unsafe {
            let buf = core::ptr::addr_of_mut!(MERGE_BUFFER).cast::<u8>();
            let len = if provisioned {
                let out = core::slice::from_raw_parts_mut(buf, resolved);
                match provision::resolve(compiled, record.as_ref(), out) {
                    Ok(n) => n,
                    Err(why) => return RuntimeParams::unprovisioned(why),
                }
            } else {
                core::ptr::copy_nonoverlapping(compiled.as_ptr(), buf, compiled.len());
                compiled.len()
            };
            let len = match module_id {
                Some(id) if extra != 0 => merge_runtime_overrides(id, buf, len, len + extra),
                _ => len,
            };
            RuntimeParams::Merged(buf as *const u8, len)
        }
    }

    // ============================================================================
    // Override table (boot-time data)
    // ============================================================================

    #[derive(Clone, Copy)]
    struct OverrideEntry {
        module_id: u8,
        tag: u8,
        value_ptr: *const u8, // points into OVERRIDE_ARENA
        value_len: u8,
    }

    struct OverrideTable {
        entries: [OverrideEntry; MAX_OVERRIDES],
        count: usize,
        valid: bool,
    }

    impl OverrideTable {
        const fn empty() -> Self {
            Self {
                entries: [OverrideEntry {
                    module_id: 0,
                    tag: 0,
                    value_ptr: core::ptr::null(),
                    value_len: 0,
                }; MAX_OVERRIDES],
                count: 0,
                valid: false,
            }
        }
    }

    // ============================================================================
    // Boot scan — called once at startup
    // ============================================================================

    /// Scan the runtime store sector and populate BOOT_OVERRIDES.
    ///
    /// Reads via XIP (no flash write needed). Copies active override values
    /// into OVERRIDE_ARENA so they remain valid if flash is later modified.
    pub fn boot_scan() {
        provision_scan();
        // SAFETY: called once at boot before any module reads the override
        // table; OVERRIDE_ARENA / BOOT_OVERRIDES / FREE_OFFSET are owned by
        // this thread until boot_scan returns. STORE_XIP reads from the
        // XIP-mapped flash region.
        unsafe {
            OVERRIDE_ARENA_OFFSET = 0;
            BOOT_OVERRIDES = OverrideTable::empty();
            FREE_OFFSET = HEADER_SIZE;

            // Validate header magic
            let magic = read_u32(STORE_XIP);
            if magic != flash_layout::PARAM_STORE_MAGIC {
                // Virgin or corrupt sector — no overrides
                if magic == 0xFFFF_FFFF {
                    // Virgin sector, free_offset stays at start (no header yet)
                    FREE_OFFSET = 0;
                }
                return;
            }

            let version = *STORE_XIP.add(4);
            if version != flash_layout::PARAM_STORE_VERSION {
                crate::warn!("[flash_store] unknown version {version}");
                return;
            }

            // Walk entries, building last-writer-wins map
            // We process all entries to find the latest per (module_id, tag),
            // respecting tombstones and clear-all markers.
            let sector = STORE_XIP;
            let mut off = HEADER_SIZE;

            while off + ENTRY_HEADER_SIZE <= SECTOR_SIZE {
                let module_id = *sector.add(off);
                if module_id == 0xFF {
                    break; // free space
                }

                let tag = *sector.add(off + 1);
                let flags = *sector.add(off + 2);
                let value_len = *sector.add(off + 3) as usize;

                if off + ENTRY_HEADER_SIZE + value_len > SECTOR_SIZE {
                    crate::warn!("[flash_store] truncated entry at offset {off}");
                    break;
                }

                if flags & FLAG_CLEAR_ALL != 0 {
                    // Remove all entries for this module
                    remove_module_entries(module_id);
                } else if flags & FLAG_TOMBSTONE != 0 {
                    // Remove specific tag
                    remove_entry(module_id, tag);
                } else {
                    // Upsert: replace if exists, append if not
                    upsert_override(
                        module_id,
                        tag,
                        sector.add(off + ENTRY_HEADER_SIZE),
                        value_len as u8,
                    );
                }

                off += ENTRY_HEADER_SIZE + value_len;
            }

            FREE_OFFSET = off;
            {
                let p = &raw mut BOOT_OVERRIDES;
                (*p).valid = true;
            }

            let count = {
                let p = &raw const BOOT_OVERRIDES;
                (*p).count
            };
            if count > 0 {
                crate::info!(
                    "[flash_store] {} active overrides, free={}",
                    count,
                    SECTOR_SIZE - FREE_OFFSET
                );
            }
        }
    }

    unsafe fn remove_module_entries(module_id: u8) {
        let table = &raw mut BOOT_OVERRIDES;
        let mut i = 0;
        while i < (*table).count {
            if (*table).entries[i].module_id == module_id {
                // Swap-remove
                (*table).count -= 1;
                if i < (*table).count {
                    (*table).entries[i] = (*table).entries[(*table).count];
                }
            } else {
                i += 1;
            }
        }
    }

    unsafe fn remove_entry(module_id: u8, tag: u8) {
        let table = &raw mut BOOT_OVERRIDES;
        let mut i = 0;
        while i < (*table).count {
            if (*table).entries[i].module_id == module_id && (*table).entries[i].tag == tag {
                (*table).count -= 1;
                if i < (*table).count {
                    (*table).entries[i] = (*table).entries[(*table).count];
                }
                return;
            }
            i += 1;
        }
    }

    /// Copy value from XIP flash into OVERRIDE_ARENA and record in table.
    unsafe fn upsert_override(module_id: u8, tag: u8, src: *const u8, value_len: u8) {
        let len = value_len as usize;

        // Allocate from arena
        if OVERRIDE_ARENA_OFFSET + len > OVERRIDE_ARENA_SIZE {
            crate::warn!("[flash_store] override arena full, dropping override");
            return;
        }
        let dest = (&raw mut OVERRIDE_ARENA)
            .cast::<u8>()
            .add(OVERRIDE_ARENA_OFFSET);
        core::ptr::copy_nonoverlapping(src, dest, len);
        let value_ptr = dest as *const u8;
        OVERRIDE_ARENA_OFFSET += len;

        // Check if entry already exists (update in place)
        let table = &raw mut BOOT_OVERRIDES;
        let mut i = 0;
        while i < (*table).count {
            if (*table).entries[i].module_id == module_id && (*table).entries[i].tag == tag {
                // Note: old arena bytes become dead — acceptable waste, arena is large enough
                (*table).entries[i].value_ptr = value_ptr;
                (*table).entries[i].value_len = value_len;
                return;
            }
            i += 1;
        }

        // Append new entry
        if (*table).count < MAX_OVERRIDES {
            (*table).entries[(*table).count] = OverrideEntry {
                module_id,
                tag,
                value_ptr,
                value_len,
            };
            (*table).count += 1;
        }
    }

    // ============================================================================
    // Boot merge — called per module during instantiation
    // ============================================================================

    /// Merge runtime overrides for `module_id` into `param_buf`
    /// (`fluxor_contracts::params_tlv::merge_overrides`): each override entry is
    /// inserted before the basic section's terminator, so `parse_tlv()`'s
    /// last-writer-wins gives it precedence, and the terminator and every
    /// extended entry after it (certificates, keys, trust bundles) move up
    /// whole. A module with no compiled params gets a v1 header.
    ///
    /// `param_buf` points to `MERGE_BUFFER`, `param_len` is current length.
    /// Returns the new length.
    ///
    /// # Safety
    /// `param_buf` must point to a valid buffer of at least `max_len` bytes.
    pub unsafe fn merge_runtime_overrides(
        module_id: u8,
        param_buf: *mut u8,
        param_len: usize,
        max_len: usize,
    ) -> usize {
        let table = &raw const BOOT_OVERRIDES;
        if param_buf.is_null() || !(*table).valid || (*table).count == 0 {
            return param_len;
        }
        let all = &(*table).entries;
        let entries = &all[..(*table).count.min(MAX_OVERRIDES)];
        let mine = entries
            .iter()
            .filter(|e| e.module_id == module_id)
            .map(|e| {
                let v: &[u8] = if e.value_len == 0 || e.value_ptr.is_null() {
                    &[]
                } else {
                    // SAFETY: boot_scan copied each value into
                    // OVERRIDE_ARENA, which lives for the program.
                    core::slice::from_raw_parts(e.value_ptr, e.value_len as usize)
                };
                (e.tag, v)
            });
        if mine.clone().next().is_none() {
            return param_len;
        }
        let buf = core::slice::from_raw_parts_mut(param_buf, max_len);
        fluxor_contracts::params_tlv::merge_overrides(buf, param_len, mine).len
    }

    // ============================================================================
    // Raw flash bridge — thin kernel-side operations called by flash module
    // ============================================================================

    /// Bounds-check a flash offset against all regions writable via the raw
    /// bridge. Returns true when `offset` lies within the `size`-byte
    /// region starting at a known-writable sector.
    fn is_writable_sector(offset: u32, size: u32) -> bool {
        let end = offset.saturating_add(size);

        // Runtime parameter store — one sector.
        if offset >= LAYOUT.param_store && end <= LAYOUT.param_store + SECTOR_SIZE as u32 {
            return true;
        }

        // Data store — the sectors below it (`flash_rp`'s `store` output,
        // where a `key_vault` keeps its two record-image slots).
        if offset >= LAYOUT.data_store && end <= LAYOUT.data_store + flash_layout::DATA_STORE_SIZE {
            return true;
        }

        // Graph slots A and B — OTA-writable node images, as this board's flash
        // is partitioned. A board with no room for slots has none.
        if LAYOUT.slot_size == 0 {
            return false;
        }
        if offset >= LAYOUT.slot_a && end <= LAYOUT.slot_a + LAYOUT.slot_size {
            return true;
        }
        if offset >= LAYOUT.slot_b && end <= LAYOUT.slot_b + LAYOUT.slot_size {
            return true;
        }

        false
    }

    use crate::platform::rp::bootrom;

    /// Erase a 4KB sector. Validates the offset is sector-aligned and falls
    /// within a known writable region (`is_writable_sector`).
    pub fn raw_erase(offset: u32) -> i32 {
        if offset & (SECTOR_SIZE as u32 - 1) != 0 {
            return crate::kernel::sys::answer::INVALID;
        }
        if !is_writable_sector(offset, SECTOR_SIZE as u32) {
            return crate::kernel::sys::answer::INVALID;
        }
        // Resolve the bootrom entry points while flash is still up. Walking
        // the ROM table needs no flash, but doing it here means a bootrom
        // that does not publish one of these fails before anything is
        // disconnected, rather than after.
        let (Some(rom), Some(erase)) = (bootrom::FlashRom::resolve(), bootrom::erase_fn()) else {
            return crate::kernel::sys::answer::UNKNOWN_OP;
        };
        // SAFETY: offset alignment + writable-region check above;
        // `with_xip_detached` masks interrupts, parks the other core and
        // quiesces flash readers across the ROM-bootloader call.
        unsafe {
            match with_xip_detached(true, || flash_erase_sector(&rom, erase, offset)) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
    }

    /// Program a 256-byte page. Validates the offset falls within a known
    /// writable region (`is_writable_sector`).
    pub fn raw_program(offset: u32, page: &[u8]) -> i32 {
        if page.len() != PAGE_SIZE || !is_writable_sector(offset, PAGE_SIZE as u32) {
            return crate::kernel::sys::answer::INVALID;
        }
        // As `raw_erase`: resolved before anything is disconnected.
        let (Some(rom), Some(program)) = (bootrom::FlashRom::resolve(), bootrom::program_fn())
        else {
            return crate::kernel::sys::answer::UNKNOWN_OP;
        };
        // SAFETY: writable-region check above; `with_xip_detached` masks
        // interrupts, parks the other core and quiesces flash readers.
        // `page` holds exactly PAGE_SIZE readable bytes.
        unsafe {
            match with_xip_detached(true, || {
                flash_program_page(&rom, program, offset, page.as_ptr())
            }) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
    }

    // ============================================================================
    // Flash hardware operations (ROM bootloader calls)
    // ============================================================================

    /// Run `op`, which takes the QSPI pads or leaves execute-in-place mode,
    /// with nothing left that could fetch from flash meanwhile. Every such
    /// path goes through here: sector erase, page program and the BOOTSEL
    /// sideband read.
    ///
    /// In order, with interrupts masked throughout: the other core is parked
    /// in RAM between two of its module steps; every DMA channel reading from
    /// flash is waited out; `op` runs; the other core is released. The time
    /// all of it took is the kernel's, not the stepping module's, so this
    /// core's step deadline moves past it instead of firing the moment
    /// interrupts return.
    ///
    /// Only core 0 detaches XIP: called on another core, the detach is
    /// handed to core 0 and the caller waits for it, parked in RAM while
    /// core 0 runs it.
    ///
    /// Refused, with nothing detached: `WRONG_MODE` from an interrupt handler;
    /// `BUSY` when the other core did not reach a park point within its
    /// step's deadline, or a DMA channel reading flash did not finish within
    /// the quiesce limit. Each bound is a refusal the caller sees, never a
    /// wait without end.
    ///
    /// `flushes_cache` says `op` empties the execute-in-place cache (an
    /// erase or a program does; the BOOTSEL read does not): the code both
    /// cores run next is then fetched from flash again, and each core's
    /// steps are allowed that refill once on top of their deadlines.
    ///
    /// # Safety
    /// `op` and everything it calls lie in RAM and restore XIP before
    /// returning.
    pub(super) unsafe fn with_xip_detached<R>(
        flushes_cache: bool,
        op: impl FnOnce() -> R,
    ) -> Result<R, i32> {
        let mut op = Some(op);
        let mut answer = None;
        // SAFETY: the caller's contract, passed on; `op` runs at most once.
        unsafe {
            detached(flushes_cache, &mut || {
                answer = op.take().map(|run| run());
            })
        }?;
        answer.ok_or(crate::kernel::sys::answer::BUSY)
    }

    /// [`with_xip_detached`] for an operation that answers nothing: the one
    /// body every caller shares.
    ///
    /// # Safety
    /// As [`with_xip_detached`].
    #[inline(never)]
    unsafe fn detached(flushes_cache: bool, op: &mut dyn FnMut()) -> Result<(), i32> {
        use crate::kernel::sys::answer;
        use crate::platform::rp::dma::{quiesce_flash_readers, QUIESCE_LIMIT};

        // An interrupt handler would wait on a pass.
        if crate::arch::cortex_m::in_handler_mode() {
            return Err(answer::WRONG_MODE);
        }
        // Only core 0 takes execute-in-place away: another core hands it
        // the detach and waits for it, parking in RAM for it like any core
        // core 0 detaches under.
        #[cfg(feature = "smp")]
        if crate::platform::chip::core_id() != 0 {
            let rc = crate::kernel::exec::domains::delegate(&mut || {
                // SAFETY: the caller's contract, passed on; core 0 runs it.
                match unsafe { detached(flushes_cache, &mut *op) } {
                    Ok(()) => 0,
                    Err(e) => e,
                }
            });
            return if rc == 0 { Ok(()) } else { Err(rc) };
        }
        // The operation is the kernel's time, not the step's.
        let held = crate::kernel::exec::step_guard::kernel_time();
        let outcome = crate::arch::cortex_m::interrupt_free(|| {
            #[cfg(feature = "smp")]
            crate::platform::rp::trail::mark_on(0, crate::platform::rp::trail::Point::XipPark, 0);
            #[cfg(feature = "smp")]
            let parked = match crate::platform::rp::core1::park_for_xip_detach() {
                Ok(parked) => parked,
                Err(_) => return Err(Refusal::OtherCore),
            };
            // Refuse rather than detach underneath a live read. The wait is
            // bounded so a stuck channel is reported here rather than
            // presenting as a hang.
            let r = if quiesce_flash_readers(QUIESCE_LIMIT) {
                // An erase or a program holds interrupts for longer than a
                // DMA scan list may take to come round: its armed entries
                // go back to fill first, so none is sent twice. The lists
                // read RAM, so nothing above waited on them.
                if flushes_cache {
                    crate::platform::rp::providers::dma_lists_disarm_all();
                }
                #[cfg(feature = "smp")]
                crate::platform::rp::trail::mark_on(
                    0,
                    crate::platform::rp::trail::Point::XipOp,
                    u32::from(flushes_cache),
                );
                op();
                Ok(())
            } else {
                Err(Refusal::DmaReader)
            };
            #[cfg(feature = "smp")]
            if parked {
                crate::platform::rp::core1::release_after_xip_detach();
            }
            #[cfg(feature = "smp")]
            crate::platform::rp::trail::mark_on(
                0,
                crate::platform::rp::trail::Point::XipDone,
                u32::from(parked),
            );
            if r.is_ok() && flushes_cache {
                crate::platform::rp::step_guard::xip_cache_flushed();
            }
            r
        });
        drop(held);
        outcome.map_err(|why| {
            match why {
                #[cfg(feature = "smp")]
                Refusal::OtherCore => crate::warn!(
                    "[flash] core 1 did not park within its step deadline; XIP detach refused"
                ),
                Refusal::DmaReader => {
                    crate::warn!("[flash] a DMA channel is still reading flash; XIP detach refused")
                }
            }
            answer::BUSY
        })
    }

    /// Why [`with_xip_detached`] detached nothing.
    enum Refusal {
        /// The other core did not park in time.
        #[cfg(feature = "smp")]
        OtherCore,
        /// A DMA channel reading flash did not finish in time.
        DmaReader,
    }

    /// Copy boot2 into a RAM buffer and return a callable function pointer.
    ///
    /// RP2040: boot2 lives at flash offset 0 (XIP 0x10000000). Must be copied
    ///         before flash_exit_xip() since flash is inaccessible after that.
    /// RP2350: boot2 is shadowed in BOOTRAM (0x400e_0000), always readable.
    #[inline(always)]
    pub(super) unsafe fn copy_boot2(buf: &mut [u32; 256 / 4]) -> unsafe extern "C" fn() {
        core::ptr::copy_nonoverlapping(
            crate::platform::chip::BOOT2_SRC as *const u8,
            buf.as_mut_ptr() as *mut u8,
            256,
        );
        let fn_ptr = (buf.as_ptr() as *const u8).offset(1);
        core::mem::transmute(fn_ptr)
    }

    /// Erase one 4KB sector at the given flash offset.
    ///
    /// # Safety
    /// Must be called within `with_xip_detached`.
    #[inline(never)]
    #[link_section = ".data.ram_func"]
    unsafe fn flash_erase_sector(rom: &bootrom::FlashRom, erase: bootrom::EraseFn, offset: u32) {
        let mut boot2 = [0u32; 256 / 4];
        // SAFETY: RP2040 must copy boot2 out of flash before flash goes away;
        // RP2350 reads it from BOOTRAM. Either way it happens first.
        let boot2_fn = unsafe { copy_boot2(&mut boot2) };

        crate::arch::atomic::compiler_fence(crate::arch::atomic::Ordering::SeqCst);

        // SAFETY: every pointer here was resolved before flash was
        // disconnected, and this function is in RAM (`.data.ram_func`), so it
        // remains executable while XIP is down. boot2_fn restores XIP.
        unsafe {
            (rom.connect)();
            (rom.exit_xip)();
            erase(
                offset,
                SECTOR_SIZE,
                crate::platform::chip::FLASH_ERASE_BLOCK_SIZE,
                crate::platform::chip::FLASH_ERASE_CMD,
            );
            (rom.flush_cache)();
            boot2_fn();
        }
    }

    /// Program one 256-byte page at the given flash offset.
    ///
    /// `data` must point to exactly 256 bytes in SRAM.
    ///
    /// # Safety
    /// Must be called within `with_xip_detached`.
    #[inline(never)]
    #[link_section = ".data.ram_func"]
    unsafe fn flash_program_page(
        rom: &bootrom::FlashRom,
        program: bootrom::ProgramFn,
        offset: u32,
        data: *const u8,
    ) {
        let mut boot2 = [0u32; 256 / 4];
        // SAFETY: as `flash_erase_sector`.
        let boot2_fn = unsafe { copy_boot2(&mut boot2) };

        crate::arch::atomic::compiler_fence(crate::arch::atomic::Ordering::SeqCst);

        // SAFETY: as `flash_erase_sector`; `data` is a caller-validated
        // PAGE_SIZE buffer in SRAM, which it must be — it cannot be in flash.
        unsafe {
            (rom.connect)();
            (rom.exit_xip)();
            program(offset, data, PAGE_SIZE);
            (rom.flush_cache)();
            boot2_fn();
        }
    }

    // ============================================================================
    // Helpers
    // ============================================================================

    /// Read a u32 from an unaligned pointer (little-endian).
    unsafe fn read_u32(ptr: *const u8) -> u32 {
        u32::from_le_bytes([*ptr, *ptr.add(1), *ptr.add(2), *ptr.add(3)])
    }
}

pub mod xip_lock {
    //! Kernel resource locking and flash sideband operations.
    //!
    //! Provides exclusive access to named critical resources (e.g., FLASH_XIP)
    //! and sideband operations that require exclusive resource access.
    //!
    //! The resource lock is a lightweight CAS-based mechanism. Under the
    //! cooperative scheduler, contention only arises when a module holds a lock
    //! across step() boundaries (which is discouraged for FLASH_XIP), or when
    //! modules on two cores ask at once.
    //!
    //! Flash sideband operations (e.g., BOOTSEL button read) use an atomic
    //! lock-read-unlock pattern: acquire FLASH_XIP, perform the operation with
    //! interrupts disabled, release. The QSPI CS read technique follows the
    //! same approach as the pico-sdk.

    use crate::arch::atomic::{AtomicU16, AtomicU32, AtomicU8, Ordering};
    use crate::kernel::exec::scheduler::{ModuleId, MAX_MODULES, NO_MODULE};
    use crate::kernel::sys::answer;

    /// Maximum number of lockable resources.
    const MAX_RESOURCES: usize = 4;

    /// Free / no owner marker.
    const OWNER_FREE: ModuleId = NO_MODULE;

    /// Who takes a lock: the module being stepped, or, in kernel context,
    /// `MAX_MODULES` — an owner of its own, never mistaken for a free slot.
    fn lock_owner() -> ModuleId {
        crate::kernel::exec::scheduler::current_module_index().min(MAX_MODULES) as ModuleId
    }

    /// Resource IDs (must match abi::resource_id).
    const RESOURCE_FLASH_XIP: usize = 0;

    /// Resource lock slot.
    struct ResourceSlot {
        /// Owner module index, or OWNER_FREE if unlocked.
        owner: AtomicU16,
    }

    impl ResourceSlot {
        const fn new() -> Self {
            Self {
                owner: AtomicU16::new(OWNER_FREE),
            }
        }
    }

    static RESOURCE_SLOTS: [ResourceSlot; MAX_RESOURCES] =
        [const { ResourceSlot::new() }; MAX_RESOURCES];

    // ============================================================================
    // Public API
    // ============================================================================

    /// Attempt to lock a resource. Returns lock handle (= resource_id) or BUSY.
    pub fn try_lock(resource_id: u8) -> i32 {
        let idx = resource_id as usize;
        if idx >= MAX_RESOURCES {
            return answer::INVALID;
        }
        let owner = lock_owner();
        match RESOURCE_SLOTS[idx].owner.compare_exchange(
            OWNER_FREE,
            owner,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => idx as i32,
            Err(_) => answer::BUSY,
        }
    }

    /// Unlock a resource. handle = resource_id returned from try_lock.
    pub fn unlock(handle: i32) -> i32 {
        if handle < 0 || handle as usize >= MAX_RESOURCES {
            return answer::INVALID;
        }
        let slot = &RESOURCE_SLOTS[handle as usize];
        let owner = lock_owner();
        match slot
            .owner
            .compare_exchange(owner, OWNER_FREE, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => 0,
            Err(_) => answer::INVALID, // Not the owner
        }
    }

    /// Reset all resource locks. Called on graph teardown / reload.
    pub fn reset_all() {
        for slot in &RESOURCE_SLOTS {
            slot.owner.store(OWNER_FREE, Ordering::Release);
        }
    }

    /// Flash sideband: read QSPI CS pin (BOOTSEL button).
    ///
    /// This operation internally acquires FLASH_XIP for the duration of the
    /// register manipulation (~4000 cycles with interrupts disabled).
    ///
    /// Rate-limited: the actual QMI direct-mode read happens at most every
    /// BOOTSEL_POLL_INTERVAL_MS milliseconds. Intermediate calls return the
    /// cached result. This prevents rapid QMI direct-mode cycling from
    /// disrupting XIP cache coherence during CYW43 firmware loading.
    ///
    /// Returns 0 (not pressed) or 1 (pressed), or RETRY if resource busy.
    pub fn flash_sideband_read_cs() -> i32 {
        // Rate-limit: only do the expensive QMI read every N calls.
        // At 1ms tick rate, 20 calls ≈ 20ms — plenty fast for button debounce.
        const BOOTSEL_POLL_DIVISOR: u32 = 20;
        static CALL_COUNT: AtomicU32 = AtomicU32::new(0);
        static CACHED_RESULT: AtomicU8 = AtomicU8::new(0);

        let count = CALL_COUNT.fetch_add(1, Ordering::Relaxed);
        if !count.is_multiple_of(BOOTSEL_POLL_DIVISOR) {
            return CACHED_RESULT.load(Ordering::Relaxed) as i32;
        }

        let owner = lock_owner();
        let slot = &RESOURCE_SLOTS[RESOURCE_FLASH_XIP];

        // Atomic short-term lock: try-lock, do the read, then unlock.
        // If already locked by someone else, return RETRY.
        let prev =
            slot.owner
                .compare_exchange(OWNER_FREE, owner, Ordering::AcqRel, Ordering::Acquire);
        let was_free = prev.is_ok();
        let already_ours = prev == Err(owner);

        if !was_free && !already_ours {
            return answer::RETRY;
        }

        let result = read_bootsel();

        // Only unlock if we acquired it in this call
        if was_free {
            slot.owner.store(OWNER_FREE, Ordering::Release);
        }

        // Cache for rate-limited intermediate reads
        if result >= 0 {
            CACHED_RESULT.store(result as u8, Ordering::Relaxed);
        }

        result
    }

    // ============================================================================
    // Low-level BOOTSEL read
    // ============================================================================

    /// Read the BOOTSEL button state.
    ///
    /// Temporarily disconnects flash and samples the QSPI SS pad as a GPIO
    /// input, from RAM, through `store::with_xip_detached`.
    ///
    /// Returns 0 (not pressed) or 1 (pressed), or the answer of a refused
    /// detach: a read that never ran samples nothing.
    fn read_bootsel() -> i32 {
        use crate::platform::chip;

        // SAFETY: the RAM-resident routine briefly releases the flash chip
        // select to read the QSPI SS pad and restores it before returning.
        let sio_hi_sample =
            match unsafe { super::store::with_xip_detached(false, || read_bootsel_io_qspi().1) } {
                Ok(sample) => sample,
                Err(e) => return e,
            };

        // BOOTSEL is active-low: pressed when the QSPI SS bit is LOW.
        if (sio_hi_sample >> chip::BOOTSEL_QSPI_SS_BIT) & 1 == 0 {
            1
        } else {
            0
        }
    }

    // ============================================================================
    // RAM-resident BOOTSEL IO read
    // ============================================================================

    /// Temporarily release flash CS and sample QSPI SS as GPIO input.
    ///
    /// All register addresses and values come from the silicon TOML via
    /// chip_generated.rs. The algorithm is identical for RP2040 (XIP_SSI disable)
    /// and RP2350 (QMI direct mode) — only the addresses/values differ.
    ///
    /// # Safety
    /// Must be called within a critical section with flash DMA idle.
    #[inline(never)]
    #[link_section = ".data.ram_func"]
    unsafe fn read_bootsel_io_qspi() -> (u32, u32) {
        use crate::platform::chip;

        // Save originals
        let orig_ctrl = core::ptr::read_volatile(chip::BOOTSEL_CTRL_ADDR as *const u32);
        let orig_release = core::ptr::read_volatile(chip::BOOTSEL_FLASH_RELEASE_ADDR as *const u32);
        let orig_pad = core::ptr::read_volatile(chip::BOOTSEL_PAD_ADDR as *const u32);

        // Release flash CS (disable XIP_SSI on RP2040, enter QMI direct mode on RP2350)
        core::ptr::write_volatile(
            chip::BOOTSEL_FLASH_RELEASE_ADDR as *mut u32,
            chip::BOOTSEL_FLASH_RELEASE_VALUE,
        );
        // Configure pad: OD=1, IE=1, PUE=1, SCHMITT=1
        core::ptr::write_volatile(chip::BOOTSEL_PAD_ADDR as *mut u32, chip::BOOTSEL_PAD_VALUE);
        // IO control: output disable + SIO funcsel
        core::ptr::write_volatile(
            chip::BOOTSEL_CTRL_ADDR as *mut u32,
            chip::BOOTSEL_CTRL_VALUE,
        );

        // Settle delay (~4000 cycles)
        core::arch::asm!("dsb", options(nomem, nostack, preserves_flags));
        for _ in 0..1000u32 {
            core::arch::asm!("nop", options(nomem, nostack, preserves_flags));
        }

        // Sample
        let status = core::ptr::read_volatile(chip::BOOTSEL_STATUS_ADDR as *const u32);
        let sio_hi = core::ptr::read_volatile(chip::BOOTSEL_GPIO_HI_ADDR as *const u32);

        // Restore (ctrl first, pad, flash release last)
        core::ptr::write_volatile(chip::BOOTSEL_CTRL_ADDR as *mut u32, orig_ctrl);
        core::ptr::write_volatile(chip::BOOTSEL_PAD_ADDR as *mut u32, orig_pad);
        core::ptr::write_volatile(chip::BOOTSEL_FLASH_RELEASE_ADDR as *mut u32, orig_release);

        core::arch::asm!("dsb", options(nomem, nostack, preserves_flags));
        core::arch::asm!("isb", options(nomem, nostack, preserves_flags));

        (status, sio_hi)
    }
}

/// The flash device's unique ID, which is the chip's on RP2040.
///
/// RP2040 has no ID in silicon; the SDK's `pico_get_unique_board_id` and the
/// bootrom's PICOBOOT both report the flash's RUID, and picotool matches a
/// board by it. Reading it is a flash command, so it runs the way an erase
/// does: from RAM, interrupts off, DMA quiesced, flash out of XIP, and boot2
/// to restore XIP afterwards.
#[cfg(feature = "chip-rp2040")]
pub mod unique_id {
    use crate::platform::chip;
    use crate::platform::rp::bootrom;

    const ID_BYTES: usize = 8;
    /// Command, dummy bytes, then the ID: one byte in for every byte out.
    const FRAME: usize = 1 + chip::FLASH_UID_DUMMY_BYTES + ID_BYTES;
    /// Polls of SR.RFNE per byte before the transfer is abandoned. A byte
    /// takes a few hundred cycles at the ROM's SSI clock; a count this large
    /// only ends a wait on an SSI that is not clocking at all, which would
    /// otherwise hang with interrupts off.
    const RX_POLL_LIMIT: u32 = 100_000;

    /// Read the ID, or `None` if the flash did not answer.
    ///
    /// Call before anything else can be reading flash through DMA or the
    /// second core: once at boot, before the device stack and the graph.
    pub fn read() -> Option<u64> {
        use crate::platform::rp::dma::{quiesce_flash_readers, QUIESCE_LIMIT};

        let rom = bootrom::FlashRom::resolve()?;
        let mut rx = [0u8; FRAME];
        let complete = crate::arch::cortex_m::interrupt_free(|| {
            if !quiesce_flash_readers(QUIESCE_LIMIT) {
                return false;
            }
            // SAFETY: interrupts are off and no DMA channel reads flash;
            // `transfer` is RAM-resident and restores XIP before returning.
            unsafe { transfer(&rom, &mut rx) }
        });
        if !complete {
            return None;
        }
        let id = rx[FRAME - ID_BYTES..]
            .iter()
            .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
        // A floating bus reads all ones, a held one all zeros; neither is an ID.
        if id == 0 || id == u64::MAX {
            return None;
        }
        Some(id)
    }

    /// Clock one RUID frame through XIP_SSI with chip select held low.
    ///
    /// Returns false if the SSI stopped answering part-way; XIP is restored
    /// either way.
    ///
    /// # Safety
    /// Interrupts off and flash DMA idle, as for an erase.
    #[inline(never)]
    #[link_section = ".data.ram_func"]
    unsafe fn transfer(rom: &bootrom::FlashRom, rx: &mut [u8; FRAME]) -> bool {
        let mut boot2 = [0u32; 256 / 4];
        // SAFETY: boot2 is copied out of flash before flash goes away.
        let boot2_fn = unsafe { super::store::copy_boot2(&mut boot2) };

        crate::arch::atomic::compiler_fence(crate::arch::atomic::Ordering::SeqCst);

        let dr0 = chip::FLASH_UID_SSI_DR0_ADDR as *mut u32;
        let sr = chip::FLASH_UID_SSI_SR_ADDR as *const u32;
        let rfne = 1u32 << chip::FLASH_UID_SSI_SR_RFNE_BIT;
        let mut complete = true;

        // SAFETY: every pointer was resolved before flash was disconnected,
        // and this function is in RAM. `exit_xip` leaves the SSI in 8-bit
        // standard SPI, transmit-and-receive; `flush_cache` hands chip select
        // back to the SSI (it clears OUTOVER) and boot2 restores XIP.
        unsafe {
            (rom.connect)();
            (rom.exit_xip)();
            ss_force(chip::FLASH_UID_SS_OUTOVER_LOW);
            for (i, slot) in rx.iter_mut().enumerate() {
                let out = if i == 0 {
                    u32::from(chip::FLASH_UID_CMD)
                } else {
                    0
                };
                core::ptr::write_volatile(dr0, out);
                let mut polls = 0u32;
                while core::ptr::read_volatile(sr) & rfne == 0 {
                    polls += 1;
                    if polls == RX_POLL_LIMIT {
                        complete = false;
                        break;
                    }
                }
                if !complete {
                    break;
                }
                *slot = core::ptr::read_volatile(dr0) as u8;
            }
            ss_force(chip::FLASH_UID_SS_OUTOVER_HIGH);
            (rom.flush_cache)();
            boot2_fn();
        }
        complete
    }

    /// Drive QSPI_SS through its OUTOVER field.
    ///
    /// # Safety
    /// Only between `exit_xip` and `flush_cache`, from RAM.
    #[inline(always)]
    unsafe fn ss_force(value: u32) {
        let ctrl = chip::FLASH_UID_SS_CTRL_ADDR as *mut u32;
        // SAFETY: a fixed IO_QSPI register from the silicon TOML.
        unsafe {
            let cur = core::ptr::read_volatile(ctrl);
            core::ptr::write_volatile(ctrl, (cur & !chip::FLASH_UID_SS_OUTOVER_MASK) | value);
        }
    }
}
