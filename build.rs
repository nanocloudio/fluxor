//! Build script for fluxor
//!
//! Stages the target-specific linker script from `linker/` and generates
//! chip_generated.rs from the silicon TOML [kernel] section.

use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// The domain-to-core map's rules, shared with the kernel and the graph
/// builder.
use fluxor_contracts::core_map;

/// The RP timer ownership rules, shared with the kernel's host tests.
#[path = "src/platform/rp/timer_ledger.rs"]
mod timer_ledger;

/// The reader of a target's `[power]` section, shared with the tools, which
/// check every target of the catalog with it.
#[path = "tools/src/target_power.rs"]
mod target_power;

// ============================================================================
// TOML schema (only the [kernel] section)
// ============================================================================

#[derive(Deserialize)]
struct SiliconToml {
    kernel: Option<KernelConfig>,
    peripherals: Option<PeripheralConfig>,
    memory: Option<MemoryToml>,
    isolation: Option<IsolationToml>,
}

/// `[smp]`: the cores that run a domain loop and the core of each domain.
#[derive(Deserialize)]
struct SmpToml {
    cores: u8,
    domain_cores: Vec<u8>,
    secondary_stack: Option<SecondaryStackToml>,
}

/// The second core's stack: its base, its size and the kernel's share of it
/// under a module.
#[derive(Deserialize)]
struct SecondaryStackToml {
    size_kb: u32,
    reserve_kb: u32,
}

/// Only `[smp]`, for the targets whose other sections the kernel build does
/// not read.
#[derive(Deserialize)]
struct SmpOnly {
    smp: Option<SmpToml>,
}

/// The `[isolation]` facts the RP protection backend compiles against. The
/// tools parse the whole section; the kernel needs only how regions are
/// drawn and how many there are, and checks the count against `MPU_TYPE`.
#[derive(Deserialize)]
struct IsolationToml {
    region_model: Option<String>,
    regions: Option<u8>,
    device_ranges: Option<Vec<DeviceRangeToml>>,
    peripheral_gate: Option<PeripheralGateToml>,
}

/// ACCESSCTRL: the peripheral registers the kernel makes privileged-only.
#[derive(Deserialize)]
struct PeripheralGateToml {
    base: String,
    first: String,
    last: String,
}

/// A peripheral block a gated driver's device window may lie in.
#[derive(Deserialize)]
struct DeviceRangeToml {
    base: String,
    size: String,
    gate: Option<String>,
}

#[derive(Deserialize)]
struct MemoryToml {
    ram_size: String,
    flash_base: Option<String>,
    flash_size: Option<String>,
    /// Flash the kernel keeps for itself at the bottom, which the graph-slot
    /// partition (`flash_layout::graph_flash`) leaves it.
    kernel_flash_reserve: Option<String>,
    /// The flash's erase unit and program page: the partition aligns every
    /// region to the first, and `flash_rp`'s data store serves blocks of it.
    flash_erase_size: Option<String>,
    flash_program_size: Option<String>,
    /// The fastest SCK the flash's continuous quad read runs at, Hz, and
    /// where flash reads past the cache: a silicon with a QMI has both.
    flash_read_hz: Option<u32>,
    flash_uncached_base: Option<String>,
    /// The bootrom's size, mapped from zero.
    rom_size: Option<String>,
}

// Board TOML — the board facts this script generates (`board_generated.rs`).
#[derive(Deserialize)]
struct BoardToml {
    board: BoardMeta,
    platform: Option<BoardPlatform>,
    hardware: Option<BoardHardware>,
    kernel: Option<BoardKernel>,
    console: Option<BoardConsole>,
    seal: Option<BoardSeal>,
}

/// `[seal]`: what the image does about the board's sealing key.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoardSeal {
    /// A provisioning image: a blank OTP seal page gets a fresh key and its
    /// permanent lock at first use. Irreversible per board; a runtime image
    /// only reads the key.
    provision_otp: bool,
}

/// `[board]`: which die (or host runtime) the board stands on.
#[derive(Deserialize)]
struct BoardMeta {
    silicon: Option<String>,
    host: Option<String>,
}

/// `[console]` in a board TOML: the board's console and what it admits.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoardConsole {
    /// `"open"`: a host's reset-interface request reboots the board (into
    /// BOOTSEL or to flash) with no further check, the development posture
    /// picotool needs. `"closed"`, or absent: such a request is refused.
    bootsel_reset: Option<String>,
    /// The console UART's register block, where the board wires one the
    /// kernel drives (the Pi 5's RP1 UART0).
    uart_base: Option<String>,
}

/// `[kernel]` in a board TOML: kernel behaviour the board fixes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoardKernel {
    tick: Option<BoardTick>,
    /// The step deadline on this machine, where it differs from its
    /// target's (an emulator runs guest code an order of magnitude slower
    /// than the silicon the target's figure is sized for).
    step_deadline_us: Option<u32>,
    memory: Option<BoardKernelMemory>,
    mmio: Option<BoardKernelMmio>,
    thermal: Option<BoardThermal>,
}

/// `[kernel.memory]`: where the board's firmware loads the kernel and which
/// DRAM the kernel may take, as a bcm2712 board's firmware leaves it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoardKernelMemory {
    /// The link and load address of the kernel image.
    ram_origin: String,
    /// Where the kernel's own RAM (image, `.bss`, stack) must end.
    ram_ceiling: String,
    /// The lowest address the DRAM zone may start at.
    zone_floor: String,
    /// One past the highest address the boot tables map as DRAM.
    dram_top: String,
    /// The zone, and the DRAM gigabytes, of the fixed map a boot falls back
    /// to when the device tree cannot be read.
    fixed_zone: [String; 2],
    fixed_dram_gbs: [u32; 2],
}

/// `[kernel.mmio]`: the gigabytes of device address space the board puts
/// behind the kernel.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoardKernelMmio {
    /// Gigabytes the kernel reaches at EL1 while an isolated module's table
    /// is installed.
    kernel_gb: Vec<u32>,
    /// The device apertures (`[first, end)` gigabytes) the boot tables map.
    device_aperture_gbs: Vec<[u32; 2]>,
}

/// `[kernel.thermal]`: the board's cooling at boot.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoardThermal {
    /// `"full"`: the active cooler runs at full duty from boot, so a
    /// sustained load is not confounded by thermal throttling. `"off"`, or
    /// absent: the kernel leaves the cooler as the firmware left it.
    fan: String,
}

/// `[kernel.tick]`: the bcm2712 tick's optional mechanism, off unless the
/// board turns it on.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct BoardTick {
    /// The per-core timer re-arms to an absolute `cval` deadline rather
    /// than a relative `tval`.
    #[serde(default)]
    absolute_rearm: bool,
}

#[derive(Deserialize)]
struct BoardHardware {
    xosc: Option<BoardXosc>,
    console_uart: Option<BoardConsoleUart>,
    flash: Option<BoardFlash>,
    clock: Option<BoardClock>,
}

/// `[hardware.clock]`: the system clock the board runs its die at, within
/// the range the silicon admits (`sys_hz` up to `overclock_sys_hz`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoardClock {
    sys_hz: u32,
}

/// The flash a board fits: the die has none of its own, and boards over one
/// silicon differ (a Pico W 2 MB, a Pico 2 W 4 MB, larger boards 16 MB).
#[derive(Deserialize)]
struct BoardFlash {
    size: String,
    /// The board's flash part, where it differs from the silicon's default.
    erase_size: Option<String>,
    program_size: Option<String>,
    read_hz: Option<u32>,
}

#[derive(Deserialize)]
struct BoardConsoleUart {
    tx_pin: u8,
    rx_pin: u8,
    baud: u32,
}

#[derive(Deserialize)]
struct BoardXosc {
    hz: u32,
}

#[derive(Deserialize)]
struct BoardPlatform {
    pcie: Option<BoardPcie>,
}

#[derive(Deserialize)]
struct BoardPcie {
    #[serde(default)]
    aliases: Vec<PcieAliasEntry>,
}

#[derive(Deserialize)]
struct PcieAliasEntry {
    name: String,
    root: String,
    bus: u8,
    dev: u8,
    func: u8,
}

/// Per-silicon resource counts. Generated
/// so a driver bounds itself by a declared number rather than a literal that
/// happens to suit one die.
#[derive(Deserialize, Default)]
struct PeripheralConfig {
    dma_channels: Option<u8>,
    dma_ctrl_trig: Option<std::collections::BTreeMap<String, Vec<u32>>>,
    dma_chan_abort_offset: Option<String>,
    pio_count: Option<u8>,
    spi_bases: Option<Vec<String>>,
    spi_dreq: Option<Vec<Vec<u8>>>,
    i2c_bases: Option<Vec<String>>,
    i2c_dreq: Option<Vec<Vec<u8>>>,
    uart_bases: Option<Vec<String>>,
    uart_dreq: Option<Vec<Vec<u8>>>,
    adc_base: Option<String>,
    pio0_base: Option<String>,
    uart0_base: Option<String>,
    resets_uart0_bit: Option<u32>,
    resets_io_bank0_bit: Option<u32>,
    resets_pads_bank0_bit: Option<u32>,
    resets_base: Option<String>,
    resets_usbctrl_bit: Option<u32>,
    irq_count: Option<u32>,
    dma_irq_lines: Option<[u16; 2]>,
    resets_release_mask: Option<String>,
    resets_required_mask: Option<String>,
    resets_pll_sys_bit: Option<u32>,
    resets_pll_usb_bit: Option<u32>,
    rosc_base: Option<String>,
    rosc_randombit_offset: Option<String>,
    trng_base: Option<String>,
    pwm_slices: Option<u8>,
    pwm_base: Option<String>,
    xosc_base: Option<String>,
    pll_sys_base: Option<String>,
    pll_usb_base: Option<String>,
    clocks_clk_usb_ctrl_offset: Option<String>,
    clocks_base: Option<String>,
    clocks_fc0_offset: Option<String>,
    io_bank0_base: Option<String>,
    pads_bank0_base: Option<String>,
    sio_gpio_out_base: Option<String>,
    sio_gpio_oe_base: Option<String>,
    sio_reg_stride: Option<String>,
    sio_bank_stride: Option<String>,
    dma_trans_count_mode: Option<Vec<u32>>,
    dma_base: Option<String>,
    xip_ctrl_base: Option<String>,
    /// The QSPI memory interface, where the silicon has one (RP2350).
    qmi_base: Option<String>,
}

#[derive(Deserialize)]
struct KernelConfig {
    watchdog_ctrl: String,
    psm_wdsel: String,
    psm_wdsel_mask: String,
    boot2_src: String,
    kernel_pool_kb: u32,
    state_arena_kb: u32,
    buffer_arena_kb: u32,
    ram_static_max_kb: u32,
    kernel_stack_reserve_kb: u32,
    sys_hz: u32,
    overclock_sys_hz: Option<u32>,
    usb_hz: u32,
    /// The fastest system clock the default core voltage supports.
    default_voltage_max_hz: u32,
    /// Watchdog counter ticks per microsecond of timeout.
    watchdog_ticks_per_us: u32,
    timers: TimerLedger,
    flash_erase_block_size: String,
    flash_erase_cmd: String,
    bootsel: BootselConfig,
    /// RP2040 only: its unique ID lives in the flash device.
    flash_unique_id: Option<FlashUniqueIdConfig>,
}

/// One alarm and its single named owner.
#[derive(Deserialize)]
struct TimerAlarm {
    index: u8,
    owner: String,
    irq: u16,
}

/// Per-silicon timer ownership. Every alarm on the monotonic instance has
/// exactly one owner; the build rejects overlap rather than leaving it to a
/// comment that can go stale — as a prose claim about which alarms are free
/// in `step_guard.rs` did, which measurement showed reserved only alarm 0.
#[derive(Deserialize)]
struct TimerLedger {
    monotonic: String,
    monotonic_base: String,
    ticks_base: Option<String>,
    timer_intr_offset: String,
    timer_inte_offset: String,
    alarms: Vec<TimerAlarm>,
    provider_alarms: Vec<u8>,
    foreign_instance: String,
    foreign_alarms: Vec<u8>,
    /// A second core's own instance, where the die runs a domain on one.
    secondary: Option<String>,
    secondary_base: Option<String>,
    secondary_alarms: Option<Vec<TimerAlarm>>,
}

#[derive(Deserialize)]
struct BootselConfig {
    qspi_ss_bit: u8,
    flash_release_addr: String,
    flash_release_value: String,
    pad_addr: String,
    pad_value: String,
    ctrl_addr: String,
    ctrl_value: String,
    status_addr: String,
    gpio_hi_addr: String,
}

/// Reading the flash device's unique ID over XIP_SSI (RP2040).
#[derive(Deserialize)]
struct FlashUniqueIdConfig {
    ssi_dr0_addr: String,
    ssi_sr_addr: String,
    ssi_sr_rfne_bit: u8,
    ss_ctrl_addr: String,
    ss_outover_mask: String,
    ss_outover_low: String,
    ss_outover_high: String,
    cmd: String,
    dummy_bytes: u8,
}

// ============================================================================
// Hex parsing
// ============================================================================

fn parse_hex(s: &str) -> u32 {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).expect(s)
    } else {
        s.parse::<u32>().expect(s)
    }
}

// ============================================================================
// Code generation
// ============================================================================

/// The `LENGTH` of the `RAM` region in a linker memory map, in bytes.
fn linker_ram_bytes(script: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(script).ok()?;
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("RAM ") || l.starts_with("RAM:"))?;
    let len = line
        .split("LENGTH")
        .nth(1)?
        .trim_start_matches([' ', '='])
        .trim();
    let (digits, scale) = match len.strip_suffix('K') {
        Some(d) => (d, 1024),
        None => match len.strip_suffix('M') {
            Some(d) => (d, 1024 * 1024),
            None => (len, 1),
        },
    };
    digits.trim().parse::<u32>().ok().map(|n| n * scale)
}

fn emit_const(gen: &mut String, name: &str, ty: &str, val: &str) {
    gen.push_str(&format!("pub const {name}: {ty} = {val};\n"));
}

/// `DEVICE_RANGES`: the peripheral blocks a device window may lie in. The
/// kernel refuses a window outside them even when the composer admitted it.
fn emit_device_ranges(gen: &mut String, isolation: Option<&IsolationToml>) {
    let hex64 = |s: &str| {
        let h = s
            .trim_start_matches("0x")
            .trim_start_matches("0X")
            .replace('_', "");
        u64::from_str_radix(&h, 16).unwrap_or_else(|_| panic!("device_ranges: '{s}' is not hex"))
    };
    let ranges: Vec<String> = isolation
        .and_then(|i| i.device_ranges.as_ref())
        .into_iter()
        .flatten()
        .map(|r| format!("(0x{:x}, 0x{:x})", hex64(&r.base), hex64(&r.size)))
        .collect();
    emit_const(
        gen,
        "DEVICE_RANGES",
        "&[(u64, u64)]",
        &format!("&[{}]", ranges.join(", ")),
    );
}

fn emit_hex_const(gen: &mut String, name: &str, hex_str: &str) {
    let v = parse_hex(hex_str);
    gen.push_str(&format!("pub const {name}: u32 = {v:#010X};\n"));
}

fn generate_chip_rs(
    k: &KernelConfig,
    is_rp2040: bool,
    p: &PeripheralConfig,
    ram_bytes: u32,
) -> String {
    let dma_channels = p.dma_channels.expect("dma_channels");
    let mut g = String::from("// Auto-generated by build.rs from silicon TOML — do not edit\n\n");

    emit_hex_const(&mut g, "WATCHDOG_CTRL", &k.watchdog_ctrl);
    emit_hex_const(&mut g, "PSM_WDSEL", &k.psm_wdsel);
    emit_hex_const(&mut g, "PSM_WDSEL_MASK", &k.psm_wdsel_mask);
    emit_hex_const(&mut g, "BOOT2_SRC", &k.boot2_src);
    g.push('\n');

    // The kernel's one static pool: each graph's plan splits it between the
    // kernel tables, the buffer arena and the state arena. A pool that cannot
    // hold the default arenas beside each other plans no graph the composer
    // admits; one past the static-RAM ceiling could never link inside it.
    assert!(
        k.kernel_pool_kb >= k.state_arena_kb + k.buffer_arena_kb,
        "kernel_pool_kb ({}) cannot hold state_arena_kb + buffer_arena_kb ({})",
        k.kernel_pool_kb,
        k.state_arena_kb + k.buffer_arena_kb
    );
    assert!(
        k.kernel_pool_kb < k.ram_static_max_kb,
        "kernel_pool_kb ({}) leaves the kernel no static RAM under ram_static_max_kb ({})",
        k.kernel_pool_kb,
        k.ram_static_max_kb
    );
    // The pool and the ring sizes are kernel facts (`emit_kernel_facts`).

    // The kernel stack: what the RAM region leaves above the static-RAM
    // ceiling, and the part of it the kernel keeps for its own frames at a
    // module call. The composer admits the deepest module against the
    // difference; the scheduler fences each step at it.
    let stack_budget = ram_bytes
        .checked_sub(k.ram_static_max_kb * 1024)
        .expect("ram_static_max_kb exceeds the RAM region");
    let reserve = k.kernel_stack_reserve_kb * 1024;
    assert!(
        reserve < stack_budget,
        "kernel_stack_reserve_kb leaves no stack for a module"
    );
    emit_const(
        &mut g,
        "KERNEL_STACK_BUDGET",
        "usize",
        &format!("{stack_budget}"),
    );
    emit_const(
        &mut g,
        "KERNEL_STACK_RESERVE",
        "usize",
        &format!("{reserve}"),
    );

    assert_eq!(
        k.usb_hz, 48_000_000,
        "USB requires exactly 48 MHz; this silicon declares {} Hz",
        k.usb_hz
    );
    emit_const(&mut g, "USB_CLK_HZ", "u32", &format!("{}", k.usb_hz));
    assert!(
        k.default_voltage_max_hz >= k.sys_hz,
        "default_voltage_max_hz ({}) is below the production sys_hz ({})",
        k.default_voltage_max_hz,
        k.sys_hz
    );
    emit_const(
        &mut g,
        "DEFAULT_VOLTAGE_MAX_HZ",
        "u32",
        &format!("{}", k.default_voltage_max_hz),
    );
    assert!(
        matches!(k.watchdog_ticks_per_us, 1 | 2),
        "watchdog_ticks_per_us {} is not an RP watchdog's",
        k.watchdog_ticks_per_us
    );
    emit_const(
        &mut g,
        "WATCHDOG_TICKS_PER_US",
        "u32",
        &format!("{}", k.watchdog_ticks_per_us),
    );

    // ── Timer ownership ledger ───────────────────────────────────────
    // The build rejects overlap. An alarm with two owners is a fault that
    // shows up as one subsystem's deadline silently cancelling another's,
    // which is close to undiagnosable on hardware and trivial to catch here.
    let t = &k.timers;
    let mut claimed: std::collections::BTreeMap<u8, String> = Default::default();
    for a in &t.alarms {
        assert!(
            a.index < 4,
            "{} alarm {} is out of range: RP timers have 4 alarms (0-3)",
            t.monotonic,
            a.index
        );
        if let Some(prev) = claimed.insert(a.index, a.owner.clone()) {
            panic!(
                "{} alarm {} is claimed by both '{}' and '{}'",
                t.monotonic, a.index, prev, a.owner
            );
        }
    }
    for idx in &t.provider_alarms {
        assert!(
            *idx < 4,
            "{} provider alarm {idx} is out of range (0-3)",
            t.monotonic
        );
        if let Some(prev) = claimed.insert(*idx, "timer provider".to_string()) {
            panic!(
                "{} alarm {idx} is offered to the timer provider but already owned by '{prev}'",
                t.monotonic
            );
        }
    }
    // The external time driver's reservation only collides when it is on the
    // same instance — which on RP2040 it is, there being only one.
    if t.foreign_instance == t.monotonic {
        for idx in &t.foreign_alarms {
            if let Some(prev) = claimed.get(idx) {
                panic!(
                    "{} alarm {idx} is reserved by the external time driver but also owned by '{prev}'",
                    t.monotonic
                );
            }
        }
    }
    // IRQ lines must be distinct: two owners on one line cannot tell whose
    // deadline fired.
    let mut irqs: std::collections::BTreeMap<u16, String> = Default::default();
    for a in &t.alarms {
        if let Some(prev) = irqs.insert(a.irq, a.owner.clone()) {
            panic!(
                "IRQ {} is shared by '{}' and '{}'; each alarm owner needs its own line",
                a.irq, prev, a.owner
            );
        }
    }

    // A second core's instance joins the same ledger: its alarms are checked
    // with the monotonic instance's as one set, so an alarm, a reserved
    // alarm or an NVIC line claimed on both sides is refused here.
    let secondary_alarms = t.secondary_alarms.as_deref().unwrap_or(&[]);
    if let Some(secondary) = &t.secondary {
        assert!(
            *secondary != t.monotonic,
            "[kernel.timers] secondary is the monotonic instance {secondary}; a second core \
             needs a timer of its own"
        );
        assert!(
            t.secondary_base.is_some() && !secondary_alarms.is_empty(),
            "[kernel.timers] secondary = {secondary} needs secondary_base and secondary_alarms"
        );
    } else {
        assert!(
            t.secondary_base.is_none() && secondary_alarms.is_empty(),
            "[kernel.timers] secondary_base and secondary_alarms need `secondary`"
        );
    }
    // Instance numbers for the shared rules: 0 the monotonic instance, 1 the
    // secondary, 2 a foreign instance that is neither.
    let instance_of = |name: &str| -> u8 {
        if name == t.monotonic {
            0
        } else if t.secondary.as_deref() == Some(name) {
            1
        } else {
            2
        }
    };
    let claims: Vec<(timer_ledger::Claim, String)> = t
        .alarms
        .iter()
        .map(|a| (0u8, t.monotonic.as_str(), a))
        .chain(
            secondary_alarms
                .iter()
                .map(|a| (1u8, t.secondary.as_deref().unwrap_or(""), a)),
        )
        .map(|(instance, name, a)| {
            (
                timer_ledger::Claim {
                    instance,
                    alarm: a.index,
                    irq: a.irq,
                },
                format!("{name} alarm {} ('{}', IRQ {})", a.index, a.owner, a.irq),
            )
        })
        .collect();
    let reserved: Vec<timer_ledger::Reserved> = t
        .foreign_alarms
        .iter()
        .map(|&alarm| timer_ledger::Reserved {
            instance: instance_of(&t.foreign_instance),
            alarm,
        })
        .chain(
            t.provider_alarms
                .iter()
                .map(|&alarm| timer_ledger::Reserved { instance: 0, alarm }),
        )
        .collect();
    let only: Vec<timer_ledger::Claim> = claims.iter().map(|(c, _)| *c).collect();
    if let Err(e) = timer_ledger::check(&only, &reserved) {
        use timer_ledger::LedgerError as E;
        match e {
            E::AlarmOutOfRange { claim } => {
                panic!(
                    "{} is out of range: RP timers have 4 alarms (0-3)",
                    claims[claim].1
                )
            }
            E::AlarmClaimedTwice { first, second } => panic!(
                "{} and {} claim one alarm",
                claims[first].1, claims[second].1
            ),
            E::AlarmReserved { claim } => panic!(
                "{} is reserved: the external time driver's or the timer provider's",
                claims[claim].1
            ),
            E::IrqShared { first, second } => panic!(
                "{} and {} share an NVIC line; each alarm owner needs its own",
                claims[first].1, claims[second].1
            ),
        }
    }

    emit_const(
        &mut g,
        "TIMER_MONOTONIC",
        "&str",
        &format!("{:?}", t.monotonic),
    );
    // Resource count, not a literal: RP2350 has 16 DMA channels and RP2040
    // has 12, and a mask that assumes the larger hands out channels the
    // smaller die does not implement.
    assert!(
        dma_channels > 0 && dma_channels <= 16,
        "dma_channels {dma_channels} is outside the RP range"
    );
    emit_const(&mut g, "DMA_CHANNELS", "u8", &format!("{dma_channels}"));

    // The CTRL_TRIG field layout is silicon data, not a constant. RP2350
    // inserted INCR_READ_REV and INCR_WRITE_REV at bits 5 and 7, moving every
    // field above bit 4 up by two. A field written at the other chip's
    // position does not fault — it lands in a neighbour, so the transfer is
    // configured wrongly and simply never completes.
    let ctrl = p
        .dma_ctrl_trig
        .as_ref()
        .unwrap_or_else(|| panic!("[peripherals.dma_ctrl_trig] is required"));
    // A transcription error that overlaps two fields is the one that costs
    // days on hardware, so it fails the build instead.
    let mut occupied: u32 = 0;
    for (name, spec) in ctrl {
        assert_eq!(
            spec.len(),
            2,
            "dma_ctrl_trig.{name} must be [lsb, width], got {spec:?}"
        );
        let (lsb, width) = (spec[0], spec[1]);
        assert!(
            width >= 1 && lsb + width <= 32,
            "dma_ctrl_trig.{name} = [{lsb}, {width}] does not fit in 32 bits"
        );
        let mask = (((1u64 << width) - 1) << lsb) as u32;
        assert!(
            occupied & mask == 0,
            "dma_ctrl_trig.{name} = [{lsb}, {width}] overlaps a field already claimed"
        );
        occupied |= mask;
        let up = name.to_uppercase();
        emit_const(
            &mut g,
            &format!("DMA_CTRL_{up}_LSB"),
            "u32",
            &format!("{lsb}"),
        );
        emit_const(
            &mut g,
            &format!("DMA_CTRL_{up}_WIDTH"),
            "u32",
            &format!("{width}"),
        );
    }
    assert!(
        ctrl.contains_key("busy"),
        "dma_ctrl_trig must declare `busy`; the flash quiesce polls it"
    );

    // SIO lays its two GPIO banks out differently on the two chips — RP2040
    // contiguous per bank, RP2350 interleaved — so both strides are silicon
    // data. A wrong stride addresses a real register, just not the intended
    // one: the pin in the other bank, or OE where OUT was meant.
    for (name, value) in [
        ("PIO0_BASE", &p.pio0_base),
        ("RESETS_BASE", &p.resets_base),
        ("UART0_BASE", &p.uart0_base),
        ("ROSC_BASE", &p.rosc_base),
        ("ROSC_RANDOMBIT_OFFSET", &p.rosc_randombit_offset),
        ("PWM_BASE", &p.pwm_base),
        ("CLOCKS_BASE", &p.clocks_base),
        ("XOSC_BASE", &p.xosc_base),
        ("PLL_SYS_BASE", &p.pll_sys_base),
        ("PLL_USB_BASE", &p.pll_usb_base),
        ("CLOCKS_CLK_USB_CTRL_OFFSET", &p.clocks_clk_usb_ctrl_offset),
        ("CLOCKS_FC0_OFFSET", &p.clocks_fc0_offset),
        ("IO_BANK0_BASE", &p.io_bank0_base),
        ("PADS_BANK0_BASE", &p.pads_bank0_base),
        ("SIO_GPIO_OUT_BASE", &p.sio_gpio_out_base),
        ("SIO_GPIO_OE_BASE", &p.sio_gpio_oe_base),
        ("SIO_REG_STRIDE", &p.sio_reg_stride),
        ("SIO_BANK_STRIDE", &p.sio_bank_stride),
    ] {
        emit_hex_const(
            &mut g,
            name,
            value
                .as_deref()
                .unwrap_or_else(|| panic!("[peripherals] {name} is required")),
        );
    }

    // A label for the built image, surfaced by the RP runtime's USB
    // report. Flashing is manual; without it, a drag-and-drop that did not
    // take is indistinguishable from a change that did not work.
    println!("cargo:rerun-if-env-changed=FLUXOR_IMAGE_TAG");

    let uart_reset = p
        .resets_uart0_bit
        .unwrap_or_else(|| panic!("[peripherals] resets_uart0_bit is required"));
    assert!(
        uart_reset < 32,
        "resets_uart0_bit {uart_reset} is not a bit"
    );
    emit_const(&mut g, "RESETS_UART0_BIT", "u32", &format!("{uart_reset}"));

    for (key, value, name) in [
        (
            "resets_io_bank0_bit",
            p.resets_io_bank0_bit,
            "RESETS_IO_BANK0_BIT",
        ),
        (
            "resets_pads_bank0_bit",
            p.resets_pads_bank0_bit,
            "RESETS_PADS_BANK0_BIT",
        ),
    ] {
        let bit = value.unwrap_or_else(|| panic!("[peripherals] {key} is required"));
        assert!(bit < 32, "{key} {bit} is not a bit");
        emit_const(&mut g, name, "u32", &format!("{bit}"));
    }

    let usb_reset = p
        .resets_usbctrl_bit
        .unwrap_or_else(|| panic!("[peripherals] resets_usbctrl_bit is required"));
    assert!(
        usb_reset < 32,
        "resets_usbctrl_bit {usb_reset} is not a bit"
    );
    emit_const(&mut g, "RESETS_USBCTRL_BIT", "u32", &format!("{usb_reset}"));

    let irqs = p
        .irq_count
        .unwrap_or_else(|| panic!("[peripherals] irq_count is required"));
    // Armv6-M fixes the NVIC at 32 external interrupts; Armv7-M and Armv8-M
    // architect up to 240. Checking against the wider bound alone would let
    // an RP2040-class TOML declare a table longer than its NVIC can index,
    // which is space wasted rather than a fault, but the number is also what
    // the vector table is built from and it should mean something.
    let target = std::env::var("TARGET").unwrap_or_default();
    let architected_max = if target.starts_with("thumbv6m") {
        32
    } else {
        240
    };
    assert!(
        (1..=architected_max).contains(&irqs),
        "irq_count {irqs} is outside the NVIC range architected for {target}"
    );
    emit_const(&mut g, "IRQ_COUNT", "usize", &format!("{irqs}"));
    let dma_lines = p
        .dma_irq_lines
        .unwrap_or_else(|| panic!("[peripherals] dma_irq_lines is required"));
    assert!(
        dma_lines.iter().all(|&l| u32::from(l) < irqs),
        "dma_irq_lines {dma_lines:?} lie past irq_count {irqs}"
    );
    emit_const(
        &mut g,
        "DMA_IRQ_LINES",
        "[u16; 2]",
        &format!("{dma_lines:?}"),
    );

    let release = p
        .resets_release_mask
        .as_deref()
        .unwrap_or_else(|| panic!("[peripherals] resets_release_mask is required"));
    let release_bits = u32::from_str_radix(release.trim_start_matches("0x"), 16)
        .unwrap_or_else(|_| panic!("resets_release_mask {release} is not hex"));
    assert!(
        release_bits != 0,
        "resets_release_mask is empty: no peripheral would ever leave reset"
    );
    emit_const(
        &mut g,
        "RESETS_RELEASE_MASK",
        "u32",
        &format!("0x{release_bits:08x}"),
    );

    let required = p
        .resets_required_mask
        .as_deref()
        .unwrap_or_else(|| panic!("[peripherals] resets_required_mask is required"));
    let required_bits = u32::from_str_radix(required.trim_start_matches("0x"), 16)
        .unwrap_or_else(|_| panic!("resets_required_mask {required} is not hex"));
    assert!(
        required_bits & !release_bits == 0,
        "resets_required_mask names bits the release mask never clears"
    );
    emit_const(
        &mut g,
        "RESETS_REQUIRED_MASK",
        "u32",
        &format!("0x{required_bits:08x}"),
    );

    // Both PLLs' reset bits. Required, not optional: a PLL left in reset
    // accepts every configuration write and locks to none of them, so a
    // build that cannot name these has no way to bring the clock tree up.
    for (field, value, name) in [
        (
            "resets_pll_sys_bit",
            p.resets_pll_sys_bit,
            "RESETS_PLL_SYS_BIT",
        ),
        (
            "resets_pll_usb_bit",
            p.resets_pll_usb_bit,
            "RESETS_PLL_USB_BIT",
        ),
    ] {
        let bit = value.unwrap_or_else(|| panic!("[peripherals] {field} is required"));
        assert!(bit < 32, "{field} {bit} is not a bit");
        emit_const(&mut g, name, "u32", &format!("{bit}"));
    }

    // Present only where the hardware is. RP2040 has no TRNG, so naming one
    // must fail to build rather than silently fall back to the ring
    // oscillator and keep calling the result a hardware CSPRNG.
    if let Some(trng) = &p.trng_base {
        emit_hex_const(&mut g, "TRNG_BASE", trng);
    }

    // RP2040 has two PIO instances and RP2350 has three. The syscall bridge
    // accepted index 2 on both, and the RP2040 index mapping sent it to PIO0
    // rather than refusing — so a request for a PIO that is not there
    // reconfigured the one already driving something else.
    let pio_count = p
        .pio_count
        .unwrap_or_else(|| panic!("[peripherals] pio_count is required"));
    assert!(
        (2..=3).contains(&pio_count),
        "pio_count {pio_count} is outside the RP range"
    );
    emit_const(&mut g, "PIO_COUNT", "u8", &format!("{pio_count}"));

    // The buses the raw bridges drive: each bus's register block and the
    // [tx, rx] DREQs that pace DMA from it, by bus number. A bus the die
    // does not have is `None`, so no index reaches another block.
    for (what, bases, dreq) in [
        ("SPI", &p.spi_bases, &p.spi_dreq),
        ("I2C", &p.i2c_bases, &p.i2c_dreq),
        ("UART", &p.uart_bases, &p.uart_dreq),
    ] {
        let lower = what.to_ascii_lowercase();
        let bases = bases
            .as_ref()
            .unwrap_or_else(|| panic!("[peripherals] {lower}_bases is required"));
        let dreq = dreq
            .as_ref()
            .unwrap_or_else(|| panic!("[peripherals] {lower}_dreq is required"));
        assert_eq!(
            bases.len(),
            dreq.len(),
            "{lower}_bases and {lower}_dreq differ in length"
        );
        emit_const(
            &mut g,
            &format!("{what}_COUNT"),
            "u8",
            &format!("{}", bases.len()),
        );
        g.push_str(&format!(
            "/// The register block of {what} bus `bus`.\npub const fn {lower}_base(bus: u8) -> Option<usize> {{\n    match bus {{\n"
        ));
        for (i, b) in bases.iter().enumerate() {
            g.push_str(&format!("        {i} => Some({:#010X}),\n", parse_hex(b)));
        }
        g.push_str("        _ => None,\n    }\n}\n");
        g.push_str(&format!(
            "/// The DMA DREQs of {what} bus `bus`, as (tx, rx).\npub const fn {lower}_dreq(bus: u8) -> Option<(u8, u8)> {{\n    match bus {{\n"
        ));
        for (i, d) in dreq.iter().enumerate() {
            assert_eq!(d.len(), 2, "{lower}_dreq entries are [tx, rx]");
            g.push_str(&format!("        {i} => Some(({}, {})),\n", d[0], d[1]));
        }
        g.push_str("        _ => None,\n    }\n}\n");
    }
    emit_hex_const(
        &mut g,
        "ADC_BASE",
        p.adc_base
            .as_deref()
            .unwrap_or_else(|| panic!("[peripherals] adc_base is required")),
    );

    // RP2040 has 8 PWM slices and RP2350 has 12. The bound is per silicon
    // rather than the wider of the two: a slice index the die does not
    // implement is a write into nothing, accepted and lost.
    let pwm_slices = p
        .pwm_slices
        .unwrap_or_else(|| panic!("[peripherals] pwm_slices is required"));
    assert!(
        pwm_slices > 0 && pwm_slices <= 12,
        "pwm_slices {pwm_slices} is outside the RP range"
    );
    emit_const(&mut g, "PWM_SLICES", "u8", &format!("{pwm_slices}"));

    // Not the same on both chips: RP2040 0x444, RP2350 0x464. Aborting the
    // wrong register does nothing visible until the channel that should have
    // stopped keeps writing.
    emit_hex_const(
        &mut g,
        "DMA_CHAN_ABORT_OFFSET",
        p.dma_chan_abort_offset
            .as_deref()
            .unwrap_or_else(|| panic!("[peripherals] dma_chan_abort_offset is required")),
    );
    // Present only where the register actually has the field, so a build for
    // the chip without it cannot silently write into the top of the count.
    if let Some(m) = &p.dma_trans_count_mode {
        assert_eq!(m.len(), 2, "dma_trans_count_mode must be [lsb, width]");
        emit_const(
            &mut g,
            "DMA_TRANS_COUNT_MODE_LSB",
            "u32",
            &format!("{}", m[0]),
        );
        emit_const(
            &mut g,
            "DMA_TRANS_COUNT_MODE_WIDTH",
            "u32",
            &format!("{}", m[1]),
        );
    }
    emit_hex_const(
        &mut g,
        "DMA_BASE",
        p.dma_base
            .as_deref()
            .unwrap_or_else(|| panic!("[peripherals] dma_base is required")),
    );
    emit_hex_const(
        &mut g,
        "XIP_CTRL_BASE",
        p.xip_ctrl_base
            .as_deref()
            .unwrap_or_else(|| panic!("[peripherals] xip_ctrl_base is required")),
    );
    if let Some(qmi) = &p.qmi_base {
        emit_hex_const(&mut g, "QMI_BASE", qmi);
    }

    emit_hex_const(&mut g, "MONOTONIC_BASE", &t.monotonic_base);
    emit_hex_const(&mut g, "TIMER_INTR_OFFSET", &t.timer_intr_offset);
    emit_hex_const(&mut g, "TIMER_INTE_OFFSET", &t.timer_inte_offset);
    // RP2040 has no TICKS block; its timer runs off the watchdog's own tick.
    // Absent rather than zero, so a caller cannot accidentally poke address 0.
    if let Some(ticks) = &t.ticks_base {
        emit_hex_const(&mut g, "TICKS_BASE", ticks);
    }
    for a in &t.alarms {
        let up = a.owner.to_uppercase();
        emit_const(
            &mut g,
            &format!("TIMER_ALARM_{up}"),
            "u8",
            &format!("{}", a.index),
        );
        emit_const(
            &mut g,
            &format!("TIMER_IRQ_{up}"),
            "u16",
            &format!("{}", a.irq),
        );
    }
    if let (Some(secondary), Some(base)) = (&t.secondary, &t.secondary_base) {
        emit_const(&mut g, "SECONDARY_TIMER", "&str", &format!("{secondary:?}"));
        emit_hex_const(&mut g, "SECONDARY_TIMER_BASE", base);
        for a in secondary_alarms {
            let up = a.owner.to_uppercase();
            emit_const(
                &mut g,
                &format!("SECONDARY_TIMER_ALARM_{up}"),
                "u8",
                &format!("{}", a.index),
            );
            emit_const(
                &mut g,
                &format!("SECONDARY_TIMER_IRQ_{up}"),
                "u16",
                &format!("{}", a.irq),
            );
        }
        for owner in ["step_guard", "scheduler", "module_timer"] {
            assert!(
                secondary_alarms.iter().any(|a| a.owner == owner),
                "[kernel.timers] secondary_alarms names no '{owner}' alarm"
            );
        }
    }
    g.push('\n');

    emit_hex_const(&mut g, "FLASH_ERASE_BLOCK_SIZE", &k.flash_erase_block_size);
    let cmd = parse_hex(&k.flash_erase_cmd) as u8;
    emit_const(&mut g, "FLASH_ERASE_CMD", "u8", &format!("{cmd:#04X}"));
    g.push('\n');

    let b = &k.bootsel;
    emit_const(
        &mut g,
        "BOOTSEL_QSPI_SS_BIT",
        "u32",
        &format!("{}", b.qspi_ss_bit),
    );
    emit_hex_const(&mut g, "BOOTSEL_FLASH_RELEASE_ADDR", &b.flash_release_addr);
    emit_hex_const(
        &mut g,
        "BOOTSEL_FLASH_RELEASE_VALUE",
        &b.flash_release_value,
    );
    emit_hex_const(&mut g, "BOOTSEL_PAD_ADDR", &b.pad_addr);
    emit_hex_const(&mut g, "BOOTSEL_PAD_VALUE", &b.pad_value);
    emit_hex_const(&mut g, "BOOTSEL_CTRL_ADDR", &b.ctrl_addr);
    emit_hex_const(&mut g, "BOOTSEL_CTRL_VALUE", &b.ctrl_value);
    emit_hex_const(&mut g, "BOOTSEL_STATUS_ADDR", &b.status_addr);
    emit_hex_const(&mut g, "BOOTSEL_GPIO_HI_ADDR", &b.gpio_hi_addr);
    g.push('\n');

    if let Some(u) = &k.flash_unique_id {
        emit_hex_const(&mut g, "FLASH_UID_SSI_DR0_ADDR", &u.ssi_dr0_addr);
        emit_hex_const(&mut g, "FLASH_UID_SSI_SR_ADDR", &u.ssi_sr_addr);
        emit_const(
            &mut g,
            "FLASH_UID_SSI_SR_RFNE_BIT",
            "u32",
            &format!("{}", u.ssi_sr_rfne_bit),
        );
        emit_hex_const(&mut g, "FLASH_UID_SS_CTRL_ADDR", &u.ss_ctrl_addr);
        emit_hex_const(&mut g, "FLASH_UID_SS_OUTOVER_MASK", &u.ss_outover_mask);
        emit_hex_const(&mut g, "FLASH_UID_SS_OUTOVER_LOW", &u.ss_outover_low);
        emit_hex_const(&mut g, "FLASH_UID_SS_OUTOVER_HIGH", &u.ss_outover_high);
        let cmd = parse_hex(&u.cmd) as u8;
        emit_const(&mut g, "FLASH_UID_CMD", "u8", &format!("{cmd:#04X}"));
        emit_const(
            &mut g,
            "FLASH_UID_DUMMY_BYTES",
            "usize",
            &format!("{}", u.dummy_bytes),
        );
        g.push('\n');
    }

    emit_const(
        &mut g,
        "IS_RP2040",
        "bool",
        if is_rp2040 { "true" } else { "false" },
    );

    g
}

// ============================================================================
// Main
// ============================================================================

/// Exactly one supported target family per build invocation. Resolved from
/// cargo feature flags. Anything that doesn't match maps to a clear error so
/// silent fall-through (e.g. wasm builds picking up RP linker artifacts) can't
/// occur.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Platform {
    /// A process host: the `targets/host/*.toml` with `[kernel] process =
    /// true` whose first `[build] cargo_features` entry is the active
    /// feature. The host is found from the catalog, never named here.
    Process {
        feature: String,
        toml: String,
    },
    HostWasm,
    HostUefi,
    Bcm2712,
    Rp2040,
    Rp2350,
}

/// Every process host the catalog declares: `(its platform feature, its
/// target TOML)`, in path order.
fn process_hosts() -> Vec<(String, String)> {
    let mut paths: Vec<PathBuf> = fs::read_dir("targets/host")
        .map(|d| d.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    paths.sort();
    println!("cargo:rerun-if-changed=targets/host");
    let mut out = Vec::new();
    for p in paths {
        if p.extension().is_none_or(|x| x != "toml") {
            continue;
        }
        let path = p.to_string_lossy().replace('\\', "/");
        let Ok(text) = fs::read_to_string(&p) else {
            continue;
        };
        let Ok(doc) = toml::from_str::<toml::Table>(&text) else {
            continue;
        };
        let process = doc
            .get("kernel")
            .and_then(|k| k.get("process"))
            .and_then(toml::Value::as_bool)
            .unwrap_or(false);
        let feature = doc
            .get("build")
            .and_then(|b| b.get("cargo_features"))
            .and_then(toml::Value::as_array)
            .and_then(|a| a.first())
            .and_then(toml::Value::as_str);
        if let (true, Some(f)) = (process, feature) {
            out.push((f.to_string(), path));
        }
    }
    out
}

/// The cargo env var that reports `feature` active.
fn feature_env(feature: &str) -> String {
    format!(
        "CARGO_FEATURE_{}",
        feature.to_ascii_uppercase().replace('-', "_")
    )
}

fn detect_platform() -> Platform {
    let hosts = process_hosts();
    let mut candidates: Vec<(String, Platform)> = vec![
        ("chip-rp2040".into(), Platform::Rp2040),
        ("chip-rp2350b".into(), Platform::Rp2350),
        ("chip-bcm2712".into(), Platform::Bcm2712),
        ("host-wasm".into(), Platform::HostWasm),
        ("host-uefi".into(), Platform::HostUefi),
    ];
    for (feature, toml) in &hosts {
        candidates.push((
            feature.clone(),
            Platform::Process {
                feature: feature.clone(),
                toml: toml.clone(),
            },
        ));
    }
    for (f, _) in &candidates {
        println!("cargo:rerun-if-env-changed={}", feature_env(f));
    }
    let names: Vec<&str> = candidates.iter().map(|(f, _)| f.as_str()).collect();
    let active: Vec<&(String, Platform)> = candidates
        .iter()
        .filter(|(f, _)| env::var_os(feature_env(f)).is_some())
        .collect();
    match active.as_slice() {
        [(_, p)] => p.clone(),
        // Zero active features means the workspace default kicked in.
        // The default in Cargo.toml is `chip-rp2350b`, but emitting a
        // deterministic error here is friendlier than a Cortex-M linker
        // arg surprising a host build.
        [] => panic!(
            "build.rs: no platform feature selected. Pass exactly one of {} \
             with --no-default-features --features <name>. See `make targets`.",
            names.join(" / ")
        ),
        _ => panic!(
            "build.rs: multiple conflicting platform features active: {:?}. \
             Pass exactly one.",
            active.iter().map(|(f, _)| f).collect::<Vec<_>>()
        ),
    }
}

fn main() {
    let out = &PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let platform = detect_platform();
    // Always emit the rerun guard so changing build.rs itself re-triggers.
    println!("cargo:rerun-if-changed=build.rs");
    // Re-run if any platform feature toggles, so a feature change forces
    // re-detection rather than picking up a stale artifact.
    // The RP link script (`linker/link-rp.x`). Its MEMORY block comes from
    // the per-silicon `linker/memory-rp*.x` that `emit_rp` stages as
    // `memory.x` in the same directory; aarch64 has its own script below and
    // does not use this one.
    if env::var_os("CARGO_FEATURE_RP").is_some() {
        File::create(out.join("link-rp.x"))
            .unwrap()
            .write_all(include_bytes!("linker/link-rp.x"))
            .unwrap();
        println!("cargo:rustc-link-arg=-T{}/link-rp.x", out.display());
        println!("cargo:rerun-if-changed=linker/link-rp.x");
    }

    // Downstream Rust code can match on this cfg to assert platform identity
    // (e.g. a `#[cfg(fluxor_platform = "wasm")]` block that statically rejects
    // a stray RP-only `include!` ever reaching the wasm crate graph).
    let platform_str = match &platform {
        Platform::Process { feature, .. } => feature.as_str(),
        Platform::HostWasm => "host-wasm",
        Platform::HostUefi => "host-uefi",
        Platform::Bcm2712 => "bcm2712",
        Platform::Rp2040 => "rp2040",
        Platform::Rp2350 => "rp2350",
    };
    let mut values: Vec<String> = process_hosts().into_iter().map(|(f, _)| f).collect();
    values.extend(["host-wasm", "host-uefi", "bcm2712", "rp2040", "rp2350"].map(String::from));
    let values: Vec<String> = values.iter().map(|v| format!("\"{v}\"")).collect();
    println!(
        "cargo:rustc-check-cfg=cfg(fluxor_platform, values({}))",
        values.join(", ")
    );
    println!("cargo:rustc-cfg=fluxor_platform=\"{platform_str}\"");

    // The module ABI, under the name the module build uses.
    //
    // `crates/fluxor-abi/src/config.rs` is mounted by BOTH the kernel and every PIC
    // module, and its `profile_embedded` block picks connection ceilings and
    // `TARGET_CLASS` by `fluxor_abi`: the RP parts differ by 3.75x and
    // `target_arch` cannot tell thumbv6m from thumbv8m. The kernel build
    // mounts that file too, so it must set the same value the module build
    // does; leaving the name undeclared would also make every use of it an
    // unexpected-cfg error under `-D warnings`.
    //
    // A separate name from `fluxor_platform` because the value sets differ:
    // `fluxor_platform` names the kernel's platform, this the module ABI
    // (`tools/src/runtime_abi.rs`). The hosted platforms set no value — their
    // profiles are selected by `target_arch` and never read this — but the
    // accepted-value list is declared for every build so the name is known.
    println!(
        "cargo:rustc-check-cfg=cfg(fluxor_abi, values(\"thumbv6m\", \"thumbv8m\", \"aarch64\", \"x86_64\", \"wasm32\", \"xtensa-lx6\"))"
    );
    let module_abi = match &platform {
        Platform::Bcm2712 | Platform::HostUefi => Some("aarch64"),
        Platform::Rp2040 => Some("thumbv6m"),
        Platform::Rp2350 => Some("thumbv8m"),
        _ => None,
    };
    if let Some(abi) = module_abi {
        println!("cargo:rustc-cfg=fluxor_abi=\"{abi}\"");
    }

    // M-profile variant. Rust has no built-in cfg distinguishing ARMv6-M
    // (Cortex-M0+, RP2040) from ARMv8-M (Cortex-M33, RP2350), and the
    // difference is load-bearing in `arch::cortex_m` — ARMv6-M has exactly
    // one NVIC ISER/ICER pair where ARMv8-M has up to sixteen. Emitting it
    // here keeps that fact with the build that knows the target, instead of
    // inferring it from a chip feature at each use.
    println!("cargo:rustc-check-cfg=cfg(armv6m)");
    // Whether this build has a board that declares a console header. Set in
    // `emit_rp` where the board TOML is read; declared here so every platform
    // — including the hosted ones, which never set it — knows the name.
    println!("cargo:rustc-check-cfg=cfg(console_uart)");
    if matches!(platform, Platform::Rp2040) {
        println!("cargo:rustc-cfg=armv6m");
    }

    let target_toml = match &platform {
        Platform::Process { toml, .. } => toml.as_str(),
        Platform::HostWasm => "targets/host/wasm.toml",
        Platform::HostUefi => "targets/host/uefi.toml",
        Platform::Bcm2712 => "targets/silicon/bcm2712.toml",
        Platform::Rp2040 => "targets/silicon/rp2040.toml",
        Platform::Rp2350 => "targets/silicon/rp2350.toml",
    };
    emit_log_level(out, target_toml);
    emit_clock(out, target_toml);
    // The board the build names, whose `[kernel] step_deadline_us` stands
    // over the target's.
    let board = match &platform {
        Platform::Bcm2712 => active_board("bcm2712"),
        Platform::HostUefi => active_board("uefi"),
        Platform::Rp2040 => active_board("rp2040"),
        Platform::Rp2350 => active_board("rp2350"),
        Platform::Process { .. } | Platform::HostWasm => None,
    };
    emit_kernel_facts(out, target_toml, board.as_ref().map(|(_, b)| b));
    emit_capacity(
        out,
        target_toml,
        match platform {
            Platform::Bcm2712 => BCM2712_DMA_KEYS,
            _ => &[],
        },
    );

    match platform {
        // Hosted targets: no linker script, no chip_generated.rs; their
        // arena sizes are `capacity_generated.rs`, above.
        Platform::Process { toml, .. } => {
            emit_smp(out, &toml);
        }
        Platform::HostWasm => {
            emit_smp(out, "targets/host/wasm.toml");
        }
        Platform::HostUefi => {
            emit_smp(out, "targets/host/uefi.toml");
            emit_uefi(out);
            emit_uefi_board(out)
        }
        Platform::Bcm2712 => {
            emit_smp(out, "targets/silicon/bcm2712.toml");
            emit_bcm2712(out)
        }
        Platform::Rp2040 => {
            emit_boot2(out);
            emit_rp(out, Rp::Rp2040)
        }
        Platform::Rp2350 => emit_rp(out, Rp::Rp2350),
    }
}

/// The `[kernel]` capacity keys every target's TOML states, each in KiB, and
/// the constant each becomes: the arenas the zone's split places at the
/// plan's ceilings (`kernel::mem::zone`), whose defaults these are.
const ARENA_KEYS: &[(&str, &str)] = &[
    ("state_arena_kb", "STATE_ARENA_SIZE"),
    ("buffer_arena_kb", "BUFFER_ARENA_SIZE"),
    ("elastic_region_kb", "ELASTIC_REGION_SIZE"),
    ("code_region_kb", "CODE_REGION_SIZE"),
];

/// The bcm2712 DMA arenas: `.bss` statics their physical placement fixes
/// (under 4 GiB with identity bus addressing, each 2 MB block flipped
/// non-cacheable by the boot tables or left cacheable), sized here.
const BCM2712_DMA_KEYS: &[(&str, &str)] = &[
    ("dma_arena_kb", "DMA_ARENA_SIZE"),
    ("pcie1_dma_arena_kb", "PCIE1_DMA_ARENA_SIZE"),
    ("pcie1_stream_arena_kb", "PCIE1_STREAM_ARENA_SIZE"),
];

/// `[kernel]` arena sizes of `toml_path` as `capacity_generated.rs`
/// (`platform::chip` includes it, `kernel::config` reads it): `ARENA_KEYS`
/// on every target, and `extra` beside them. A key the TOML lacks fails the
/// build: a capacity has one source, and it is that file.
fn emit_capacity(out: &Path, toml_path: &str, extra: &[(&str, &str)]) {
    println!("cargo:rerun-if-changed={toml_path}");
    let text = fs::read_to_string(toml_path).unwrap_or_else(|e| panic!("{toml_path}: {e}"));
    let doc: toml::Table = toml::from_str(&text).unwrap_or_else(|e| panic!("{toml_path}: {e}"));
    let kernel = doc
        .get("kernel")
        .unwrap_or_else(|| panic!("{toml_path}: no [kernel] section"));
    let mut g = format!("// Generated by build.rs from {toml_path} [kernel] — do not edit\n\n");
    for (key, konst) in ARENA_KEYS.iter().chain(extra) {
        let kb = kernel
            .get(*key)
            .and_then(toml::Value::as_integer)
            .and_then(|n| u64::try_from(n).ok())
            .unwrap_or_else(|| panic!("{toml_path}: [kernel] {key} (KiB) is required"));
        emit_const(&mut g, konst, "usize", &format!("{}", kb * 1024));
    }
    fs::write(out.join("capacity_generated.rs"), g).unwrap();
}

/// The kernel facts of `toml_path` that decide what code the kernel
/// compiles, as cfgs, and its constants as `kernel_facts_generated.rs` (every
/// platform's `chip` includes it). A new host states these in its target
/// TOML; the kernel names the fact, never the host.
///
/// - `[kernel] process = true` → `cfg(fluxor_process)`: the kernel is a
///   process of a host operating system, built with the host's standard
///   library. Its tables come from the host's heap, its zone is mapped from
///   the host on the first plan (`platform::process`), and its workloads are
///   confined by the host. The build target's `target_os` must be the
///   target's `[target] family`; a kernel built for no operating system is
///   no process.
/// - `[kernel] tables = "static"` → no `cfg(fluxor_planned_tables)`: the
///   kernel's tables are the profile's compiled arrays, and its zone one
///   static of the profile's arenas (`kernel::mem::zone`). Absent, every
///   table is sized at boot from the graph's plan (`kernel::mem::table`).
/// - `[kernel] update_images = true` → `cfg(fluxor_update_images)`: the
///   kernel takes update images into its code region and rebuilds onto a
///   committed one (`kernel::module::code_region`).
/// - `[kernel] raw_noise = true` → `cfg(fluxor_raw_noise)`: the platform has
///   a slow raw noise source under the random pool and serves it raw
///   (`diag::ENTROPY_RAW`); without it the op answers `UNKNOWN_OP`.
/// - `[kernel] profile`: the kernel capacity profile
///   (`kernel::config::profile_<name>`), named by shape, one of
///   [`KERNEL_PROFILES`]. The kernel selects its profile from the
///   capabilities the build enables ([`capability_profile`]); the composer
///   reads it from this key, and a build where the two disagree fails.
///   `profile = "process"` goes with `process = true`.
/// - `[target] runtime_bit` → `RUNTIME_BIT`, the manifest runtime bit this
///   kernel admits modules as; on a process host `[kernel] sandbox_range` →
///   `MAX_SANDBOXES`.
/// - `[kernel] step_deadline_us` (or the board's own) →
///   `DEFAULT_STEP_DEADLINE_US`; `[kernel] isr_budget_cycles` →
///   `DEFAULT_ISR_BUDGET_CYCLES`, in the target's cycle counter.
/// - On the `mcu` profile, the per-silicon sizes [`MCU_FACTS`] lists.
///
/// All in `kernel_facts_generated.rs`.
/// The kernel capacity profiles, by shape: a process of a host OS; bare metal
/// on a board whose firmware and device tree give the memory map; bare metal
/// booted by UEFI firmware; planned at compile time; one static pool split per
/// graph.
const KERNEL_PROFILES: &[&str] = &["process", "soc", "server", "static", "mcu"];

/// The capacity profile the enabled capabilities select, by how the kernel
/// gets its memory: mapped from a host (`process-host`), handed over at boot
/// from a device tree (`boot-zone` with `dtb`) or from firmware's memory map
/// (`boot-zone` alone), one static pool (`pool-zone`), or compiled arrays
/// (none). The zone capabilities exclude one another.
fn capability_profile() -> &'static str {
    let on = |f: &str| env::var_os(feature_env(f)).is_some();
    let zones: Vec<&str> = ["process-host", "boot-zone", "pool-zone"]
        .into_iter()
        .filter(|f| on(f))
        .collect();
    assert!(
        zones.len() <= 1,
        "build.rs: the zone capabilities {zones:?} exclude one another"
    );
    match zones.first() {
        Some(&"process-host") => "process",
        Some(&"boot-zone") if on("dtb") => "soc",
        Some(&"boot-zone") => "server",
        Some(_) => "mcu",
        None => "static",
    }
}

/// The `mcu` profile's per-silicon `[kernel]` facts, the constant each
/// becomes and its scale: sizes in KiB (scaled to bytes) and counts. Every
/// one is required of an `mcu` target and refused elsewhere, where the
/// profile states its own.
const MCU_FACTS: &[(&str, &str, i64)] = &[
    ("kernel_pool_kb", "KERNEL_POOL_SIZE", 1024),
    ("config_buffer_kb", "MAX_MODULE_CONFIG_SIZE", 1024),
    ("log_ring_kb", "LOG_RING_CAPACITY", 1024),
    ("telemetry_ring_kb", "TELEMETRY_RING_CAPACITY", 1024),
    ("module_code_kb", "MAX_MODULE_CODE_SIZE", 1024),
    ("provider_chain_depth", "PROVIDER_CHAIN_DEPTH", 1),
    ("edge_servers", "EDGE_SERVERS", 1),
];

fn emit_kernel_facts(out: &Path, toml_path: &str, board: Option<&BoardToml>) {
    println!("cargo:rerun-if-changed={toml_path}");
    println!("cargo:rustc-check-cfg=cfg(fluxor_process)");
    println!("cargo:rustc-check-cfg=cfg(fluxor_planned_tables)");
    println!("cargo:rustc-check-cfg=cfg(fluxor_update_images)");
    println!("cargo:rustc-check-cfg=cfg(fluxor_raw_noise)");
    let text = fs::read_to_string(toml_path).unwrap_or_else(|e| panic!("{toml_path}: {e}"));
    let doc: toml::Table = toml::from_str(&text).unwrap_or_else(|e| panic!("{toml_path}: {e}"));
    let kernel = doc
        .get("kernel")
        .unwrap_or_else(|| panic!("{toml_path}: no [kernel] section"));
    let flag = |key: &str| match kernel.get(key) {
        None => false,
        Some(v) => v
            .as_bool()
            .unwrap_or_else(|| panic!("{toml_path}: [kernel] {key} is true or false")),
    };
    let process = flag("process");
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let family = doc
        .get("target")
        .and_then(|t| t.get("family"))
        .and_then(toml::Value::as_str)
        .unwrap_or("");
    if process {
        // A process kernel is built for the very host its target names: the
        // target's `family` is the build target's operating system. A
        // firmware interface or a sandboxed module runtime is no host a
        // kernel runs as a process of.
        assert!(
            !matches!(os.as_str(), "none" | "unknown" | "uefi" | "wasi" | ""),
            "{toml_path}: [kernel] process = true, but the build target ({os:?}) is no operating \
             system a kernel runs as a process of"
        );
        assert!(
            family == os,
            "{toml_path}: [kernel] process = true for the {family:?} host, but the build target's \
             operating system is {os:?}"
        );
    } else {
        assert!(
            matches!(os.as_str(), "none" | "unknown"),
            "{toml_path}: the build target's operating system is {os:?}, but [kernel] process is \
             not set: a kernel built for an operating system runs as its process"
        );
    }
    if process {
        println!("cargo:rustc-cfg=fluxor_process");
    }
    let profile = kernel
        .get("profile")
        .and_then(toml::Value::as_str)
        .unwrap_or_else(|| {
            panic!(
                "{toml_path}: [kernel] profile is required, one of {}",
                KERNEL_PROFILES.join(", ")
            )
        });
    assert!(
        KERNEL_PROFILES.contains(&profile),
        "{toml_path}: [kernel] profile {profile:?} is not one of {}",
        KERNEL_PROFILES.join(", ")
    );
    assert!(
        process == (profile == "process"),
        "{toml_path}: [kernel] profile \"process\" is the profile of, and only of, a kernel with \
         [kernel] process = true"
    );
    let selected = capability_profile();
    assert!(
        profile == selected,
        "{toml_path}: [kernel] profile {profile:?}, but the build's capabilities select the \
         {selected:?} profile"
    );
    match kernel.get("tables").map(|v| v.as_str()) {
        None => println!("cargo:rustc-cfg=fluxor_planned_tables"),
        Some(Some("static")) => {}
        Some(other) => panic!("{toml_path}: [kernel] tables {other:?} is \"static\" or absent"),
    }
    if flag("update_images") {
        println!("cargo:rustc-cfg=fluxor_update_images");
    }
    if flag("raw_noise") {
        println!("cargo:rustc-cfg=fluxor_raw_noise");
    }
    let runtime = doc
        .get("target")
        .and_then(|t| t.get("runtime"))
        .and_then(toml::Value::as_str)
        .unwrap_or_else(|| panic!("{toml_path}: [target] runtime is required"));
    assert!(
        !runtime.is_empty() && runtime.bytes().all(|b| b.is_ascii_alphanumeric()),
        "{toml_path}: [target] runtime {runtime:?} is no runtime name"
    );
    let bit = doc
        .get("target")
        .and_then(|t| t.get("runtime_bit"))
        .and_then(toml::Value::as_integer)
        .unwrap_or_else(|| panic!("{toml_path}: [target] runtime_bit is required"));
    assert!(
        (1..=0xFFFF).contains(&bit) && (bit & (bit - 1)) == 0,
        "{toml_path}: [target] runtime_bit {bit:#x} is no single bit of the u16 mask"
    );
    let mut g = format!("// Generated by build.rs from {toml_path} — do not edit\n\n");
    g.push_str(&format!(
        "/// The runtime this kernel admits modules as (`{runtime}`, the TOML's\n\
         /// `[target] runtime_bit`).\npub const RUNTIME_BIT: u16 = {bit:#x};\n"
    ));
    if process {
        // The sandbox-index range, which the composer reads from the same
        // key.
        let n = kernel
            .get("sandbox_range")
            .and_then(toml::Value::as_integer)
            .and_then(|n| u64::try_from(n).ok())
            .filter(|&n| n > 0)
            .unwrap_or_else(|| {
                panic!(
                    "{toml_path}: [kernel] sandbox_range (a positive integer) is required of a \
                     process host"
                )
            });
        emit_const(&mut g, "MAX_SANDBOXES", "usize", &n.to_string());
    }
    emit_const(
        &mut g,
        "DEFAULT_STEP_DEADLINE_US",
        "u32",
        &step_deadline_us(toml_path, board).to_string(),
    );
    let isr_budget = kernel
        .get("isr_budget_cycles")
        .and_then(toml::Value::as_integer)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|&n| n > 0)
        .unwrap_or_else(|| {
            panic!("{toml_path}: [kernel] isr_budget_cycles (a positive integer) is required")
        });
    emit_const(
        &mut g,
        "DEFAULT_ISR_BUDGET_CYCLES",
        "u32",
        &isr_budget.to_string(),
    );
    for &(key, konst, scale) in MCU_FACTS {
        match (profile == "mcu", kernel.get(key)) {
            (true, Some(v)) => {
                let n = v
                    .as_integer()
                    .filter(|&n| n > 0)
                    .unwrap_or_else(|| panic!("{toml_path}: [kernel] {key} is a positive integer"));
                emit_const(&mut g, konst, "usize", &(n * scale).to_string());
            }
            (true, None) => panic!("{toml_path}: [kernel] {key} is required of the mcu profile"),
            (false, Some(_)) => panic!(
                "{toml_path}: [kernel] {key} is an mcu profile fact; the {profile:?} profile \
                 states its own"
            ),
            (false, None) => {}
        }
    }
    emit_power(&mut g, toml_path, &doc);
    fs::write(out.join("kernel_facts_generated.rs"), g).unwrap();
}

/// `[power]` of `toml_path` (parsed as `doc`), with the islands the active
/// board adds, appended to `g` as the ladder the kernel selects sleep states
/// from: `LADDER` (`fluxor_contracts::power::Ladder`), `WAIT_SET_MAX`, and
/// the names of its islands, clocks and states for reports and telemetry
/// (`ISLAND_NAMES`, `CLOCK_NAMES`, `SLEEP_STATE_NAMES`), its block map
/// (`BLOCKS`, `BLOCK_CLASSES`), where the memory its reboot states keep lies
/// (`MEMORY`) and the kernel pool's zones (`POOL_ZONES`). A ladder the rules
/// refuse fails the build naming the file and field.
fn emit_power(g: &mut String, toml_path: &str, doc: &toml::Table) {
    use std::fmt::Write as _;
    println!("cargo:rerun-if-changed=tools/src/target_power.rs");
    println!("cargo:rerun-if-changed=crates/fluxor-contracts/src/power.rs");
    let stem = Path::new(toml_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let board = power_board(stem);
    let facts = match &board {
        Some((path, board_doc)) => target_power::parse(path, board_doc, Some((toml_path, doc))),
        None => target_power::parse(toml_path, doc, None),
    }
    .unwrap_or_else(|e| panic!("{e}"));
    const P: &str = "::fluxor_contracts::power";
    let from = board
        .as_ref()
        .map_or(String::new(), |(b, _)| format!(" and {b}"));
    writeln!(
        g,
        "\n/// The power ladder of this target (`[power]` of {toml_path}{from}): its\n\
         /// islands, clocks and sleep states, shallowest first.\n\
         pub static LADDER: {P}::Ladder<'static> = {P}::Ladder {{\n    islands: {},\n    \
         loses_state: {P}::Islands({:#x}),\n    clocks: &[",
        facts.islands.len(),
        facts.loses_state.0
    )
    .unwrap();
    for c in &facts.clocks {
        writeln!(
            g,
            "        {P}::Clock {{ island: {}, resolution_us: {}, drift_ppm: {}, calibrated_ppm: {:?}, \
             alarm_step_us: {}, alarm_max_us: {}, provenance: {P}::Provenance::{:?} }},",
            c.island,
            c.resolution_us,
            c.drift_ppm,
            c.calibrated_ppm,
            c.alarm_step_us,
            c.alarm_max_us,
            c.provenance
        )
        .unwrap();
    }
    g.push_str("    ],\n    states: &[\n");
    for s in &facts.states {
        writeln!(
            g,
            "        {P}::SleepState {{ scope: {P}::Scope::{:?}, stops: {P}::Islands({:#x}), \
             gates: {P}::Islands({:#x}), wakes_from: {P}::Islands({:#x}), resume: {P}::Resume::{:?}, \
             retains: {P}::Islands({:#x}), clock: {:?}, entry_us: {}, exit_us: {}, \
             abortable_entry: {}, break_even_us: {}, current_ua: {:?}, wake_slots: {:?}, \
             provenance: {P}::Provenance::{:?} }},",
            s.scope,
            s.stops.0,
            s.gates.0,
            s.wakes_from.0,
            s.resume,
            s.retains.0,
            s.clock,
            s.entry_us,
            s.exit_us,
            s.abortable_entry,
            s.break_even_us,
            s.current_ua,
            s.wake_slots,
            s.provenance
        )
        .unwrap();
    }
    writeln!(
        g,
        "    ],\n    wake_kinds: {:#x},\n    wait_set_max: {:?},\n}};",
        facts.wake_kinds, facts.wait_set_max
    )
    .unwrap();
    writeln!(
        g,
        "/// `LADDER.wait_set_max`, for sizing a wait set at compile time.\n\
         pub const WAIT_SET_MAX: Option<u32> = {:?};",
        facts.wait_set_max
    )
    .unwrap();
    let names = |what: &str, konst: &str, v: &[String]| {
        format!(
            "/// The names of the ladder's {what}, by index.\npub static {konst}: [&str; {}] = {:?};\n",
            v.len(),
            v
        )
    };
    g.push_str(&names("islands", "ISLAND_NAMES", &facts.islands));
    g.push_str(&names("clocks", "CLOCK_NAMES", &facts.clock_names));
    g.push_str(&names("states", "SLEEP_STATE_NAMES", &facts.state_names));
    let classes: Vec<String> = facts.blocks.iter().map(|b| b.class.clone()).collect();
    writeln!(
        g,
        "/// The block map (`[[power.blocks]]`, then the board's `blocks_add`): what each\n\
         /// class of hardware handle and each kernel service needs while held, and where its\n\
         /// events wake, by the index of its class in `BLOCK_CLASSES`. A class it does not\n\
         /// name needs every island (`power::block_of` answers none).\n\
         pub static BLOCKS: &[{P}::Block] = &["
    )
    .unwrap();
    for b in &facts.blocks {
        writeln!(
            g,
            "    {P}::Block {{ needs: {P}::Islands({:#x}), wakes: {P}::Islands({:#x}), \
             period_us: {}, follows: {P}::Islands({:#x}), min_hz: {} }},",
            b.block.needs.0, b.block.wakes.0, b.block.period_us, b.block.follows.0, b.block.min_hz
        )
        .unwrap();
    }
    writeln!(
        g,
        "];\n/// The classes of `BLOCKS`, by index.\npub static BLOCK_CLASSES: &[&str] = &{classes:?};"
    )
    .unwrap();
    g.push_str(
        "/// Where the memory the ladder's reboot states keep lies (`[[power.memory]]`):\n\
         /// each range's island and bounds.\n",
    );
    writeln!(g, "pub static MEMORY: &[{P}::Memory] = &[").unwrap();
    for m in &facts.memory {
        writeln!(
            g,
            "    {P}::Memory {{ island: {}, base: {:#x}, len: {:#x} }},",
            m.island, m.base, m.len
        )
        .unwrap();
    }
    g.push_str("];\n");
    const Z: &str = "::fluxor_contracts::graph::plan::PoolZone";
    match &facts.pool_zones {
        Some((r, c)) => writeln!(
            g,
            "/// The kernel pool's retained and cold zones (`[[power.pool_zones]]`): a\n\
             /// graph's plan is laid over them by `graph::plan::layout_of` its boot config's\n\
             /// `retain`.\n\
             pub const POOL_ZONES: Option<({Z}, {Z})> = Some((\n    \
             {Z} {{ island: {}, base: {:#x}, len: {:#x} }},\n    \
             {Z} {{ island: {}, base: {:#x}, len: {:#x} }},\n));",
            r.island, r.base, r.len, c.island, c.base, c.len
        )
        .unwrap(),
        None => writeln!(
            g,
            "/// The kernel pool's zones: one, the whole pool.\n\
             pub const POOL_ZONES: Option<({Z}, {Z})> = None;"
        )
        .unwrap(),
    }
    const PT: &str = "::fluxor_contracts::power::point::Point";
    g.push_str(
        "/// The operating points (`[[power.points]]`), fastest first: the first is the\n\
         /// clock the chip boots at; none for a target that runs at one clock.\n",
    );
    writeln!(g, "pub static POINTS: &[{PT}] = &[").unwrap();
    for p in &facts.points {
        writeln!(
            g,
            "    {PT} {{ clock_hz: {}, supply_mv: {:?}, switch_us: {}, disturbs: {P}::Islands({:#x}), \
             run_ua: {:?}, provenance: {P}::Provenance::{:?} }},",
            p.clock_hz, p.supply_mv, p.switch_us, p.disturbs.0, p.run_ua, p.provenance
        )
        .unwrap();
    }
    g.push_str("];\n");
    writeln!(
        g,
        "/// The names of `POINTS`, by index.\npub static POINT_NAMES: &[&str] = &{:?};",
        facts.point_names
    )
    .unwrap();
    const PL: &str = "::fluxor_contracts::policy";
    g.push_str(
        "/// The board's wake inputs (`[[power.inputs]]`): what an operating state that\n\
         /// sleeps arms, by name hash, block class, pin or interrupt line, and how each\n\
         /// asserts.\n",
    );
    writeln!(g, "pub static POWER_INPUTS: &[{PL}::BoardInput] = &[").unwrap();
    for i in &facts.inputs {
        writeln!(
            g,
            "    {PL}::BoardInput {{ name_hash: {:#010x}, block: {:?}, line: {}, active: \
             {PL}::InputActive::{:?} }},",
            fluxor_contracts::graph::name_hash(i.name.as_bytes()),
            i.block,
            i.line,
            i.active
        )
        .unwrap();
    }
    g.push_str("];\n");
    g.push_str("/// The board's device power controls (`[[power.devices]]`), for their drivers.\n");
    writeln!(g, "pub static POWER_DEVICES: &[{P}::BoardDevice] = &[").unwrap();
    for d in &facts.devices {
        writeln!(
            g,
            "    {P}::BoardDevice {{ name_hash: {:#010x}, gpio: {}, on_high: {}, off_high: {} }},",
            fluxor_contracts::graph::name_hash(d.name.as_bytes()),
            d.gpio,
            d.on_high,
            d.off_high
        )
        .unwrap();
    }
    g.push_str("];\n");
}

/// The board file the build names (`FLUXOR_BOARD`) and its parsed TOML, when
/// it stands on the target `stem`: its `[power] islands_add` join the ladder.
/// A board for another target, or none, adds nothing here; the platform
/// emitters hold the board to the target being built.
fn power_board(stem: &str) -> Option<(String, toml::Table)> {
    println!("cargo:rerun-if-env-changed=FLUXOR_BOARD");
    let id = env::var("FLUXOR_BOARD").ok()?;
    let path = format!("targets/boards/{id}.toml");
    let text = fs::read_to_string(&path).ok()?;
    println!("cargo:rerun-if-changed={path}");
    let doc: toml::Table = toml::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"));
    let board = doc.get("board")?;
    let on = board
        .get("silicon")
        .or_else(|| board.get("host"))
        .and_then(toml::Value::as_str)?;
    (on == stem).then_some((path, doc))
}

/// `[clock]` of `toml_path` as `clock_generated.rs` (every platform's `chip`
/// includes it): the drift the wall clock admits and the monotonic clock's
/// read granularity.
fn emit_clock(out: &Path, toml_path: &str) {
    println!("cargo:rerun-if-changed={toml_path}");
    let text = fs::read_to_string(toml_path).unwrap_or_else(|e| panic!("{toml_path}: {e}"));
    let doc: toml::Table = toml::from_str(&text).unwrap_or_else(|e| panic!("{toml_path}: {e}"));
    let clock = doc
        .get("clock")
        .unwrap_or_else(|| panic!("{toml_path}: no [clock] section"));
    let int = |key: &str| {
        clock
            .get(key)
            .and_then(toml::Value::as_integer)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n > 0)
            .unwrap_or_else(|| {
                panic!("{toml_path}: [clock] {key} (a positive integer) is required")
            })
    };
    let drift = int("drift_ppm");
    let granularity = int("tick_granularity_ns");
    assert!(
        drift <= 10_000,
        "{toml_path}: [clock] drift_ppm {drift} is no oscillator that keeps a schedule"
    );
    let mut g = format!("// Generated by build.rs from {toml_path} [clock] — do not edit\n\n");
    emit_const(&mut g, "CLOCK_DRIFT_PPM", "u64", &drift.to_string());
    emit_const(
        &mut g,
        "TICK_GRANULARITY_NS",
        "u32",
        &granularity.to_string(),
    );
    emit_const(
        &mut g,
        "TICK_COARSENED",
        "bool",
        if granularity > 1_000 { "true" } else { "false" },
    );
    fs::write(out.join("clock_generated.rs"), g).unwrap();
}

/// `[kernel] log_level` of `toml_path` as `log_level.rs`: the compile-time
/// floor of the kernel's log facade. A record below it compiles to nothing.
fn emit_log_level(out: &Path, toml_path: &str) {
    println!("cargo:rerun-if-changed={toml_path}");
    let text = fs::read_to_string(toml_path).unwrap_or_else(|e| panic!("{toml_path}: {e}"));
    let doc: toml::Table = toml::from_str(&text).unwrap_or_else(|e| panic!("{toml_path}: {e}"));
    let level = doc
        .get("kernel")
        .and_then(|k| k.get("log_level"))
        .and_then(toml::Value::as_str)
        .unwrap_or_else(|| panic!("{toml_path}: [kernel] log_level is required"));
    let variant = match level {
        "error" => "Error",
        "warn" => "Warn",
        "info" => "Info",
        "debug" => "Debug",
        "trace" => "Trace",
        other => {
            panic!("{toml_path}: [kernel] log_level {other:?} is not error|warn|info|debug|trace")
        }
    };
    fs::write(out.join("log_level.rs"), format!("Level::{variant}\n")).unwrap();
}

/// The RP2040 bootrom's CRC over boot2: CRC-32/MPEG-2 (polynomial
/// `0x04C11DB7`, initial `0xFFFF_FFFF`, no reflection, no final xor).
/// `tools/img/verify_firmware_image.py` computes it independently over the
/// linked image.
fn boot2_crc(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04C1_1DB7
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// `boot2.rs`: the 252-byte second-stage bootloader the RP2040 bootrom runs
/// (`firmware/boot2_w25q080.bin`, the W25Q080 the Pico family fits) with the
/// bootrom's checksum appended, as `BOOT2: [u8; 256]`.
fn emit_boot2(out: &Path) {
    const BLOB: &str = "firmware/boot2_w25q080.bin";
    println!("cargo:rerun-if-changed={BLOB}");
    let code = fs::read(BLOB).unwrap_or_else(|e| panic!("{BLOB}: {e}"));
    assert!(
        code.len() == 252,
        "{BLOB}: boot2 is 252 bytes, found {}",
        code.len()
    );
    let mut image = code;
    image.extend_from_slice(&boot2_crc(&image).to_le_bytes());
    let bytes: Vec<String> = image.iter().map(|b| format!("0x{b:02x}")).collect();
    fs::write(out.join("boot2.rs"), format!("[{}]\n", bytes.join(", "))).unwrap();
}

/// `[smp]` of `toml_path` as `smp_generated.rs`: the cores that run a domain
/// loop and the core of each domain, checked against the map's rules. Every
/// platform's `chip` includes it. Returns the section for a caller that
/// reads more of it.
fn emit_smp(out: &Path, toml_path: &str) -> SmpToml {
    let text = fs::read_to_string(toml_path).unwrap_or_else(|e| panic!("{toml_path}: {e}"));
    let smp = toml::from_str::<SmpOnly>(&text)
        .unwrap_or_else(|e| panic!("{toml_path}: {e}"))
        .smp
        .unwrap_or_else(|| panic!("{toml_path} has no [smp] section"));
    if let Err(e) = core_map::validate(&smp.domain_cores, smp.cores) {
        use core_map::MapError as E;
        let why = match e {
            E::Length => format!(
                "names {} domains; a map covers exactly {}",
                smp.domain_cores.len(),
                core_map::DOMAINS
            ),
            E::NoCores => "runs no core".to_owned(),
            E::PrimaryNotOnBootCore => "puts domain 0 off core 0, the core that boots".to_owned(),
            E::CoreOutOfRange { domain } => format!(
                "puts domain {domain} on core {}, but the target runs {} core(s)",
                smp.domain_cores[domain], smp.cores
            ),
            E::SecondaryShared { core } => format!(
                "gives core {core} more than one domain; a core other than 0 runs one domain's loop"
            ),
        };
        panic!(
            "{toml_path}: [smp] domain_cores {:?} {why}",
            smp.domain_cores
        );
    }
    let g = format!(
        "// Auto-generated by build.rs from {toml_path} [smp] — do not edit.\n\
         /// Cores that run a domain loop.\n\
         pub const SMP_CORES: usize = {};\n\
         /// The core that runs each execution domain.\n\
         pub const DOMAIN_CORES: [u8; {}] = {:?};\n",
        smp.cores,
        core_map::DOMAINS,
        smp.domain_cores
    );
    fs::write(out.join("smp_generated.rs"), g).unwrap();
    println!("cargo:rerun-if-changed={toml_path}");
    println!("cargo:rerun-if-changed=crates/fluxor-contracts/src/core_map.rs");
    smp
}

fn emit_uefi(out: &Path) {
    // The image's link address and span are the target's (`[memory]` in
    // `targets/host/uefi.toml`): the loader reads them back out of the
    // image's header and reserves exactly that span from the firmware.
    #[derive(Deserialize)]
    struct MemoryOnly {
        memory: UefiMemory,
    }
    #[derive(Deserialize)]
    struct UefiMemory {
        ram_base: String,
        ram_size: String,
    }
    let path = "targets/host/uefi.toml";
    let host: MemoryOnly =
        toml::from_str(&fs::read_to_string(path).expect("targets/host/uefi.toml"))
            .expect("targets/host/uefi.toml parses");
    File::create(out.join("memory-uefi.x"))
        .unwrap()
        .write_all(include_bytes!("linker/memory-uefi.x"))
        .unwrap();
    println!("cargo:rustc-link-arg=-T{}/memory-uefi.x", out.display());
    println!(
        "cargo:rustc-link-arg=--defsym=RAM_ORIGIN={}",
        host.memory.ram_base
    );
    println!(
        "cargo:rustc-link-arg=--defsym=RAM_LENGTH={}",
        host.memory.ram_size
    );
    println!("cargo:rerun-if-changed=linker/memory-uefi.x");
    println!("cargo:rerun-if-changed={path}");

    // `arch::aarch64::isolation` compiles against the blocks a device window
    // may be granted in. This runtime isolates no module and ACPI names the
    // machine only at boot, so the target declares none.
    let mut generated = String::new();
    emit_device_ranges(&mut generated, None);
    fs::write(out.join("isolation_generated.rs"), generated).unwrap();
}

/// The board the firmware build names (`FLUXOR_BOARD`, which
/// `tools/firmware.sh` exports), when it names one with a board file, checked
/// against the platform being built: a board stands on exactly one die or
/// host runtime, and an image built for another would carry its facts.
fn active_board(platform_id: &str) -> Option<(String, BoardToml)> {
    println!("cargo:rerun-if-env-changed=FLUXOR_BOARD");
    let id = env::var("FLUXOR_BOARD").ok()?;
    let path = format!("targets/boards/{id}.toml");
    // A build of a host target names the host itself (`tools/firmware.sh
    // uefi`): that is no board, and the host file's facts stand.
    if id == platform_id && Path::new(&format!("targets/host/{id}.toml")).is_file() {
        return None;
    }
    println!("cargo:rerun-if-changed={path}");
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("FLUXOR_BOARD={id} names no readable board file {path}: {e}"));
    let board: BoardToml = toml::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"));
    let stands_on = board
        .board
        .silicon
        .as_deref()
        .or(board.board.host.as_deref())
        .unwrap_or_else(|| panic!("{path}: [board] names neither silicon nor host"));
    assert!(
        stands_on == platform_id,
        "{path}: the board stands on {stands_on:?}, and this build is {platform_id:?}"
    );
    Some((path, board))
}

/// The `[kernel] step_deadline_us` of the target TOML, or of the board where
/// it states its own.
fn step_deadline_us(target_toml: &str, board: Option<&BoardToml>) -> u32 {
    let text = fs::read_to_string(target_toml).unwrap_or_else(|e| panic!("{target_toml}: {e}"));
    let doc: toml::Table = toml::from_str(&text).unwrap_or_else(|e| panic!("{target_toml}: {e}"));
    let target = doc
        .get("kernel")
        .and_then(|k| k.get("step_deadline_us"))
        .and_then(toml::Value::as_integer)
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or_else(|| panic!("{target_toml}: [kernel] step_deadline_us is required"));
    let us = board
        .and_then(|b| b.kernel.as_ref())
        .and_then(|k| k.step_deadline_us)
        .unwrap_or(target);
    assert!(
        (100..=1_000_000).contains(&us),
        "step deadline {us} us is outside any plausible range"
    );
    us
}

fn emit_uefi_board(out: &Path) {
    let board = active_board("uefi");
    let mut g = String::from(
        "// Generated by build.rs from targets/host/uefi.toml and the active board TOML — do not edit\n\n",
    );
    let deadline = step_deadline_us("targets/host/uefi.toml", board.as_ref().map(|(_, b)| b));
    emit_const(&mut g, "STEP_DEADLINE_US", "u32", &format!("{deadline}"));
    fs::write(out.join("board_generated.rs"), g).unwrap();
}

/// A `0x…` address of a board or silicon TOML, as a `u64`.
fn parse_addr(s: &str) -> u64 {
    let s = s.trim();
    let hex = s
        .strip_prefix("0x")
        .unwrap_or_else(|| panic!("{s:?} is not a 0x address"));
    u64::from_str_radix(&hex.replace('_', ""), 16).unwrap_or_else(|e| panic!("{s:?}: {e}"))
}

/// `[interrupts]` and `[soc]` of the bcm2712 silicon TOML: where the die
/// puts the blocks the kernel drives.
#[derive(Deserialize)]
struct Bcm2712Silicon {
    interrupts: Bcm2712Interrupts,
    soc: std::collections::BTreeMap<String, String>,
    isolation: Option<IsolationToml>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bcm2712Interrupts {
    gicd: String,
    gicc: String,
    timer_ppi: u32,
    /// `"physical"` or `"virtual"`: which generic-timer counter the tick runs on.
    timer_counter: String,
    /// `"smc"` or `"hvc"`: how PSCI is reached.
    psci_conduit: String,
    /// Where in MPIDR the cores differ.
    mpidr_core_shift: u32,
}

/// The `[soc]` blocks the bcm2712 kernel drives, and the constant each becomes.
const BCM2712_SOC_KEYS: &[(&str, &str)] = &[
    ("debug_uart", "DEBUG_UART_BASE"),
    ("avs_temp_status", "AVS_TEMP_STATUS"),
    ("vc_mbox", "VC_MBOX_BASE"),
    ("rng200", "RNG200_BASE"),
];

fn emit_bcm2712(out: &Path) {
    const SILICON: &str = "targets/silicon/bcm2712.toml";
    // The machine class is one board family: every bcm2712 image is built for
    // a board, whose firmware fixes where the image loads and what memory it
    // may take.
    let (board_path, board) = active_board("bcm2712").unwrap_or_else(|| {
        panic!(
            "chip-bcm2712 builds for a board: name it with FLUXOR_BOARD \
             (tools/firmware.sh <board>, e.g. pi5)"
        )
    });
    let kernel = board
        .kernel
        .as_ref()
        .unwrap_or_else(|| panic!("{board_path}: no [kernel] section"));
    let mem = kernel
        .memory
        .as_ref()
        .unwrap_or_else(|| panic!("{board_path}: [kernel.memory] is required on bcm2712"));
    let mmio = kernel
        .mmio
        .as_ref()
        .unwrap_or_else(|| panic!("{board_path}: [kernel.mmio] is required on bcm2712"));

    // The link script places the image at the board's load address and
    // asserts it ends below the board's ceiling.
    File::create(out.join("memory-bcm2712.x"))
        .unwrap()
        .write_all(include_bytes!("linker/memory-bcm2712.x"))
        .unwrap();
    println!("cargo:rustc-link-arg=-T{}/memory-bcm2712.x", out.display());
    println!(
        "cargo:rustc-link-arg=--defsym=RAM_ORIGIN={:#x}",
        parse_addr(&mem.ram_origin)
    );
    println!(
        "cargo:rustc-link-arg=--defsym=RAM_CEILING={:#x}",
        parse_addr(&mem.ram_ceiling)
    );
    println!("cargo:rerun-if-changed=linker/memory-bcm2712.x");
    println!("cargo:rerun-if-changed={SILICON}");

    let mut g =
        format!("// Generated by build.rs from {board_path} and {SILICON} — do not edit\n\n");
    let deadline = step_deadline_us(SILICON, Some(&board));
    emit_const(&mut g, "STEP_DEADLINE_US", "u32", &format!("{deadline}"));
    let zone = (
        parse_addr(&mem.fixed_zone[0]),
        parse_addr(&mem.fixed_zone[1]),
    );
    let (floor, top) = (parse_addr(&mem.zone_floor), parse_addr(&mem.dram_top));
    assert!(
        parse_addr(&mem.ram_ceiling) <= floor
            && floor <= zone.0
            && zone.0 < zone.1
            && zone.1 <= top,
        "{board_path}: [kernel.memory] wants ram_ceiling <= zone_floor <= fixed_zone < dram_top"
    );
    emit_const(&mut g, "ZONE_FLOOR", "u64", &format!("{floor:#x}"));
    emit_const(&mut g, "DRAM_TOP", "u64", &format!("{top:#x}"));
    emit_const(
        &mut g,
        "FIXED_ZONE",
        "(u64, u64)",
        &format!("({:#x}, {:#x})", zone.0, zone.1),
    );
    let gbs = mem.fixed_dram_gbs;
    assert!(
        gbs[0] < gbs[1],
        "{board_path}: [kernel.memory] fixed_dram_gbs is empty"
    );
    emit_const(
        &mut g,
        "FIXED_DRAM_GBS",
        "(usize, usize)",
        &format!("({}, {})", gbs[0], gbs[1]),
    );
    emit_const(
        &mut g,
        "KERNEL_MMIO_GB",
        "&[usize]",
        &format!("&{:?}", mmio.kernel_gb),
    );
    let apertures: Vec<String> = mmio
        .device_aperture_gbs
        .iter()
        .map(|[a, b]| {
            assert!(a < b, "{board_path}: empty device aperture [{a}, {b})");
            format!("({a}, {b})")
        })
        .collect();
    emit_const(
        &mut g,
        "DEVICE_APERTURE_GBS",
        "&[(usize, usize)]",
        &format!("&[{}]", apertures.join(", ")),
    );
    let uart = board
        .console
        .as_ref()
        .and_then(|c| c.uart_base.as_deref())
        .unwrap_or_else(|| panic!("{board_path}: [console] uart_base is required on bcm2712"));
    emit_const(
        &mut g,
        "UART_BASE",
        "usize",
        &format!("{:#x}", parse_addr(uart)),
    );
    let tick = kernel.tick.as_ref();
    emit_const(
        &mut g,
        "ABSOLUTE_REARM",
        "bool",
        &format!("{}", tick.is_some_and(|t| t.absolute_rearm)),
    );
    let fan_full = match kernel.thermal.as_ref().map(|t| t.fan.as_str()) {
        None | Some("off") => false,
        Some("full") => true,
        Some(other) => panic!("{board_path}: [kernel.thermal] fan {other:?} is not full|off"),
    };
    emit_const(&mut g, "FAN_FULL", "bool", &format!("{fan_full}"));
    fs::write(out.join("board_generated.rs"), g).unwrap();

    // PCIe device topology is a board fact too: the alias table
    // `src/platform/bcm2712/pcie_aliases.rs` includes.
    emit_board_pcie_aliases(out, &board_path);

    // The die's own facts.
    let silicon: Bcm2712Silicon =
        toml::from_str(&fs::read_to_string(SILICON).expect(SILICON)).expect("bcm2712.toml parses");
    let i = &silicon.interrupts;
    let mut c = format!("// Generated by build.rs from {SILICON} — do not edit\n\n");
    emit_const(
        &mut c,
        "GICD_BASE",
        "usize",
        &format!("{:#x}", parse_addr(&i.gicd)),
    );
    emit_const(
        &mut c,
        "GICC_BASE",
        "usize",
        &format!("{:#x}", parse_addr(&i.gicc)),
    );
    assert!(
        (16..32).contains(&i.timer_ppi),
        "{SILICON}: timer_ppi {} is not a PPI",
        i.timer_ppi
    );
    emit_const(&mut c, "TIMER_PPI", "u32", &format!("{}", i.timer_ppi));
    let counter = match i.timer_counter.as_str() {
        "physical" => "crate::arch::aarch64::timer::Counter::Physical",
        "virtual" => "crate::arch::aarch64::timer::Counter::Virtual",
        other => panic!("{SILICON}: timer_counter {other:?} is not physical|virtual"),
    };
    emit_const(
        &mut c,
        "TIMER_COUNTER",
        "crate::arch::aarch64::timer::Counter",
        counter,
    );
    let conduit = match i.psci_conduit.as_str() {
        "smc" => "crate::arch::aarch64::psci::Conduit::Smc",
        "hvc" => "crate::arch::aarch64::psci::Conduit::Hvc",
        other => panic!("{SILICON}: psci_conduit {other:?} is not smc|hvc"),
    };
    emit_const(
        &mut c,
        "PSCI_CONDUIT",
        "crate::arch::aarch64::psci::Conduit",
        conduit,
    );
    assert!(
        matches!(i.mpidr_core_shift, 0 | 8 | 16),
        "{SILICON}: mpidr_core_shift {} is not an affinity field",
        i.mpidr_core_shift
    );
    emit_const(
        &mut c,
        "MPIDR_CORE_SHIFT",
        "u32",
        &format!("{}", i.mpidr_core_shift),
    );
    for (key, konst) in BCM2712_SOC_KEYS {
        let v = silicon
            .soc
            .get(*key)
            .unwrap_or_else(|| panic!("{SILICON}: [soc] {key} is required"));
        emit_const(&mut c, konst, "usize", &format!("{:#x}", parse_addr(v)));
    }
    fs::write(out.join("chip_generated.rs"), c).unwrap();

    // The isolation facts the MMU backend compiles against: the blocks a
    // device window may be granted in. `src/arch/aarch64/isolation.rs`
    // includes the result.
    let mut generated = String::new();
    emit_device_ranges(&mut generated, silicon.isolation.as_ref());
    fs::write(out.join("isolation_generated.rs"), generated).unwrap();
}

fn emit_board_pcie_aliases(out: &Path, board_toml: &str) {
    let aliases = fs::read_to_string(board_toml)
        .ok()
        .and_then(|c| toml::from_str::<BoardToml>(&c).ok())
        .and_then(|b| b.platform)
        .and_then(|p| p.pcie)
        .map(|p| p.aliases)
        .unwrap_or_default();

    let mut g = String::from(
        "// Auto-generated by build.rs from the active board TOML [platform.pcie] — do not edit.\n\
         pub const ALIASES: &[PcieAlias] = &[\n",
    );
    for a in &aliases {
        let root = match a.root.as_str() {
            "pcie1" => "PcieRoot::Pcie1",
            "pcie2" => "PcieRoot::Pcie2",
            other => {
                panic!("{board_toml}: unknown pcie alias root {other:?} (expected pcie1|pcie2)")
            }
        };
        g.push_str(&format!(
            "    PcieAlias {{ name: {:?}, root: {root}, bus: {}, dev: {}, func: {} }},\n",
            a.name, a.bus, a.dev, a.func
        ));
    }
    g.push_str("];\n");
    File::create(out.join("board_pcie_aliases.rs"))
        .unwrap()
        .write_all(g.as_bytes())
        .unwrap();
}

/// The RP board's facts as `board_generated.rs` (`platform::chip` includes
/// it): the system clock the board runs the die at, its crystal, the header
/// pins of its fallback console and whether that console's reset interface
/// is open. A build that names no board (clippy, a plain `cargo build`) is
/// silicon-level: the die's production clock, the 12 MHz crystal every RP
/// board in this tree fits, no console header and a closed reset interface.
fn emit_rp_board(
    out: &Path,
    silicon: &str,
    k: &KernelConfig,
    has_otp: bool,
    board: Option<&(String, BoardToml)>,
) {
    let path = board.map_or("(no board)", |(p, _)| p.as_str());
    let hw = board.and_then(|(_, b)| b.hardware.as_ref());
    let mut g = format!("// Generated by build.rs from {path} and {silicon} — do not edit\n\n");
    let deadline = step_deadline_us(silicon, board.map(|(_, b)| b));
    emit_const(&mut g, "STEP_DEADLINE_US", "u32", &format!("{deadline}"));

    // The system clock: the silicon's production figure unless the board
    // runs the die faster, which only a silicon declaring an overclock
    // profile admits, and only up to it.
    let sys_hz = hw
        .and_then(|h| h.clock.as_ref())
        .map_or(k.sys_hz, |c| c.sys_hz);
    assert!(
        (1_000_000..=400_000_000).contains(&sys_hz),
        "{path}: sys clock {sys_hz} Hz is outside any plausible RP range"
    );
    if let Some(oc) = k.overclock_sys_hz {
        assert!(
            oc > k.sys_hz,
            "overclock_sys_hz ({oc}) must exceed the production sys_hz ({})",
            k.sys_hz
        );
    }
    if sys_hz > k.sys_hz {
        let ceiling = k.overclock_sys_hz.unwrap_or_else(|| {
            panic!(
                "{path}: [hardware.clock] sys_hz {sys_hz} exceeds the silicon's production \
                 {} Hz, and the silicon declares no overclock_sys_hz",
                k.sys_hz
            )
        });
        assert!(
            sys_hz <= ceiling,
            "{path}: [hardware.clock] sys_hz {sys_hz} exceeds the silicon's overclock_sys_hz {ceiling}"
        );
    }
    // The kernel programs no core voltage, and its clock bring-up refuses a
    // clock the default voltage does not support: an image built past that
    // would park at boot, so it is not built.
    assert!(
        sys_hz <= k.default_voltage_max_hz,
        "{path}: [hardware.clock] sys_hz {sys_hz} exceeds the {} Hz the default core \
         voltage supports, which is all this kernel programs",
        k.default_voltage_max_hz
    );
    emit_const(&mut g, "SYS_CLK_HZ", "u32", &format!("{sys_hz}"));

    const FALLBACK_XOSC_HZ: u32 = 12_000_000;
    let xosc_hz = hw
        .and_then(|h| h.xosc.as_ref())
        .map_or(FALLBACK_XOSC_HZ, |x| x.hz);
    assert!(
        (1_000_000..=50_000_000).contains(&xosc_hz),
        "xosc {xosc_hz} Hz is not a plausible RP crystal"
    );
    emit_const(&mut g, "XOSC_HZ", "u32", &format!("{xosc_hz}"));

    // Which header pins carry the fallback console is board wiring. Absent
    // when a board has no such header, so a build for one cannot quietly
    // drive two arbitrary pins; the code that reads these is gated on the
    // `console_uart` cfg set here.
    if let Some(c) = hw.and_then(|h| h.console_uart.as_ref()) {
        emit_const(
            &mut g,
            "CONSOLE_UART_TX_PIN",
            "u8",
            &format!("{}", c.tx_pin),
        );
        emit_const(
            &mut g,
            "CONSOLE_UART_RX_PIN",
            "u8",
            &format!("{}", c.rx_pin),
        );
        assert!(
            (300..=4_000_000).contains(&c.baud),
            "console baud {} is outside any plausible range",
            c.baud
        );
        emit_const(&mut g, "CONSOLE_UART_BAUD", "u32", &format!("{}", c.baud));
        println!("cargo:rustc-cfg=console_uart");
    }
    let bootsel_reset = match board
        .and_then(|(_, b)| b.console.as_ref())
        .and_then(|c| c.bootsel_reset.as_deref())
    {
        None | Some("closed") => false,
        Some("open") => true,
        Some(other) => panic!("{path}: [console] bootsel_reset {other:?} is not open|closed"),
    };
    emit_const(
        &mut g,
        "CONSOLE_BOOTSEL_RESET",
        "bool",
        if bootsel_reset { "true" } else { "false" },
    );
    let provision = board
        .and_then(|(_, b)| b.seal.as_ref())
        .is_some_and(|s| s.provision_otp);
    assert!(
        !provision || has_otp,
        "{path}: [seal] provision_otp on a die with no OTP seal page"
    );
    emit_const(
        &mut g,
        "SEAL_PROVISION_OTP",
        "bool",
        if provision { "true" } else { "false" },
    );
    fs::write(out.join("board_generated.rs"), g).unwrap();
}

enum Rp {
    Rp2040,
    Rp2350,
}

/// Hold the linker memory map to the silicon's pool zones
/// (`[[power.pool_zones]]`): where a silicon splits the kernel pool, the map
/// places the pool at the retained zone's base (`__kernel_pool_base`) and
/// `kernel_pool_kb` is the two zones together, so the pool ends where the
/// cold zone does; where it does not, the map places no pool of its own.
fn check_pool_zones(toml_path: &str, toml_text: &str, script: &[u8], pool_kb: u32) {
    let doc: toml::Table = toml::from_str(toml_text).unwrap_or_else(|e| panic!("{toml_path}: {e}"));
    let facts = target_power::parse(toml_path, &doc, None).unwrap_or_else(|e| panic!("{e}"));
    let text = std::str::from_utf8(script).expect("linker memory map is text");
    let base = text.lines().map(str::trim).find_map(|l| {
        let v = l.strip_prefix("__kernel_pool_base")?.trim_start();
        let v = v.strip_prefix('=')?.trim().trim_end_matches(';').trim();
        Some(parse_hex(v))
    });
    match (&facts.pool_zones, base) {
        (Some((r, c)), Some(base)) => {
            assert!(
                u64::from(base) == r.base,
                "{toml_path}: the linker map places the kernel pool at {base:#x}, and \
                 [[power.pool_zones]] puts the retained zone at {:#x}",
                r.base
            );
            assert!(
                u64::from(pool_kb) * 1024 == r.len + c.len,
                "{toml_path}: [kernel] kernel_pool_kb ({pool_kb}) is not the two pool zones \
                 together ({} KiB)",
                (r.len + c.len) / 1024
            );
        }
        (None, None) => {}
        (Some(_), None) => panic!(
            "{toml_path}: [[power.pool_zones]] splits the kernel pool, and the linker map \
             places no `__kernel_pool_base`"
        ),
        (None, Some(_)) => panic!(
            "{toml_path}: the linker map places the kernel pool at `__kernel_pool_base`, and \
             the silicon states no [[power.pool_zones]]"
        ),
    }
}

fn emit_rp(out: &Path, family: Rp) {
    let is_rp2040 = matches!(family, Rp::Rp2040);
    let linker_script = if is_rp2040 {
        include_bytes!("linker/memory-rp2040.x") as &[u8]
    } else {
        include_bytes!("linker/memory-rp2350.x") as &[u8]
    };
    File::create(out.join("memory.x"))
        .unwrap()
        .write_all(linker_script)
        .unwrap();

    let toml_path = if is_rp2040 {
        "targets/silicon/rp2040.toml"
    } else {
        "targets/silicon/rp2350.toml"
    };
    let content =
        fs::read_to_string(toml_path).unwrap_or_else(|e| panic!("Failed to read {toml_path}: {e}"));
    let silicon: SiliconToml =
        toml::from_str(&content).unwrap_or_else(|e| panic!("Failed to parse {toml_path}: {e}"));
    let kernel = silicon
        .kernel
        .unwrap_or_else(|| panic!("{toml_path} missing [kernel] section"));

    let peripherals = silicon.peripherals.unwrap_or_default();
    assert!(
        peripherals.dma_channels.is_some(),
        "{toml_path} missing [peripherals] dma_channels"
    );
    // The stack is what the linker's RAM region leaves above the statics, so
    // the TOML's RAM size must be that region, not the die's total SRAM.
    let ram_bytes = linker_ram_bytes(linker_script)
        .unwrap_or_else(|| panic!("no RAM region in the {toml_path} linker memory map"));
    let toml_ram = silicon
        .memory
        .as_ref()
        .map(|m| parse_hex(&m.ram_size))
        .unwrap_or_else(|| panic!("{toml_path} missing [memory] ram_size"));
    assert!(
        toml_ram == ram_bytes,
        "{toml_path}: [memory] ram_size {toml_ram:#x} is not the linker's RAM region \
         ({ram_bytes:#x}), which is where the kernel's statics and stack live"
    );
    check_pool_zones(toml_path, &content, linker_script, kernel.kernel_pool_kb);
    let mut generated = generate_chip_rs(&kernel, is_rp2040, &peripherals, ram_bytes);
    let board = active_board(if is_rp2040 { "rp2040" } else { "rp2350" });
    emit_rp_board(out, toml_path, &kernel, !is_rp2040, board.as_ref());
    // The domain-to-core map, and the second core's stack and timer where
    // the map runs a domain there.
    let smp = emit_smp(out, toml_path);
    let runs_secondary = smp.domain_cores.iter().any(|&c| c != 0);
    assert!(
        runs_secondary == smp.secondary_stack.is_some(),
        "{toml_path}: [smp] secondary_stack is declared exactly when domain_cores runs a \
         domain off core 0"
    );
    assert!(
        runs_secondary == kernel.timers.secondary.is_some(),
        "{toml_path}: [kernel.timers] secondary is declared exactly when [smp] domain_cores \
         runs a domain off core 0"
    );
    // Core 1's stack is a static the kernel links (`rp_core1`), sized here.
    if let Some(stack) = &smp.secondary_stack {
        let size = stack.size_kb * 1024;
        let reserve = stack.reserve_kb * 1024;
        assert!(
            reserve < size,
            "{toml_path}: [smp] secondary_stack reserve_kb leaves no stack for a module"
        );
        emit_const(
            &mut generated,
            "SECONDARY_STACK_SIZE",
            "usize",
            &format!("{size}"),
        );
        emit_const(
            &mut generated,
            "SECONDARY_STACK_RESERVE",
            "usize",
            &format!("{reserve}"),
        );
    }
    // Isolation facts. A silicon with no [isolation] section compiles no
    // backend in, so these default to "no protection unit".
    let (model, regions) = match &silicon.isolation {
        Some(i) => (
            i.region_model.clone().unwrap_or_else(|| "none".into()),
            i.regions.unwrap_or(0),
        ),
        None => ("none".into(), 0),
    };
    assert!(
        matches!(model.as_str(), "none" | "pmsav7" | "pmsav8"),
        "{toml_path}: [isolation] region_model '{model}' is not an MPU model"
    );
    emit_const(
        &mut generated,
        "ISOLATION_PMSAV8",
        "bool",
        if model == "pmsav8" { "true" } else { "false" },
    );
    emit_const(
        &mut generated,
        "ISOLATION_PMSAV7",
        "bool",
        if model == "pmsav7" { "true" } else { "false" },
    );
    emit_const(
        &mut generated,
        "ISOLATION_REGIONS",
        "u8",
        &format!("{regions}"),
    );
    emit_device_ranges(&mut generated, silicon.isolation.as_ref());
    // The peripheral gate, and each grantable block's register in it (0 for
    // a block with none), parallel to `DEVICE_RANGES`.
    let iso = silicon.isolation.as_ref();
    let gates: Vec<String> = iso
        .and_then(|i| i.device_ranges.as_ref())
        .into_iter()
        .flatten()
        .map(|r| format!("0x{:x}", r.gate.as_deref().map(parse_hex).unwrap_or(0)))
        .collect();
    emit_const(
        &mut generated,
        "DEVICE_RANGE_GATES",
        "&[u32]",
        &format!("&[{}]", gates.join(", ")),
    );
    let gate = match iso.and_then(|i| i.peripheral_gate.as_ref()) {
        Some(g) => format!(
            "Some((0x{:08x}, 0x{:x}, 0x{:x}))",
            parse_hex(&g.base),
            parse_hex(&g.first),
            parse_hex(&g.last)
        ),
        None => "None".into(),
    };
    emit_const(
        &mut generated,
        "PERIPHERAL_GATE",
        "Option<(u32, u32, u32)>",
        &gate,
    );
    // The whole XIP flash, which a contained module may read and execute,
    // and which the graph slots and the parameter store are partitioned from.
    // Its size is the board's when the build names one: the silicon's figure
    // is only the default a board without a `[hardware.flash]` keeps.
    if let Some(m) = &silicon.memory {
        if let (Some(b), Some(z)) = (&m.flash_base, &m.flash_size) {
            let board_flash = board
                .as_ref()
                .and_then(|(_, b)| b.hardware.as_ref())
                .and_then(|h| h.flash.as_ref());
            emit_hex_const(&mut generated, "FLASH_BASE", b);
            match board_flash {
                Some(f) => emit_hex_const(&mut generated, "FLASH_SIZE", &f.size),
                None => emit_hex_const(&mut generated, "FLASH_SIZE", z),
            }
            if let Some(r) = &m.kernel_flash_reserve {
                emit_hex_const(&mut generated, "KERNEL_FLASH_RESERVE", r);
            }
            let rom = m
                .rom_size
                .as_deref()
                .expect("[memory] rom_size: the bootrom's size");
            emit_hex_const(&mut generated, "ROM_SIZE", rom);
            // The flash part's geometry: the board's when it names one, else
            // the silicon's. Not guessed: the partition and the data store
            // are cut to it.
            let erase = board_flash
                .and_then(|f| f.erase_size.clone())
                .or_else(|| m.flash_erase_size.clone())
                .expect("[memory] flash_erase_size: the flash part's erase unit");
            let program = board_flash
                .and_then(|f| f.program_size.clone())
                .or_else(|| m.flash_program_size.clone())
                .expect("[memory] flash_program_size: the flash part's program page");
            emit_hex_const(&mut generated, "FLASH_ERASE_SIZE", &erase);
            emit_hex_const(&mut generated, "FLASH_PROGRAM_SIZE", &program);
            if let Some(base) = &m.flash_uncached_base {
                let hz = board_flash
                    .and_then(|f| f.read_hz)
                    .or(m.flash_read_hz)
                    .filter(|&hz| hz > 0)
                    .expect("[memory] flash_read_hz: the flash part's fastest quad read");
                emit_hex_const(&mut generated, "FLASH_UNCACHED_BASE", base);
                emit_const(&mut generated, "FLASH_READ_HZ", "u32", &hz.to_string());
            }
        }
    }
    File::create(out.join("chip_generated.rs"))
        .unwrap()
        .write_all(generated.as_bytes())
        .unwrap();

    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rerun-if-changed=linker/memory-rp2350.x");
    println!("cargo:rerun-if-changed=linker/memory-rp2040.x");
    println!("cargo:rerun-if-changed=targets/silicon/rp2040.toml");
    println!("cargo:rerun-if-changed=targets/silicon/rp2350.toml");
}
