pub mod adc_raw;
pub mod dma_raw;
pub mod flash_layout;
pub mod i2c_raw;
/// PIO capability contract — RP silicon only, so it lives here rather
/// than the portable HAL (docs/architecture/hal_architecture.md
/// D-HW-TAXONOMY).
pub mod pio;
pub mod pio_raw;
pub mod pwm_raw;
pub mod raw_claim;
pub mod spi_raw;
pub mod uart_raw;
