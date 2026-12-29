//! The RP USB console: the device controller (DCD) and the function it
//! presents, a CDC-ACM serial port beside picotool's reset interface.
//!
//! The controller's bring-up and event drain are the board's; the control
//! pipe, the CDC state, the descriptor set and the reset interface are pure
//! logic over owned state, compiled on every build so a host test drives
//! them. Whether the reset interface may reboot the board is the board's
//! `[console] bootsel_reset`.

/// CDC-ACM requests, line state and the transmit queue.
pub mod cdc;
/// The console's descriptor set.
pub mod cdc_descriptors;
/// The console: the device stack's state and step, the log drain, the
/// reset-interface requests.
#[cfg(feature = "rp")]
pub mod console;
/// The control pipe's stages and standard requests.
pub mod control;
/// The device controller: bring-up, endpoint configuration and the event
/// drain.
#[cfg(feature = "rp")]
pub mod controller;
/// Descriptor type codes and lengths.
pub mod descriptor;
/// The device-side pump over the control pipe, the CDC function and the
/// reset interface.
pub mod device;
/// The controller's registers and DPRAM allocation.
pub mod dpram;
/// The controller's events and their interpretation.
pub mod events;
/// The device's identity: its serial number and string descriptors.
pub mod identity;
/// The console's link: when the pull-up is up, and its hold on the bus.
pub mod link;
/// The reset interface picotool drives, and its request codes.
pub mod reset_interface;
