//! USB descriptor type codes (USB 2.0 Table 9-5), and the non-zero
//! endpoints a function's descriptor set declares, as the device controller
//! configures them.

/// Descriptor types (USB 2.0 Table 9-5).
pub mod desc_type {
    /// Device descriptor.
    pub const DEVICE: u8 = 0x01;
    /// Configuration descriptor.
    pub const CONFIGURATION: u8 = 0x02;
    /// String descriptor.
    pub const STRING: u8 = 0x03;
    /// Interface descriptor.
    pub const INTERFACE: u8 = 0x04;
    /// Endpoint descriptor.
    pub const ENDPOINT: u8 = 0x05;
    /// Binary Object Store.
    pub const BOS: u8 = 0x0f;
    /// SuperSpeed endpoint companion.
    pub const SS_ENDPOINT_COMPANION: u8 = 0x30;
}

/// How an endpoint moves data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transfer {
    Bulk,
    Interrupt,
}

/// A non-zero endpoint a function's descriptor set declares: what the
/// controller allocates a buffer for and enables. Built from the same
/// constants the descriptors carry, so the hardware is configured from what
/// the host was told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// `bEndpointAddress`: the number, and bit 7 set for IN.
    pub address: u8,
    /// `wMaxPacketSize`.
    pub max_packet: u16,
    pub transfer: Transfer,
}

impl Endpoint {
    /// The endpoint number.
    pub const fn number(&self) -> u8 {
        self.address & 0x0f
    }

    /// Whether data moves device to host.
    pub const fn is_in(&self) -> bool {
        self.address & 0x80 != 0
    }
}
