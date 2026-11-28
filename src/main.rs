//! The firmware image of a bare-metal platform: its reset vector, vector
//! table, boot sequence and panic handler are the selected platform's
//! (`fluxor::platform::<p>`), linked in whole from the library.

#![no_std]
#![no_main]

extern crate fluxor;
