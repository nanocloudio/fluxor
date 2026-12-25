//! `linux_input_keyboard` on the lane: every keyboard's events into
//! [`Keyboards`], and its records out.

use fluxor_abi::answer;
use fluxor_host_lane::provider::{Call, Handler, Outbox, Poll, Wake};
use fluxor_host_lane::ring::Push;
use fluxor_provider_evdev::event::Event;
use fluxor_provider_evdev::keyboard::{is_keyboard, Keyboards, WAITING_MAX};
use fluxor_provider_evdev::KeyboardArgs;

use crate::devices::{Devices, Read};
use crate::IDLE;

pub struct Keyboard {
    devices: Devices,
    /// Each keyboard is to be kept for this process alone.
    grab: bool,
    /// The keyboards not yet kept so.
    ungrabbed: Vec<u32>,
    keyboards: Keyboards,
    /// The events of one read.
    events: Vec<Event>,
}

impl Keyboard {
    pub fn new(args: &KeyboardArgs) -> std::io::Result<Keyboard> {
        Ok(Keyboard {
            devices: Devices::new("linux_input_keyboard", &args.path, false)?,
            grab: args.grab,
            ungrabbed: Vec::new(),
            keyboards: Keyboards::default(),
            events: Vec::new(),
        })
    }

    /// Read `id` until it has nothing more, or as much waits for the lane as
    /// may: the kernel keeps the rest, and says so when it cannot.
    fn read(&mut self, id: u32) -> bool {
        let mut moved = false;
        while self.keyboards.waiting() < WAITING_MAX {
            self.events.clear();
            let read = self.devices.read(id, &mut self.events);
            for &event in &self.events {
                self.keyboards.event(id, event);
            }
            match read {
                Read::Some => {}
                Read::Nothing => return moved,
                Read::Dropped => {
                    let (held, _) = self.devices.state(id);
                    self.keyboards.resync(id, &held);
                }
                Read::Ended | Read::Gone => {
                    self.keyboards.gone(id);
                    return true;
                }
            }
            moved = true;
        }
        moved
    }

    fn relay(&mut self, out: &mut Outbox<'_>) {
        self.keyboards
            .relay(|r| !matches!(out.send(0, r), Err(Push::Full)));
    }
}

impl Handler for Keyboard {
    fn call(&mut self, _call: &Call<'_>, _out: &mut [u8]) -> (i32, usize) {
        (answer::UNKNOWN_OP, 0)
    }

    fn wake(&self) -> Wake {
        Wake {
            fd: Some(self.devices.fd()),
            within: IDLE,
        }
    }

    fn poll(&mut self, out: &mut Outbox<'_>) -> Poll {
        self.relay(out);
        self.devices.gather();
        // A key held as its keyboard is opened was pressed for whoever read it
        // then: it is this module's from its next press.
        for (id, _) in self.devices.found(|d| is_keyboard(&d.keys)) {
            if self.grab {
                self.ungrabbed.push(id);
            }
        }
        let mut moved = false;
        for id in self.devices.ids() {
            moved |= self.read(id);
        }
        // Whoever else reads a keyboard hears nothing more of it once it is
        // grabbed, so not before it holds no key they saw go down.
        let devices = &self.devices;
        self.ungrabbed.retain(|&id| {
            let held = !devices.state(id).0.is_empty();
            if !held {
                devices.grab(id);
            }
            held
        });
        self.relay(out);
        if self.keyboards.waiting() > 0 {
            Poll::Holding
        } else if moved {
            Poll::Busy
        } else {
            Poll::Idle
        }
    }
}
