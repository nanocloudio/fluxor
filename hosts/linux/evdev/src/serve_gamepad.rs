//! `linux_input_gamepad` on the lane: every pad's events into [`Pads`], its
//! records out, and the rumbles of the `feedback` input to the pads' motors.

use fluxor_abi::answer;
use fluxor_abi::contracts::input::gamepad as pad;
use fluxor_host_lane::provider::{Call, Handler, Outbox, Poll, Wake};
use fluxor_host_lane::ring::Push;
use fluxor_provider_evdev::event::Event;
use fluxor_provider_evdev::gamepad::{is_pad, Description, Pads, WAITING_MAX};
use fluxor_provider_evdev::{gamepad_ch as ch, GamepadArgs};

use crate::devices::{Devices, Read};
use crate::IDLE;

pub struct Gamepad {
    devices: Devices,
    pads: Pads,
    /// The device in each slot.
    slots: [Option<u32>; pad::MAX_GAMEPADS],
    /// The events of one read.
    events: Vec<Event>,
    /// Bytes of `feedback` not yet a whole record.
    feedback: Vec<u8>,
}

impl Gamepad {
    pub fn new(args: &GamepadArgs) -> std::io::Result<Gamepad> {
        Ok(Gamepad {
            devices: Devices::new("linux_input_gamepad", &args.path, args.feedback)?,
            pads: Pads::default(),
            slots: [None; pad::MAX_GAMEPADS],
            events: Vec::new(),
            feedback: Vec::new(),
        })
    }

    fn slot_of(&self, id: u32) -> Option<usize> {
        self.slots.iter().position(|&s| s == Some(id))
    }

    /// Device `id` is a pad to report. One that finds no slot is closed, and
    /// looked for again once a slot is free.
    fn attach(&mut self, id: u32, d: &Description) {
        match self.pads.attach(d) {
            Some(slot) => self.slots[slot] = Some(id),
            None => self.devices.close(id),
        }
    }

    fn detach(&mut self, id: u32) {
        if let Some(slot) = self.slot_of(id) {
            self.pads.detach(slot);
            self.slots[slot] = None;
            self.devices.look_again();
        }
    }

    /// Read `id` until it has nothing more, or as much of its pad waits for
    /// the lane as may: the kernel keeps the rest, and says so when it cannot.
    fn read(&mut self, id: u32) -> bool {
        let mut moved = false;
        while self
            .slot_of(id)
            .is_none_or(|slot| self.pads.waiting(slot) < WAITING_MAX)
        {
            self.events.clear();
            let read = self.devices.read(id, &mut self.events);
            // A FIFO is a pad while something writes it.
            if !self.events.is_empty() && self.slot_of(id).is_none() {
                self.attach(id, &Description::of_stream());
            }
            let Some(slot) = self.slot_of(id) else {
                match read {
                    Read::Some => continue,
                    _ => return moved,
                }
            };
            for &event in &self.events {
                self.pads.event(slot, event);
            }
            match read {
                Read::Some => {}
                Read::Nothing => return moved,
                Read::Dropped => {
                    let (held, axes) = self.devices.state(id);
                    self.pads.resync(slot, &held, &axes);
                }
                Read::Ended | Read::Gone => {
                    self.detach(id);
                    return true;
                }
            }
            moved = true;
        }
        moved
    }

    fn relay(&mut self, out: &mut Outbox<'_>) {
        self.pads
            .relay(|r| !matches!(out.send(ch::EVENTS, r), Err(Push::Full)));
    }
}

impl Handler for Gamepad {
    fn call(&mut self, _call: &Call<'_>, _out: &mut [u8]) -> (i32, usize) {
        (answer::UNKNOWN_OP, 0)
    }

    fn record(&mut self, i: usize, rec: &[u8], _out: &mut Outbox<'_>) {
        if i != ch::FEEDBACK {
            return;
        }
        self.feedback.extend_from_slice(rec);
        let whole = self.feedback.len() - self.feedback.len() % pad::EVENT_SIZE;
        let commands: Vec<u8> = self.feedback.drain(..whole).collect();
        for command in commands.chunks_exact(pad::EVENT_SIZE) {
            let command = <&[u8; pad::EVENT_SIZE]>::try_from(command)
                .ok()
                .and_then(pad::decode);
            let Some(pad::Event::Rumble {
                gamepad_id,
                effect_kind,
                duration_ms,
                strong,
                weak,
            }) = command
            else {
                continue;
            };
            let Some(id) = self.slots[usize::from(gamepad_id)] else {
                continue;
            };
            match effect_kind {
                pad::EFFECT_STOP => self.devices.rumble(id, 0, 0, 0),
                pad::EFFECT_DUAL_RUMBLE => self.devices.rumble(id, strong, weak, duration_ms),
                _ => {}
            }
        }
    }

    /// Nobody is left to stop a motor.
    fn ended(&mut self, i: usize, _cut: bool, _out: &mut Outbox<'_>) {
        if i == ch::FEEDBACK {
            self.feedback.clear();
            self.devices.still();
        }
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
        if self.pads.has_room() {
            for (id, description) in self.devices.found(is_pad) {
                // A FIFO is a pad from its first event.
                if !self.devices.is_stream(id) {
                    self.attach(id, &description);
                }
            }
        }
        let mut moved = false;
        for id in self.devices.ids() {
            moved |= self.read(id);
        }
        self.relay(out);
        if !self.pads.is_empty() {
            Poll::Holding
        } else if moved {
            Poll::Busy
        } else {
            Poll::Idle
        }
    }
}
