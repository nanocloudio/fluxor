//! The mouse of a host window, and its capture.
//!
//! A node of the application's accessibility tree can ask the host to do
//! something itself (`accessibility::HOST_ACTION_*`): of those, a window
//! captures the pointer and shows itself fullscreen ([`OFFERED`]). A press of
//! the primary button inside such a node, released inside it too, runs its
//! action. A captured mouse has no position from then on, and its motion goes
//! out relative (`KIND_MOVE_REL`) between `KIND_CAPTURE_START` and
//! `KIND_CAPTURE_END`. Escape, or the window losing the focus, lets it go.
//!
//! [`Mouse`] is what both the window and the headless script put their mouse
//! through, so a script's click does as a window's does. It holds no window:
//! the caller carries out the action [`Mouse::button`] answers, and tells the
//! mouse once the window system has given it the grab.

use fluxor_abi::contracts::accessibility as tree;
use fluxor_abi::contracts::input::pointer;
use fluxor_host_lane::input_queue::{RecordQueue, Wheel};

use crate::window_input::pointer_record;

/// The mouse's pointer id. Touch contacts follow it.
pub const MOUSE: u8 = 0;

/// The host actions a window carries out, a bit each
/// (`accessibility::host_action_bit`).
pub const OFFERED: u8 = tree::host_action_bit(tree::HOST_ACTION_POINTER_CAPTURE)
    | tree::host_action_bit(tree::HOST_ACTION_FULLSCREEN);

/// The bits of [`OFFERED`] in force: a mouse `captured`, a window shown
/// `fullscreen`.
pub fn held(captured: bool, fullscreen: bool) -> u8 {
    let bit = |on: bool, action: u8| if on { tree::host_action_bit(action) } else { 0 };
    bit(captured, tree::HOST_ACTION_POINTER_CAPTURE) | bit(fullscreen, tree::HOST_ACTION_FULLSCREEN)
}

/// A node with a host action: a rectangle in 1/64 surface pixel, as the tree
/// has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionNode {
    pub id: u32,
    /// `accessibility::HOST_ACTION_*`, one of [`OFFERED`].
    pub action: u8,
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl ActionNode {
    /// Whether the surface pixel at `at` is inside the node: its centre is.
    pub fn contains(&self, at: (i16, i16)) -> bool {
        let inside = |p: i16, start: i32, len: i32| {
            let centre = i64::from(p) * 64 + 32;
            let start = i64::from(start);
            centre >= start && centre < start + i64::from(len)
        };
        inside(at.0, self.x, self.w) && inside(at.1, self.y, self.h)
    }
}

/// The mouse as its records tell it.
#[derive(Default)]
pub struct Mouse {
    /// The last position, in surface pixels.
    at: (i16, i16),
    /// The buttons held.
    buttons: u8,
    captured: bool,
    /// The node with a host action the primary button went down in.
    pressed: Option<u32>,
    /// Captured motion not yet sent: the part of a surface pixel left over.
    rest: (f64, f64),
}

impl Mouse {
    pub fn is_captured(&self) -> bool {
        self.captured
    }

    /// The mouse moved to `at`. Nothing while it is captured: a window system
    /// that confines the cursor still reports where it stands.
    pub fn moved(&mut self, at: (i16, i16), modifiers: u8, out: &mut RecordQueue) {
        if self.captured {
            return;
        }
        self.at = at;
        self.send(pointer::KIND_MOVE, modifiers, out);
    }

    /// The mouse came over the surface (`KIND_ENTER`) or left it
    /// (`KIND_LEAVE`).
    pub fn crossed(&mut self, kind: u8, modifiers: u8, out: &mut RecordQueue) {
        if !self.captured {
            self.send(kind, modifiers, out);
        }
    }

    /// The mouse is at `at`, said by the button that is about to go down or up
    /// there.
    pub fn stands(&mut self, at: (i16, i16)) {
        self.at = at;
    }

    /// The button `bit` went down or up; 0 is a button the record has no bit
    /// for, and is left out. `nodes` are the nodes with a host action. The
    /// action of the one just clicked, if one was.
    ///
    /// The release of a button not held here is left out: it was pressed
    /// elsewhere, or the capture's end already said that nothing is held.
    pub fn button(
        &mut self,
        bit: u8,
        down: bool,
        modifiers: u8,
        nodes: &[ActionNode],
        out: &mut RecordQueue,
    ) -> Option<u8> {
        if bit == 0 || (!down && self.buttons & bit == 0) {
            return None;
        }
        if down {
            self.buttons |= bit;
        } else {
            self.buttons &= !bit;
        }
        let kind = if down {
            pointer::KIND_DOWN
        } else {
            pointer::KIND_UP
        };
        self.send(kind, modifiers, out);
        if self.captured || bit != pointer::BTN_PRIMARY {
            return None;
        }
        if down {
            self.pressed = nodes.iter().find(|n| n.contains(self.at)).map(|n| n.id);
            return None;
        }
        let pressed = self.pressed.take();
        nodes
            .iter()
            .find(|n| Some(n.id) == pressed && n.contains(self.at))
            .map(|n| n.action)
    }

    /// The wheel turned by `(dx, dy)` of `unit`.
    pub fn wheel(&mut self, unit: u8, by: (i32, i32), modifiers: u8, out: &mut RecordQueue) {
        let (x, y) = self.position();
        out.push_wheel(&Wheel {
            pointer_id: MOUSE,
            unit,
            buttons: self.buttons,
            modifiers,
            x,
            y,
            dx: by.0,
            dy: by.1,
        });
    }

    /// The captured mouse moved by `(dx, dy)` window pixels, `scale` of them
    /// a surface pixel. A part of a pixel waits for the rest of it, so slow
    /// motion is not lost.
    pub fn motion(&mut self, by: (f64, f64), scale: u32, modifiers: u8, out: &mut RecordQueue) {
        if !self.captured {
            return;
        }
        let scale = f64::from(scale.max(1));
        let whole = |rest: &mut f64, by: f64| {
            *rest += by / scale;
            let whole = rest.trunc();
            *rest -= whole;
            whole as i32
        };
        let dx = whole(&mut self.rest.0, by.0);
        let dy = whole(&mut self.rest.1, by.1);
        out.push_motion(MOUSE, self.buttons, modifiers, dx, dy);
    }

    /// The window system holds the mouse for this window.
    pub fn capture(&mut self, modifiers: u8, out: &mut RecordQueue) {
        if self.captured {
            return;
        }
        self.captured = true;
        self.rest = (0.0, 0.0);
        self.send(pointer::KIND_CAPTURE_START, modifiers, out);
    }

    /// Let the mouse go: nothing is held after it. Whether it was captured.
    pub fn let_go(&mut self, modifiers: u8, out: &mut RecordQueue) -> bool {
        self.pressed = None;
        if !self.captured {
            return false;
        }
        self.buttons = 0;
        self.send(pointer::KIND_CAPTURE_END, modifiers, out);
        self.captured = false;
        true
    }

    /// Where records say the mouse is: nowhere while it is captured.
    fn position(&self) -> (i16, i16) {
        if self.captured {
            (0, 0)
        } else {
            self.at
        }
    }

    fn send(&self, kind: u8, modifiers: u8, out: &mut RecordQueue) {
        let (x, y) = self.position();
        out.push(&pointer_record(kind, MOUSE, self.buttons, modifiers, x, y));
    }
}
