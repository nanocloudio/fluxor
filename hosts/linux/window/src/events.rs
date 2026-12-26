//! Headless mode's input: a script of the pointer, key and text input a
//! window would report, played in order and turned into the same records
//! ([`crate::window_input`]), so a graph that takes input runs and is
//! tested with no window system.
//!
//! One step a line; `#` starts a comment. Positions are surface pixels.
//!
//! ```text
//! frame N         wait until the display has presented N frames
//! sleep MS        wait MS milliseconds
//! move X Y        the pointer moves to (X, Y)
//! down X Y        the primary button goes down at (X, Y)
//! up X Y          and up
//! click X Y       move, down and up at (X, Y)
//! wheel DX DY     the wheel turns DX, DY detents at the pointer
//! motion DX DY    a captured pointer moves by (DX, DY)
//! key NAME        a key goes down and up; NAME is one character or
//!                 backspace, tab, enter, escape, space, delete, insert,
//!                 home, end, pageup, pagedown, left, up, right, down, f1..f24
//! keydown NAME    a key goes down; keyup NAME, up
//! type TEXT       each character of the rest of the line typed as a key
//!                 that commits it as text
//! resize W H      the display now presents W x H
//! ```
//!
//! A click on a node with a host action a window carries out does what it
//! does in a window. One that shows the window fullscreen changes only what
//! the display reports; one that captures the pointer captures it:
//! its position is nothing to the application until `key escape` lets it go.

use std::time::{Duration, Instant};

use fluxor_abi::contracts::accessibility as tree;
use fluxor_abi::contracts::input::pointer;
use fluxor_host_lane::input_queue::RecordQueue;
use fluxor_host_lane::key_table;

use crate::capture::{self, ActionNode, Mouse};
use crate::window_input::{self, key_codes, KeyInput, TextInput};

/// One step of a script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Frame(u32),
    Sleep(Duration),
    Pointer {
        kind: u8,
        x: i16,
        y: i16,
    },
    Wheel {
        dx: i32,
        dy: i32,
    },
    /// Relative motion.
    Motion {
        dx: i32,
        dy: i32,
    },
    Key {
        code: u16,
        pressed: bool,
        text: Option<String>,
    },
    Resize(u32, u32),
}

/// The key code a script's key NAME stands for.
fn key_code(name: &str) -> Option<u16> {
    let mut chars = name.chars();
    if let (Some(c), None) = (chars.next(), chars.next()) {
        return Some(window_input::key_code_for_char(c)).filter(|&k| k != 0);
    }
    let lower = name.to_ascii_lowercase();
    if let Some(n) = lower.strip_prefix('f').and_then(|n| n.parse::<u16>().ok()) {
        return (1..=24).contains(&n).then(|| key_codes::F1 + n - 1);
    }
    Some(match lower.as_str() {
        "backspace" => key_codes::BACKSPACE,
        "tab" => key_codes::TAB,
        "enter" => key_codes::ENTER,
        "escape" => key_codes::ESCAPE,
        "space" => key_codes::SPACE,
        "delete" => key_codes::DELETE,
        "insert" => key_codes::INSERT,
        "home" => key_codes::HOME,
        "end" => key_codes::END,
        "pageup" => key_codes::PAGE_UP,
        "pagedown" => key_codes::PAGE_DOWN,
        "left" => key_codes::ARROW_LEFT,
        "up" => key_codes::ARROW_UP,
        "right" => key_codes::ARROW_RIGHT,
        "down" => key_codes::ARROW_DOWN,
        _ => return None,
    })
}

/// Parse a script; an error names its line.
pub fn parse(text: &str) -> Result<Vec<Step>, String> {
    let mut steps = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let at = |why: String| format!("events line {}: {why}", n + 1);
        let (verb, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        let rest = rest.trim();
        let nums = |count: usize| -> Result<Vec<i64>, String> {
            let v: Vec<i64> = rest
                .split_whitespace()
                .map(|w| {
                    w.parse::<i64>()
                        .map_err(|_| at(format!("`{w}` is not a number")))
                })
                .collect::<Result<_, _>>()?;
            if v.len() != count {
                return Err(at(format!("`{verb}` takes {count} numbers")));
            }
            Ok(v)
        };
        let point = || -> Result<(i16, i16), String> {
            let v = nums(2)?;
            let p = |x: i64| i16::try_from(x).map_err(|_| at(format!("{x} is off the surface")));
            Ok((p(v[0])?, p(v[1])?))
        };
        let key = |pressed: bool| -> Result<Step, String> {
            let code = key_code(rest).ok_or_else(|| at(format!("no key is named `{rest}`")))?;
            Ok(Step::Key {
                code,
                pressed,
                text: None,
            })
        };
        match verb {
            "frame" => steps.push(Step::Frame(
                u32::try_from(nums(1)?[0]).map_err(|_| at("a frame count is 0 or more".into()))?,
            )),
            "sleep" => steps.push(Step::Sleep(Duration::from_millis(
                u64::try_from(nums(1)?[0]).map_err(|_| at("a sleep is 0 ms or more".into()))?,
            ))),
            "move" | "down" | "up" => {
                let (x, y) = point()?;
                let kind = match verb {
                    "move" => pointer::KIND_MOVE,
                    "down" => pointer::KIND_DOWN,
                    _ => pointer::KIND_UP,
                };
                steps.push(Step::Pointer { kind, x, y });
            }
            "click" => {
                let (x, y) = point()?;
                for kind in [pointer::KIND_MOVE, pointer::KIND_DOWN, pointer::KIND_UP] {
                    steps.push(Step::Pointer { kind, x, y });
                }
            }
            "wheel" | "motion" => {
                let v = nums(2)?;
                let d = |x: i64| i32::try_from(x).map_err(|_| at(format!("{x} is too far")));
                let (dx, dy) = (d(v[0])?, d(v[1])?);
                steps.push(if verb == "wheel" {
                    Step::Wheel { dx, dy }
                } else {
                    Step::Motion { dx, dy }
                });
            }
            "key" => {
                steps.push(key(true)?);
                steps.push(key(false)?);
            }
            "keydown" => steps.push(key(true)?),
            "keyup" => steps.push(key(false)?),
            "type" => {
                if rest.is_empty() {
                    return Err(at("`type` takes the text to type".into()));
                }
                for c in rest.chars() {
                    let code = window_input::key_code_for_char(c);
                    steps.push(Step::Key {
                        code,
                        pressed: true,
                        text: Some(c.to_string()),
                    });
                    steps.push(Step::Key {
                        code,
                        pressed: false,
                        text: None,
                    });
                }
            }
            "resize" => {
                let v = nums(2)?;
                let side = |x: i64| {
                    u32::try_from(x)
                        .ok()
                        .filter(|&s| (1..=u32::from(crate::display::MAX_EXTENT)).contains(&s))
                        .ok_or_else(|| {
                            at(format!(
                                "a side of {x} is not 1..={}",
                                crate::display::MAX_EXTENT
                            ))
                        })
                };
                steps.push(Step::Resize(side(v[0])?, side(v[1])?));
            }
            other => return Err(at(format!("`{other}` is no step"))),
        }
    }
    Ok(steps)
}

/// Where the records of a script's steps go, and the nodes with a host action
/// as the script plays.
pub struct Sinks<'a> {
    pub actions: &'a [ActionNode],
    pub pointer: &'a mut RecordQueue,
    pub keys: &'a mut RecordQueue,
    pub text: &'a mut RecordQueue,
    pub extent: &'a mut Option<(u32, u32)>,
}

/// A script being played.
pub struct Player {
    steps: Vec<Step>,
    next: usize,
    /// The end of the sleep in progress.
    until: Option<Instant>,
    mouse: Mouse,
    /// Shown fullscreen, had there been a window.
    fullscreen: bool,
    text: TextInput,
}

impl Player {
    pub fn new(steps: Vec<Step>) -> Player {
        Player {
            steps,
            next: 0,
            until: None,
            mouse: Mouse::default(),
            fullscreen: false,
            text: TextInput::default(),
        }
    }

    /// The host actions in force, a bit each.
    pub fn held(&self) -> u8 {
        capture::held(self.mouse.is_captured(), self.fullscreen)
    }

    /// Whether every step has been played.
    pub fn done(&self) -> bool {
        self.next == self.steps.len()
    }

    /// Play the steps that are due, `presented` frames having been shown at
    /// `now`; records go where `sinks` says, for the ports `wired`. Whether
    /// a step was played.
    pub fn play(
        &mut self,
        presented: u32,
        now: Instant,
        wired: crate::display::Wired,
        sinks: &mut Sinks<'_>,
    ) -> bool {
        let mut played = false;
        while let Some(step) = self.steps.get(self.next) {
            match step {
                Step::Frame(n) if presented < *n => break,
                Step::Sleep(d) => match self.until {
                    None => {
                        self.until = Some(now + *d);
                        continue;
                    }
                    Some(t) if now < t => break,
                    Some(_) => self.until = None,
                },
                Step::Frame(_) => {}
                Step::Pointer { kind, x, y } => {
                    let mut unwired = RecordQueue::default();
                    let out = if wired.pointer {
                        &mut *sinks.pointer
                    } else {
                        &mut unwired
                    };
                    if *kind == pointer::KIND_MOVE {
                        self.mouse.moved((*x, *y), 0, out);
                    } else {
                        let down = *kind == pointer::KIND_DOWN;
                        self.mouse.stands((*x, *y));
                        let bit = pointer::BTN_PRIMARY;
                        match self.mouse.button(bit, down, 0, sinks.actions, out) {
                            Some(tree::HOST_ACTION_POINTER_CAPTURE) if wired.pointer => {
                                self.mouse.capture(0, out);
                            }
                            Some(tree::HOST_ACTION_FULLSCREEN) => {
                                self.fullscreen = !self.fullscreen;
                            }
                            _ => {}
                        }
                    }
                }
                Step::Wheel { dx, dy } => {
                    if wired.pointer {
                        let by = window_input::wheel_from_lines(*dx as f32, *dy as f32);
                        self.mouse
                            .wheel(pointer::WHEEL_DETENTS, by, 0, sinks.pointer);
                    }
                }
                Step::Motion { dx, dy } => {
                    let by = (f64::from(*dx), f64::from(*dy));
                    self.mouse.motion(by, 1, 0, sinks.pointer);
                }
                Step::Key {
                    code,
                    pressed,
                    text,
                } => {
                    let let_go = *pressed
                        && *code == key_codes::ESCAPE
                        && self.mouse.let_go(0, sinks.pointer);
                    let mut unwired = RecordQueue::default();
                    let keys = if wired.keys {
                        &mut *sinks.keys
                    } else {
                        &mut unwired
                    };
                    // The Escape that lets the mouse go is the host's.
                    if !let_go {
                        self.text.key(
                            &KeyInput {
                                pressed: *pressed,
                                repeat: false,
                                modifiers: 0,
                                key_code: *code,
                                scan_code: key_table::scan_code_of(*code),
                                text: text.as_deref(),
                            },
                            wired.text,
                            keys,
                            sinks.text,
                        );
                    }
                }
                Step::Resize(w, h) => *sinks.extent = Some((*w, *h)),
            }
            self.next += 1;
            played = true;
        }
        played
    }

    /// How long until the sleep in progress ends, if one is.
    pub fn due_in(&self, now: Instant) -> Option<Duration> {
        self.until.map(|t| t.saturating_duration_since(now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::display::Wired;
    use fluxor_abi::contracts::input::{key, text};

    #[test]
    fn a_script_parses_to_its_steps_and_names_a_bad_line() {
        let steps = parse("# a comment\nframe 1\nclick 10 20 # trailing\nkey backspace\ntype ab\nresize 320 200\nsleep 5\n").unwrap();
        assert_eq!(steps[0], Step::Frame(1));
        assert_eq!(
            steps[1..4],
            [
                Step::Pointer {
                    kind: pointer::KIND_MOVE,
                    x: 10,
                    y: 20
                },
                Step::Pointer {
                    kind: pointer::KIND_DOWN,
                    x: 10,
                    y: 20
                },
                Step::Pointer {
                    kind: pointer::KIND_UP,
                    x: 10,
                    y: 20
                },
            ]
        );
        assert_eq!(
            steps[4],
            Step::Key {
                code: key_codes::BACKSPACE,
                pressed: true,
                text: None
            }
        );
        assert_eq!(
            steps[6],
            Step::Key {
                code: u16::from(b'A'),
                pressed: true,
                text: Some("a".into())
            }
        );
        assert_eq!(steps[10], Step::Resize(320, 200));
        assert_eq!(steps[11], Step::Sleep(Duration::from_millis(5)));
        for (bad, why) in [
            ("jump 1 2", "line 1: `jump` is no step"),
            ("frame 1\nclick 1", "line 2: `click` takes 2 numbers"),
            ("key hyper", "no key is named `hyper`"),
            ("move 1 99999", "99999 is off the surface"),
            ("resize 0 10", "a side of 0"),
        ] {
            let e = parse(bad).unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }

    #[test]
    fn a_script_plays_in_order_holding_for_frames_and_sleeps() {
        let steps =
            parse("click 4 5\nframe 2\ntype a\nsleep 50\nkey enter\nresize 64 32\n").unwrap();
        let mut p = Player::new(steps);
        let (mut pointer, mut keys, mut texts) = (
            RecordQueue::default(),
            RecordQueue::default(),
            RecordQueue::default(),
        );
        let mut extent = None;
        let wired = Wired {
            pointer: true,
            keys: true,
            text: true,
            ..Wired::default()
        };
        let t0 = Instant::now();
        let mut run = |p: &mut Player, frames: u32, at: Instant| {
            p.play(
                frames,
                at,
                wired,
                &mut Sinks {
                    actions: &[],
                    pointer: &mut pointer,
                    keys: &mut keys,
                    text: &mut texts,
                    extent: &mut extent,
                },
            )
        };
        // The click goes out; the script holds for the second frame.
        assert!(run(&mut p, 0, t0));
        assert!(!run(&mut p, 1, t0));
        // The typed key and its text; then the sleep holds.
        assert!(run(&mut p, 2, t0));
        assert_eq!(p.due_in(t0), Some(Duration::from_millis(50)));
        assert!(!run(&mut p, 2, t0 + Duration::from_millis(10)));
        assert!(run(&mut p, 2, t0 + Duration::from_millis(60)));
        assert!(p.done());
        assert_eq!(extent, Some((64, 32)));

        let mut records = Vec::new();
        pointer.relay(|r| {
            records.push(pointer::decode(r.try_into().unwrap()).unwrap());
            true
        });
        let kinds: Vec<(u8, u8, i16, i16)> = records
            .iter()
            .map(|e| (e.kind, e.buttons, e.x, e.y))
            .collect();
        assert_eq!(
            kinds,
            [
                (pointer::KIND_MOVE, 0, 4, 5),
                (pointer::KIND_DOWN, pointer::BTN_PRIMARY, 4, 5),
                (pointer::KIND_UP, 0, 4, 5),
            ]
        );
        let mut ks = Vec::new();
        keys.relay(|r| {
            ks.push(key::decode(r.try_into().unwrap()).unwrap());
            true
        });
        // `a` down flagged as text, `a` up, Enter down and up unflagged.
        let summary: Vec<(u8, bool, u16)> =
            ks.iter().map(|k| (k.kind, k.text, k.key_code)).collect();
        assert_eq!(
            summary,
            [
                (key::KIND_DOWN, true, u16::from(b'A')),
                (key::KIND_UP, false, u16::from(b'A')),
                (key::KIND_DOWN, false, key_codes::ENTER),
                (key::KIND_UP, false, key_codes::ENTER),
            ]
        );
        let mut commits = 0;
        texts.relay(|r| {
            assert_eq!(r[0], text::MSG_COMMIT, "{r:?}");
            commits += 1;
            true
        });
        assert_eq!(commits, 1);
    }

    #[test]
    fn a_click_on_a_capturing_node_captures_until_escape() {
        let steps = parse(
            "click 4 5\nclick 20 5\nmove 21 6\nmotion 3 -2\ndown 0 0\nkey escape\nup 0 0\nmove 22 7\n",
        )
        .unwrap();
        let mut p = Player::new(steps);
        let (mut pointer, mut keys, mut texts) = (
            RecordQueue::default(),
            RecordQueue::default(),
            RecordQueue::default(),
        );
        let wired = Wired {
            pointer: true,
            keys: true,
            ..Wired::default()
        };
        p.play(
            0,
            Instant::now(),
            wired,
            &mut Sinks {
                actions: &[ActionNode {
                    id: 7,
                    action: tree::HOST_ACTION_POINTER_CAPTURE,
                    x: 16 * 64,
                    y: 0,
                    w: 16 * 64,
                    h: 16 * 64,
                }],
                pointer: &mut pointer,
                keys: &mut keys,
                text: &mut texts,
                extent: &mut None,
            },
        );
        assert!(p.done());
        let mut records = Vec::new();
        pointer.relay(|r| {
            let e = pointer::decode(r.try_into().unwrap()).unwrap();
            records.push((e.kind, e.buttons, e.x, e.y));
            true
        });
        assert_eq!(
            records,
            [
                (pointer::KIND_MOVE, 0, 4, 5),
                (pointer::KIND_DOWN, pointer::BTN_PRIMARY, 4, 5),
                (pointer::KIND_UP, 0, 4, 5),
                (pointer::KIND_MOVE, 0, 20, 5),
                (pointer::KIND_DOWN, pointer::BTN_PRIMARY, 20, 5),
                (pointer::KIND_UP, 0, 20, 5),
                (pointer::KIND_CAPTURE_START, 0, 0, 0),
                (pointer::KIND_MOVE_REL, 0, 3, -2),
                (pointer::KIND_DOWN, pointer::BTN_PRIMARY, 0, 0),
                (pointer::KIND_CAPTURE_END, 0, 0, 0),
                (pointer::KIND_MOVE, 0, 22, 7),
            ]
        );
        assert!(keys.is_empty(), "the Escape that let go is the host's");
    }
}
