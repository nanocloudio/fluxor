//! `fluxor-provider-terminal` — the runtime's terminal as a host provider.
//!
//! One binary serves two modules, told which by the composer
//! (`provider::module()`):
//!
//! - `cli_in`: the application's arguments, as the runtime tells them
//!   (`argv`), as one record on `args_out`, and the runtime's standard
//!   input as a byte stream on `stdin_out`; each output ends once its last
//!   record is sent (the arguments sent, end of input).
//! - `cli_out`: `bytes_in` to standard output, `err_in` to standard error,
//!   and `exit_in` (`[code:i32 LE]`) the run's exit status. The run is over
//!   when every byte taken is on its descriptor and either an exit record
//!   arrived (the provider then asks the runtime to end its inputs as soon
//!   as they are empty) or every wired input has ended; standard output's
//!   reader gone ends it at once with 141, as a shell reports a writer
//!   whose pipe closed. A sink nothing is wired to never ends the run.
//!
//! The library holds what the harness pins: the port tables, the
//! argument, the end-of-run rule ([`Completion`]) and the descriptor
//! reads and writes ([`stream`]).

#![allow(
    unsafe_code,
    reason = "stdio descriptors are read and written with raw system calls, which no safe std \
              call does without taking the descriptor over"
)]

pub mod stream;

/// The status a shell reports for a writer its reader left (128 + SIGPIPE).
pub const EXIT_READER_GONE: i32 = 128 + 13;

/// One piece of standard input, or of output taken at once.
pub const CHUNK: usize = 1024;

/// The argument record's bound when nothing sizes it: the graph edge
/// `args_out` feeds sizes it at launch (`MAILBOX_BYTES`).
pub const ARGS_MAX: u32 = 65536;

/// `cli_in`'s channels.
pub mod input {
    /// `args_out`.
    pub const ARGS: usize = 0;
    /// `stdin_out`.
    pub const STDIN: usize = 1;
    /// The port table, as the manifest's `[host_provider] channels` states it.
    pub const PORTS: &str = "OctetStream:mailbox:65536;OctetStream:bytes:1024";
    /// Port names, by channel.
    pub const NAMES: [&str; 2] = ["args_out", "stdin_out"];
}

/// `cli_out`'s channels.
pub mod output {
    /// `bytes_in`: to standard output.
    pub const BYTES: usize = 0;
    /// `err_in`: to standard error.
    pub const ERR: usize = 1;
    /// `exit_in`: the run's exit status.
    pub const EXIT: usize = 2;
    /// The port table, as the manifest's `[host_provider] channels` states it.
    pub const PORTS: &str = "OctetStream:bytes:4096;OctetStream:bytes:4096;OctetStream:bytes:8";
    /// Port names, by channel.
    pub const NAMES: [&str; 3] = ["bytes_in", "err_in", "exit_in"];
}

/// Which of the two modules this start serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    In,
    Out,
}

impl Role {
    /// The role for the module the composer names; `None` for any other.
    pub fn of(module: Option<&str>) -> Option<Role> {
        match module {
            Some("cli_in") => Some(Role::In),
            Some("cli_out") => Some(Role::Out),
            _ => None,
        }
    }

    pub fn ports(self) -> &'static str {
        match self {
            Role::In => input::PORTS,
            Role::Out => output::PORTS,
        }
    }

    pub fn names(self) -> &'static [&'static str] {
        match self {
            Role::In => &input::NAMES,
            Role::Out => &output::NAMES,
        }
    }
}

/// The provider's argument: which ports the graph wired, per channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Args {
    pub wired: Vec<bool>,
}

impl Args {
    /// Parse the argument's words for `role`. Neither module has params:
    /// the one word is the composer's `wired`.
    pub fn parse(role: Role, text: &str) -> Result<Args, String> {
        let names = role.names();
        let mut wired = vec![false; names.len()];
        for (k, v) in fluxor_contracts::provider_args::parse(text)? {
            match k.as_str() {
                "wired" => {
                    for p in v.split(',').filter(|p| !p.is_empty()) {
                        let i = names.iter().position(|n| *n == p).ok_or_else(|| {
                            format!("`wired` names `{p}`, no port of this module")
                        })?;
                        wired[i] = true;
                    }
                }
                _ => return Err(format!("unknown argument `{k}`")),
            }
        }
        Ok(Args { wired })
    }
}

/// The application's arguments from what the runtime told: the `argv`
/// word, its arguments NUL-joined; none when it told none.
pub fn argv_record(told: &[(String, String)]) -> Vec<u8> {
    told.iter()
        .find(|(k, _)| k == "argv")
        .map(|(_, v)| v.as_bytes().to_vec())
        .unwrap_or_default()
}

/// Why `cli_in` cannot start with arguments `argv_len` bytes long, its
/// port table `ports` as the runtime sizes it
/// (`fluxor_host_lane::provider::sized_ports`): the record is one write of
/// the `args_out` edge, which carries at most its port's bound. `None` when
/// they fit, or when nothing is wired to take them.
pub fn args_refusal(argv_len: usize, ports: &str, wired: &[bool]) -> Option<String> {
    if !wired.get(input::ARGS).copied().unwrap_or(false) {
        return None;
    }
    let mut e = [fluxor_contracts::channel_table::Entry::EMPTY; 2];
    let bound = fluxor_contracts::channel_table::parse_into(ports.as_bytes(), u32::MAX, &mut e)
        .map_or(0, |_| e[input::ARGS].max_record as usize);
    (argv_len > bound).then(|| {
        format!(
            "the application's arguments are {argv_len} bytes, more than the {bound} bytes \
             its `args_out` edge carries; give the port that takes them a larger \
             `buffer_size` (or the edge a larger `buffer_bytes`)"
        )
    })
}

/// What [`Completion`] asks the provider to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// Nothing yet.
    Wait,
    /// Ask the runtime to end every input once it is empty.
    Settle,
    /// The run is over with this status.
    Exit(i32),
}

/// `cli_out`'s end-of-run rule, as a function of what has happened.
#[derive(Clone, Debug)]
pub struct Completion {
    wired: [bool; 3],
    ended: [bool; 3],
    code: Option<i32>,
    exit_bytes: Vec<u8>,
    settled: bool,
    reader_gone: bool,
    done: bool,
}

impl Completion {
    /// For a sink whose inputs `wired` says are wired (by channel).
    pub fn new(wired: &[bool]) -> Completion {
        let mut w = [false; 3];
        for (d, s) in w.iter_mut().zip(wired) {
            *d = *s;
        }
        Completion {
            wired: w,
            ended: [false; 3],
            code: None,
            exit_bytes: Vec::new(),
            settled: false,
            reader_gone: false,
            done: false,
        }
    }

    /// Bytes arrived on `exit_in`: the first four are the code.
    pub fn exit_bytes(&mut self, bytes: &[u8]) {
        if self.code.is_some() {
            return;
        }
        let want = 4 - self.exit_bytes.len();
        self.exit_bytes
            .extend_from_slice(&bytes[..want.min(bytes.len())]);
        if self.exit_bytes.len() == 4 {
            let b = &self.exit_bytes;
            self.code = Some(i32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        }
    }

    /// Input channel `i` has ended.
    pub fn ended(&mut self, i: usize) {
        if let Some(e) = self.ended.get_mut(i) {
            *e = true;
        }
    }

    /// Standard output's reader has gone.
    pub fn reader_gone(&mut self) {
        self.reader_gone = true;
    }

    /// The exit code latched, if one arrived.
    pub fn code(&self) -> Option<i32> {
        self.code
    }

    /// What to do now, `delivered` saying whether every byte taken is on
    /// its descriptor. `Exit` is asked once; `Settle` once.
    pub fn act(&mut self, delivered: bool) -> Act {
        if self.done {
            return Act::Wait;
        }
        if self.reader_gone {
            self.done = true;
            return Act::Exit(EXIT_READER_GONE);
        }
        if self.code.is_some() && !self.settled {
            self.settled = true;
            return Act::Settle;
        }
        let any = self.wired.iter().any(|&w| w);
        let over = self.wired.iter().zip(&self.ended).all(|(&w, &e)| !w || e);
        if any && over && delivered {
            self.done = true;
            return Act::Exit(self.code.unwrap_or(0));
        }
        Act::Wait
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tables_parse() {
        for role in [Role::In, Role::Out] {
            let mut e = [fluxor_contracts::channel_table::Entry::EMPTY; 4];
            let n = fluxor_contracts::channel_table::parse_into(
                role.ports().as_bytes(),
                u32::MAX,
                &mut e,
            )
            .unwrap();
            assert_eq!(n, role.names().len());
        }
    }
}
