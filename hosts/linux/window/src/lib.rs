//! `fluxor-provider-window` — a Linux display as a host provider.
//!
//! A graph's `linux_display` runs as a `host_lane` in front of this
//! process. Its `pixels` records arrive whole on the lane and are composed
//! into a retained picture ([`display_surface`]), over the pictures its
//! `placement` puts under it when that is wired ([`stage`]); each presented
//! frame goes
//! to the mode the graph chose: a window, a numbered PPM file, or nowhere;
//! headless, the input a window would report comes from a script
//! ([`events`]).
//! A picture a GPU provider draws comes over a link between the two
//! processes, in memory both have open ([`frames`]). What shows and at which
//! moment is one set of rules for every mode ([`present`]).
//! In window mode the window is an input source too ([`window_input`]), and
//! the application's accessibility tree places its input method
//! ([`ime_target`]) and says which nodes capture the mouse ([`capture`]). The
//! extent the display presents goes up as a
//! `SurfaceTraits` record for the surface's authority to report.
//!
//! The pure parts are this library, so they are exercised without a window
//! or a GPU; the binary owns both, and the lane.

pub mod capture;
pub mod display_surface;
pub mod events;
pub mod frames;
pub mod ime_target;
pub mod present;
pub mod stage;
pub mod window_input;

pub mod display;
