//! What a module needs to act on `input::control` records and to show the
//! devices behind them: the one rule by which several holders of a control
//! make its value ([`merge`]), which family a pad belongs to and what its
//! buttons and a keyboard's keys print ([`devices`]), and the text of a
//! label that has no character of its own ([`labels`]).

pub mod devices;
pub mod labels;
pub mod merge;
