//! Contract: crate root of `geoblock-core`. Declares the module tree only; see AGENTS.md ("Where each concern lives") for
//! what this crate owns and what it must not do (no I/O, no clock, no environment).

#![forbid(unsafe_code)]

pub mod action;
pub mod canon;
pub mod ccindex;
pub mod compile;
pub mod country;
pub mod dataset;
pub mod duration;
pub mod error;
pub mod logline;
pub mod mapdigest;
pub mod names;
pub mod net;
pub mod packet;
pub mod policy;
pub mod rate;
pub mod script;
pub mod statics;
pub mod time;
pub mod verdict;

mod pytext;
