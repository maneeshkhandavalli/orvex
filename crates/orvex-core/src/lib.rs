//! Orvex core: the platform-aware security engine behind the Orvex desktop app.
//!
//! The crate is UI-agnostic. It inspects files, enumerates persistence
//! mechanisms, watches processes and connections, and keeps a local history.
//! All analysis happens on the device; nothing is sent anywhere.

pub mod cmdline;
pub mod engine;
pub mod error;
pub mod heuristics;
pub mod inspect;
pub mod lnk;
pub mod model;
pub mod pe;
pub mod platform;
pub mod quarantine;
pub mod risk;
pub mod store;

pub use engine::{Engine, Overview};
pub use error::{Error, Result};
