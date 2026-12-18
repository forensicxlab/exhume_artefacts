//! Application parsers, operating-system artefacts, and parser registration.
//!
//! `apps` owns each application's platform adapters and shared schema engines.
//! Platform modules own operating-system services and artefacts; their existing
//! application type exports refer to the implementations in `apps`.
//! Reusable storage-format support belongs in `crate::formats`. Registry names
//! remain independent of Rust module paths.

pub mod android;
pub mod apps;
pub mod ios;
pub mod linux;
pub mod macos;
mod registry;
mod util;
pub mod windows;

pub use registry::{ParserRegistry, build_registry};
