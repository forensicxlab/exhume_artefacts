//! Windows artefact parser entry points.

pub mod dpapi;
pub mod evtx;
pub mod pe;
pub use crate::parsers::apps::procmon::windows as pml;

pub use crate::parsers::apps::procmon::WindowsPmlParser;
pub use dpapi::WindowsDpapiMasterKeyParser;
pub use evtx::WindowsEvtxParser;
pub use pe::WindowsPeParser;

#[cfg(test)]
mod tests;
