//! Apple Safari parsers for iOS and macOS.

mod ios;
mod macos;

pub use ios::IosSafariParser;
pub use macos::MacosSafariParser;
