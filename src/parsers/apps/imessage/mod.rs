//! Apple Messages parsers for iOS and macOS, sharing the supported Apple schema.

mod apple;
mod identity;
mod ios;
mod macos;

pub use ios::IosIMessageParser;
pub use macos::MacosIMessageParser;

#[cfg(test)]
mod tests;
