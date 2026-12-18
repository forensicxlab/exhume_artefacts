//! WhatsApp parsers and shared interpretation of supported database families.

mod apple;
mod contacts;
mod ios;
mod macos;
mod poll;

pub use ios::IosWhatsAppParser;
pub use macos::MacosWhatsAppParser;

#[cfg(test)]
mod tests;
