//! Application-owned parsers, grouped by application and then platform or schema.
//!
//! Keep platform adapters beside the application's shared interpretation. Share
//! decoding only where the acquired schemas support it; platform differences do
//! not imply that different database families can use the same decoder.

pub mod calendar;
pub mod chromium;
pub mod firefox;
pub mod imessage;
pub mod mail;
pub mod notes;
pub mod photos;
pub mod procmon;
pub mod safari;
pub mod signal;
pub mod whatsapp;
