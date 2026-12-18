//! macOS operating-system artefacts and platform-oriented parser exports.
//!
//! Application implementations live under `crate::parsers::apps`.

pub(crate) mod common;

pub(crate) mod applications;
pub(crate) mod contacts;
pub(crate) mod keychain;
pub(crate) mod launchd;
pub(crate) mod loginwindow;
pub(crate) mod network;
pub(crate) mod quarantine;
pub(crate) mod sharedfilelist;
pub(crate) mod spotlight;

pub use crate::parsers::apps::chromium::MacosChromiumParser;
pub use crate::parsers::apps::firefox::MacosFirefoxParser;
pub use crate::parsers::apps::imessage::MacosIMessageParser;
pub use crate::parsers::apps::safari::MacosSafariParser;
pub use crate::parsers::apps::whatsapp::MacosWhatsAppParser;
pub use applications::{
    MacosAppBundleParser, MacosContainerRegistrationParser, MacosInstallHistoryParser,
    MacosPackageReceiptParser,
};
pub use contacts::MacosContactsParser;
pub use keychain::MacosKeychainParser;
pub use launchd::MacosLaunchdParser;
pub use loginwindow::MacosLoginwindowParser;
pub use network::MacosNetworkParser;
pub use quarantine::MacosQuarantineParser;
pub use sharedfilelist::MacosSharedFileListParser;
pub use spotlight::MacosSpotlightParser;

#[cfg(test)]
mod tests;
