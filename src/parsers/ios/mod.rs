//! iOS operating-system artefacts and platform-oriented parser exports.
//!
//! Application implementations live under `crate::parsers::apps`.

pub(crate) mod applications;
pub(crate) mod callhistory;
pub(crate) mod contacts;
pub(crate) mod datausage;
pub(crate) mod interactionc;
pub(crate) mod knowledgec;
pub(crate) mod routined;
pub(crate) mod tcc;

pub use crate::parsers::apps::calendar::IosCalendarParser;
pub use crate::parsers::apps::imessage::IosIMessageParser;
pub use crate::parsers::apps::mail::IosMailParser;
pub use crate::parsers::apps::notes::IosNotesParser;
pub use crate::parsers::apps::photos::IosPhotosParser;
pub use crate::parsers::apps::safari::IosSafariParser;
pub use crate::parsers::apps::whatsapp::IosWhatsAppParser;
pub use applications::{
    IosAppContainerParser, IosAppManifestParser, IosFrontboardParser, IosIconStateParser,
    IosMobileInstallationLogParser,
};
pub use callhistory::IosCallHistoryParser;
pub use contacts::IosContactsParser;
pub use datausage::IosDataUsageParser;
pub use interactionc::IosInteractionCParser;
pub use knowledgec::IosKnowledgeCParser;
pub use routined::IosRoutinedParser;
pub use tcc::IosTccParser;
