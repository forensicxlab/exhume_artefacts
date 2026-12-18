//! Parser identifiers are independent of the canonical Rust module paths.

use exhume_artefacts::{Parser, parsers};

#[test]
fn application_exports_preserve_public_platform_types() {
    // Both paths must denote the same concrete type, not separate adapters.
    macro_rules! same_parser {
        ($application:ty, $platform:path, $name:literal) => {{
            let parser: $application = $platform;
            assert_eq!(parser.name(), $name);
        }};
    }
    use parsers::{apps, ios, macos, windows};
    same_parser!(
        apps::imessage::IosIMessageParser,
        ios::IosIMessageParser,
        "mobile_ios_imessage"
    );
    same_parser!(
        apps::imessage::MacosIMessageParser,
        macos::MacosIMessageParser,
        "macos_imessage"
    );
    same_parser!(
        apps::whatsapp::IosWhatsAppParser,
        ios::IosWhatsAppParser,
        "mobile_ios_whatsapp"
    );
    same_parser!(
        apps::whatsapp::MacosWhatsAppParser,
        macos::MacosWhatsAppParser,
        "macos_whatsapp"
    );
    same_parser!(
        apps::safari::IosSafariParser,
        ios::IosSafariParser,
        "mobile_ios_safari"
    );
    same_parser!(
        apps::safari::MacosSafariParser,
        macos::MacosSafariParser,
        "macos_safari"
    );
    same_parser!(
        apps::chromium::MacosChromiumParser,
        macos::MacosChromiumParser,
        "macos_chromium"
    );
    same_parser!(
        apps::firefox::MacosFirefoxParser,
        macos::MacosFirefoxParser,
        "macos_firefox"
    );
    same_parser!(
        apps::calendar::IosCalendarParser,
        ios::IosCalendarParser,
        "mobile_ios_calendar"
    );
    same_parser!(
        apps::mail::IosMailParser,
        ios::IosMailParser,
        "mobile_ios_mail"
    );
    same_parser!(
        apps::notes::IosNotesParser,
        ios::IosNotesParser,
        "mobile_ios_notes"
    );
    same_parser!(
        apps::photos::IosPhotosParser,
        ios::IosPhotosParser,
        "mobile_ios_photos"
    );
    same_parser!(
        apps::procmon::WindowsPmlParser,
        windows::WindowsPmlParser,
        "windows_pml"
    );
    same_parser!(
        apps::procmon::WindowsPmlParser,
        windows::pml::WindowsPmlParser,
        "windows_pml"
    );
    let _: Option<apps::procmon::windows::StringTable> = None::<windows::pml::StringTable>;
    let _: Option<apps::procmon::windows::ProcessInfo> = None::<windows::pml::ProcessInfo>;
    let _: Option<apps::procmon::windows::ProcessTable> = None::<windows::pml::ProcessTable>;
    assert_eq!(apps::signal::SignalDesktopParser.name(), "desktop_signal");
}

#[test]
fn registry_retains_identifiers_used_by_cli_and_indexer_rules() {
    let registry: parsers::ParserRegistry = parsers::build_registry();
    let mut names: Vec<_> = registry.keys().copied().collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "desktop_signal",
            "linux_gnome_keyring",
            "linux_kwallet",
            "macos_app_bundle",
            "macos_chromium",
            "macos_contacts",
            "macos_container_registration",
            "macos_firefox",
            "macos_imessage",
            "macos_install_history",
            "macos_keychain",
            "macos_launchd",
            "macos_loginwindow",
            "macos_network",
            "macos_package_receipt",
            "macos_quarantine",
            "macos_safari",
            "macos_sharedfilelist",
            "macos_spotlight",
            "macos_whatsapp",
            "mobile_android_sms",
            "mobile_ios_app_container",
            "mobile_ios_app_manifest",
            "mobile_ios_calendar",
            "mobile_ios_callhistory",
            "mobile_ios_contacts",
            "mobile_ios_datausage",
            "mobile_ios_frontboard",
            "mobile_ios_iconstate",
            "mobile_ios_imessage",
            "mobile_ios_interactionc",
            "mobile_ios_knowledgec",
            "mobile_ios_mail",
            "mobile_ios_mobileinstallation_log",
            "mobile_ios_notes",
            "mobile_ios_photos",
            "mobile_ios_routined",
            "mobile_ios_safari",
            "mobile_ios_tcc",
            "mobile_ios_whatsapp",
            "windows_dpapi_masterkey",
            "windows_evtx",
            "windows_pe",
            "windows_pml",
        ]
    );
    for (name, parser) in &registry {
        assert_eq!(*name, parser.name());
    }
}
