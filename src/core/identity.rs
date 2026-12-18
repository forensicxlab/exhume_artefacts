//! Evidence observations, not assertions about a person's real-world identity.
//!
//! Local references are unique only inside the acquired application store.
//! Consumers must add evidence, volume and store identity before joining them.
//! Provider identifiers and contact-point associations have different semantics.

use serde::{Deserialize, Serialize};

pub const CONTACT_SCHEMA: &str = "contact.v1";
pub const MESSAGE_IDENTITY_SCHEMA: &str = "communication.identity.v1";
/// Includes the pinned numbering metadata revision for reproducible derivatives.
pub const NORMALIZATION_VERSION: &str = "identifier-v1/phonenumber-0.3.10+9.0.33";
const MAX_IDENTIFIER_BYTES: usize = 1024;

pub fn valid_phone_region(region: &str) -> bool {
    region.len() == 2
        && region
            .to_ascii_uppercase()
            .parse::<phonenumber::country::Id>()
            .is_ok()
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum IdentifierNamespace {
    #[serde(rename = "signal.aci")]
    SignalAci,
    #[serde(rename = "signal.pni")]
    SignalPni,
    #[serde(rename = "whatsapp.jid")]
    WhatsAppJid,
    #[serde(rename = "phone.e164")]
    Phone,
    #[serde(rename = "email.address")]
    Email,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NormalizationStatus {
    Valid,
    Possible,
    MissingRegion,
    Invalid,
    LimitExceeded,
}

/// `Valid` refers to metadata/format validation, never assignment or ownership.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Identifier {
    pub namespace: IdentifierNamespace,
    pub raw: String,
    pub canonical: Option<String>,
    pub status: NormalizationStatus,
    /// Native column/JSON field, relative to the containing record's provenance.
    pub field: String,
    pub extension: Option<String>,
    /// Explicit parsing assumption; never inferred from the analyst's machine.
    pub region_hint: Option<String>,
    #[serde(default)]
    pub region_hint_source: Option<String>,
    /// Original containing value when the identifier is derived (e.g. a JID).
    #[serde(default)]
    pub source_value: Option<String>,
    #[serde(default)]
    pub derivation: Option<String>,
    pub normalization_version: String,
}

impl Identifier {
    pub fn new(namespace: IdentifierNamespace, raw: &str, field: &str) -> Self {
        Self::with_region(namespace, raw, field, None)
    }

    /// A caller-supplied country is an explicit assumption scoped by the caller
    /// to the source under examination. The raw input is always retained.
    pub fn with_region(
        namespace: IdentifierNamespace,
        raw: &str,
        field: &str,
        region: Option<&str>,
    ) -> Self {
        let mut result = Self {
            namespace,
            raw: raw.into(),
            canonical: None,
            status: NormalizationStatus::Invalid,
            field: field.into(),
            extension: None,
            region_hint: region.map(str::to_ascii_uppercase),
            region_hint_source: region.map(|_| "caller_supplied".into()),
            source_value: None,
            derivation: None,
            normalization_version: NORMALIZATION_VERSION.into(),
        };
        if raw.len() > MAX_IDENTIFIER_BYTES {
            result.status = NormalizationStatus::LimitExceeded;
            return result;
        }
        let value = raw.trim();
        match namespace {
            IdentifierNamespace::SignalAci | IdentifierNamespace::SignalPni => {
                let value = match namespace {
                    IdentifierNamespace::SignalPni => value.strip_prefix("PNI:").unwrap_or(value),
                    _ => value.strip_prefix("ACI:").unwrap_or(value),
                };
                if value.len() == 36
                    && let Ok(id) = uuid::Uuid::parse_str(value)
                    && !id.is_nil()
                {
                    result.canonical = Some(id.hyphenated().to_string());
                    result.status = NormalizationStatus::Valid;
                }
            }
            IdentifierNamespace::WhatsAppJid => {
                // Preserve domains and device suffixes. A phone-derived JID is
                // an application address, not proof of an enduring account.
                if let Some((user, domain)) = value.split_once('@')
                    && matches!(domain, "s.whatsapp.net" | "c.us" | "lid")
                    && !user.is_empty()
                    && user.bytes().all(|b| b.is_ascii_digit() || b == b':')
                    && user.split(':').count() <= 2
                    && user.split(':').all(|part| !part.is_empty())
                {
                    result.canonical = Some(value.into());
                    result.status = NormalizationStatus::Valid;
                }
            }
            IdentifierNamespace::Phone => {
                let country = result
                    .region_hint
                    .as_deref()
                    .and_then(|hint| hint.parse::<phonenumber::country::Id>().ok());
                // Do not guess whether 00 is an international dialing prefix.
                if !value.starts_with('+') && country.is_none() {
                    result.status = NormalizationStatus::MissingRegion;
                    return result;
                }
                if let Ok(number) = phonenumber::parse(country, value) {
                    result.extension = number.extension().map(ToString::to_string);
                    let canonical = number.format().mode(phonenumber::Mode::E164).to_string();
                    // E.164 excludes extensions and has at most 15 digits.
                    if canonical.starts_with('+')
                        && canonical.len() <= 16
                        && canonical[1..].bytes().all(|b| b.is_ascii_digit())
                    {
                        result.canonical = Some(canonical);
                        result.status = if phonenumber::is_valid(&number) {
                            NormalizationStatus::Valid
                        } else {
                            NormalizationStatus::Possible
                        };
                    }
                }
            }
            IdentifierNamespace::Email => {
                if let Some((local, domain)) = value.rsplit_once('@')
                    && !local.is_empty()
                    && !local.contains('@')
                    && !domain.is_empty()
                    && !value.chars().any(char::is_whitespace)
                    && domain.is_ascii()
                {
                    // Preserve the local part's case; do not apply provider-
                    // specific dot/plus rules to arbitrary email addresses.
                    result.canonical = Some(format!("{local}@{}", domain.to_ascii_lowercase()));
                    result.status = NormalizationStatus::Valid;
                }
            }
        }
        result
    }

    /// A formatting-valid ACI identifies the same recorded Signal account.
    /// PNI, telephone-based WhatsApp addresses and email are association inputs.
    /// Equality still does not establish a natural person's ownership.
    pub fn account_key(&self) -> Option<String> {
        if self.namespace != IdentifierNamespace::SignalAci {
            return None;
        }
        let checked = Self::new(self.namespace, &self.raw, &self.field);
        checked.canonical.map(|value| format!("signal:aci:{value}"))
    }

    /// Collision-safe tuple; extension differences are not discarded.
    pub fn association_key(&self) -> Option<String> {
        let checked = Self::with_region(
            self.namespace,
            &self.raw,
            &self.field,
            self.region_hint.as_deref(),
        );
        if checked.status != NormalizationStatus::Valid {
            return None;
        }
        Some(
            serde_json::json!([checked.namespace, checked.canonical, checked.extension])
                .to_string(),
        )
    }
}

/// Derive a phone association only from a supported, phone-addressed JID.
pub fn whatsapp_identifiers(raw: &str, field: &str) -> Vec<Identifier> {
    let jid = Identifier::new(IdentifierNamespace::WhatsAppJid, raw, field);
    let mut identifiers = vec![jid.clone()];
    if jid.status == NormalizationStatus::Valid
        && let Some((user, domain)) = raw.trim().split_once('@')
        && matches!(domain, "s.whatsapp.net" | "c.us")
    {
        let phone = user.split(':').next().unwrap_or(user);
        let mut phone_identifier =
            Identifier::new(IdentifierNamespace::Phone, &format!("+{phone}"), field);
        phone_identifier.source_value = Some(raw.into());
        phone_identifier.derivation = Some("whatsapp_user_jid_phone".into());
        identifiers.push(phone_identifier);
    }
    identifiers
}

pub fn signal_identifier(raw: &str, field: &str) -> Identifier {
    Identifier::new(
        if raw.starts_with("PNI:") {
            IdentifierNamespace::SignalPni
        } else {
            IdentifierNamespace::SignalAci
        },
        raw,
        field,
    )
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObservedName {
    pub value: String,
    /// For example contact_name, profile_name, nickname or push_name.
    pub kind: String,
    pub field: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountReference {
    /// Unique only inside the acquired store; never a cross-source match key.
    pub local_id: String,
    pub provider: String,
    pub identifiers: Vec<Identifier>,
    /// None means ownership is unknown, not a positive "not self" assertion.
    pub is_self: Option<bool>,
}

impl AccountReference {
    /// Validate bounded source references and recompute identifier derivatives
    /// from raw values. Serialized canonical values are never taken on trust.
    pub fn normalize(mut self, region: Option<&str>) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !self.local_id.is_empty() && self.local_id.len() <= 1024,
            "Invalid source-local account reference"
        );
        anyhow::ensure!(
            !self.provider.is_empty()
                && self.provider.len() <= 64
                && self
                    .provider
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')),
            "Invalid account provider"
        );
        anyhow::ensure!(
            self.identifiers.len() <= 64
                && self.identifiers.iter().all(|id| id.raw.len() <= 1024
                    && id.field.len() <= 1024
                    && id.source_value.as_ref().is_none_or(|v| v.len() <= 1024)
                    && id.derivation.as_ref().is_none_or(|v| v.len() <= 64)),
            "Oversized identifier observation"
        );
        self.identifiers = self
            .identifiers
            .iter()
            .map(|id| {
                let mut normalized = Identifier::with_region(
                    id.namespace,
                    &id.raw,
                    &id.field,
                    region.or(id.region_hint.as_deref()),
                );
                normalized.region_hint_source = if region.is_some() {
                    Some("explicit_option".into())
                } else {
                    id.region_hint_source.clone()
                };
                normalized.source_value = id.source_value.clone();
                normalized.derivation = id.derivation.clone();
                normalized
            })
            .collect();
        Ok(self)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContactObservation {
    pub schema: String,
    pub account: AccountReference,
    pub names: Vec<ObservedName>,
}

impl ContactObservation {
    pub fn new(account: AccountReference, names: Vec<ObservedName>) -> Self {
        Self {
            schema: CONTACT_SCHEMA.into(),
            account,
            names,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConversationKind {
    Direct,
    Group,
    Unknown,
}

/// Additive block on chat.v1 records; existing Party/ChatMessage APIs stay intact.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MessageIdentity {
    pub schema: String,
    pub conversation_id: String,
    pub conversation_kind: ConversationKind,
    pub sender: Option<AccountReference>,
    /// Direct recipients only. Current group membership is not historical delivery.
    pub recipients: Vec<AccountReference>,
    /// False for service events and reaction-only rows.
    pub counted_message: bool,
    pub native_message_id: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phones_preserve_raw_context_extensions_and_ambiguity() {
        let raw = "+32 475 12 34 56";
        let international = Identifier::new(IdentifierNamespace::Phone, raw, "phone");
        assert_eq!(international.raw, raw);
        assert_eq!(international.canonical.as_deref(), Some("+32475123456"));
        assert_eq!(international.status, NormalizationStatus::Valid);
        let local = Identifier::with_region(
            IdentifierNamespace::Phone,
            "0475 12 34 56",
            "phone",
            Some("BE"),
        );
        assert_eq!(local.canonical, international.canonical);
        assert_eq!(local.region_hint.as_deref(), Some("BE"));
        let ambiguous = Identifier::new(IdentifierNamespace::Phone, "0475 12 34 56", "phone");
        assert_eq!(ambiguous.status, NormalizationStatus::MissingRegion);
        assert!(ambiguous.association_key().is_none());
        let extended = Identifier::new(
            IdentifierNamespace::Phone,
            "+32 2 555 12 12 ext. 0042",
            "phone",
        );
        assert_eq!(extended.extension.as_deref(), Some("0042"));
        assert_ne!(
            extended.association_key(),
            Identifier::new(IdentifierNamespace::Phone, "+32 2 555 12 12", "phone")
                .association_key()
        );
        assert!(international.account_key().is_none());
    }

    #[test]
    fn identifier_namespaces_and_ownership_remain_distinct() {
        let aci = signal_identifier("AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE", "serviceId");
        assert_eq!(
            aci.account_key().as_deref(),
            Some("signal:aci:aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
        );
        assert!(
            signal_identifier("PNI:aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "pni")
                .account_key()
                .is_none()
        );
        assert!(
            signal_identifier("bad-id", "serviceId")
                .account_key()
                .is_none()
        );
        assert!(
            signal_identifier("00000000-0000-0000-0000-000000000000", "serviceId")
                .account_key()
                .is_none()
        );
        let wa = whatsapp_identifiers("32475123456@s.whatsapp.net", "jid");
        assert_eq!(wa.len(), 2);
        assert_eq!(wa[1].canonical.as_deref(), Some("+32475123456"));
        assert_eq!(
            wa[1].source_value.as_deref(),
            Some("32475123456@s.whatsapp.net")
        );
        assert!(wa.iter().all(|id| id.account_key().is_none()));
        assert_eq!(whatsapp_identifiers("12345@g.us", "jid").len(), 1);
        assert_eq!(whatsapp_identifiers("32475123456@lid", "jid").len(), 1);
        let email = Identifier::new(IdentifierNamespace::Email, "Alice@EXAMPLE.COM", "email");
        assert_eq!(email.canonical.as_deref(), Some("Alice@example.com"));
        assert!(
            Identifier::new(IdentifierNamespace::Phone, &"1".repeat(1025), "phone")
                .association_key()
                .is_none()
        );
    }
}
