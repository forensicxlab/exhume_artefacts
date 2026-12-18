//! Store-local Apple Messages handles. A direct chat needs recorded structural
//! evidence; group membership never becomes a list of message recipients.
use super::apple::{MessagesConfig, source_json};
use crate::core::identity::{
    AccountReference, ContactObservation, ConversationKind, Identifier, IdentifierNamespace,
    MESSAGE_IDENTITY_SCHEMA, MessageIdentity, valid_phone_region,
};
use crate::core::{ObjectParsed, ParserIssue, ParserIssueCode};
use crate::formats::sqlite::{SqliteConnection, SqliteEvidence, SqliteSchema, select_column};
use anyhow::{Context, Result};
use serde_json::json;
use std::collections::BTreeMap;

struct Handle {
    raw: Option<String>,
    original: Option<String>,
    country: Option<String>,
    service: Option<String>,
}
#[derive(Default)]
struct Chat {
    style: Option<i64>,
    grouped: bool,
    identifier: Option<String>,
    handles: Vec<i64>,
}
#[derive(Default)]
pub(super) struct Directory {
    handles: BTreeMap<i64, Handle>,
    chats: BTreeMap<i64, Chat>,
}
impl Directory {
    pub(super) fn load(
        conn: &SqliteConnection,
        schema: &SqliteSchema,
        diagnostic: &mut dyn FnMut(ParserIssue) -> Result<()>,
    ) -> Result<Self> {
        let mut result = Self::default();
        let sql = format!(
            "SELECT h.ROWID, CASE WHEN length(CAST(h.id AS BLOB))<=1024 THEN h.id ELSE NULL END, {}, {}, {}, length(CAST(h.id AS BLOB)) FROM handle h ORDER BY h.ROWID",
            bounded(schema, "handle", "h", "uncanonicalized_id", 1024),
            bounded(schema, "handle", "h", "country", 64),
            bounded(schema, "handle", "h", "service", 128)
        );
        conn.query_rows(&sql, |row| {
            let pk = row.i64(0).context("Messages handle missing ROWID")?;
            if row.i64(5).is_some_and(|len| len > 1024) {
                diagnostic(ParserIssue {
                    code: ParserIssueCode::RecordParse,
                    unit: u64::try_from(pk).ok(),
                    message: format!("handle row {pk}: identifier exceeds 1024-byte limit"),
                })?;
            }
            result.handles.insert(
                pk,
                Handle {
                    raw: row.text(1),
                    original: row.text(2).filter(|v| v.len() <= 1024),
                    country: row.text(3).filter(|v| v.len() <= 64),
                    service: row.text(4).filter(|v| v.len() <= 128),
                },
            );
            Ok(())
        })?;
        let sql = format!(
            "SELECT c.ROWID,{},{},{} FROM chat c ORDER BY c.ROWID",
            select_column(schema, "chat", "c", "style", "style"),
            if schema.has_column("chat", "room_name") {
                "CASE WHEN length(c.room_name)>0 THEN 1 ELSE 0 END"
            } else {
                "0"
            },
            bounded(schema, "chat", "c", "chat_identifier", 1024)
        );
        conn.query_rows(&sql, |row| {
            let pk = row.i64(0).context("Messages chat missing ROWID")?;
            result.chats.insert(
                pk,
                Chat {
                    style: row.i64(1),
                    grouped: row.bool(2) == Some(true),
                    identifier: row.text(3),
                    handles: Vec::new(),
                },
            );
            Ok(())
        })?;
        if schema.has_column("chat_handle_join", "chat_id")
            && schema.has_column("chat_handle_join", "handle_id")
        {
            conn.query_rows("SELECT DISTINCT chat_id,handle_id FROM chat_handle_join ORDER BY chat_id,handle_id",|row| {
                if let (Some(chat),Some(handle))=(row.i64(0).and_then(|id|result.chats.get_mut(&id)),row.i64(1)) {
                    // Two distinct members are sufficient to rule out direct.
                    if chat.handles.len()<2 { chat.handles.push(handle); }
                }
                Ok(())
            })?;
        }
        Ok(result)
    }
    fn account(&self, pk: i64) -> Option<AccountReference> {
        let handle = self.handles.get(&pk)?;
        let mut identifiers = Vec::new();
        for (raw, field) in [
            (&handle.raw, "handle.id"),
            (&handle.original, "handle.uncanonicalized_id"),
        ] {
            if let Some(raw) = raw.as_deref().filter(|v| !v.trim().is_empty()) {
                let namespace = if raw.contains('@') {
                    IdentifierNamespace::Email
                } else {
                    IdentifierNamespace::Phone
                };
                let region = handle.country.as_deref().filter(|v| valid_phone_region(v));
                let mut id = Identifier::with_region(namespace, raw, field, region);
                if region.is_some() {
                    id.region_hint_source = Some("handle.country".into());
                }
                identifiers.push(id);
            }
        }
        Some(AccountReference {
            local_id: format!("handle:{pk}"),
            provider: "apple_messages".into(),
            identifiers,
            is_self: None,
        })
    }
    pub(super) fn emit_contacts(
        &self,
        cfg: &MessagesConfig,
        evidence: &SqliteEvidence,
        sink: &mut dyn FnMut(ObjectParsed) -> Result<()>,
    ) -> Result<()> {
        for (pk, handle) in &self.handles {
            if let Some(account) = self.account(*pk) {
                sink(ObjectParsed {
                    parser: cfg.parser_name,
                    kind: "mobile.contact.person",
                    text: handle.raw.clone().unwrap_or_default(),
                    json: json!({
                        "platform":cfg.platform,"app":cfg.app_label,"record_type":"person",
                        "source":source_json(cfg,evidence,"handle",*pk),
                        "contact_observation":ContactObservation::new(account,Vec::new()),
                        "contact":{"rowid":pk,"handle":handle.raw,"uncanonicalized_id":handle.original,"country":handle.country,"service":handle.service}
                    }),
                })?;
            }
        }
        Ok(())
    }
    fn kind(&self, chat: Option<i64>) -> ConversationKind {
        let Some(chat) = chat.and_then(|id| self.chats.get(&id)) else {
            return ConversationKind::Unknown;
        };
        if chat.grouped || chat.style == Some(43) || chat.handles.len() > 1 {
            return ConversationKind::Group;
        }
        if chat.handles.len() == 1
            && (chat.style == Some(45)
                || (chat.style.is_none()
                    && chat.identifier.as_ref().is_some_and(|id| {
                        self.handles
                            .get(&chat.handles[0])
                            .is_some_and(|h| h.raw.as_ref() == Some(id))
                    })))
        {
            return ConversationKind::Direct;
        }
        ConversationKind::Unknown
    }
    pub(super) fn message(
        &self,
        conversation_id: String,
        chat: Option<i64>,
        handle: Option<i64>,
        outgoing: Option<bool>,
        native_message_id: Option<String>,
        counted_message: bool,
    ) -> MessageIdentity {
        let kind = self.kind(chat);
        let owner = || AccountReference {
            local_id: "owner".into(),
            provider: "apple_messages".into(),
            identifiers: Vec::new(),
            is_self: Some(true),
        };
        let sender = match outgoing {
            Some(true) => Some(owner()),
            Some(false) => handle.and_then(|pk| self.account(pk)),
            None => None,
        };
        let recipients = if kind == ConversationKind::Direct {
            match outgoing {
                Some(true) => chat
                    .and_then(|id| self.chats.get(&id))
                    .and_then(|c| c.handles.first())
                    .and_then(|id| self.account(*id))
                    .into_iter()
                    .collect(),
                Some(false) => vec![owner()],
                None => Vec::new(),
            }
        } else {
            Vec::new()
        };
        MessageIdentity {
            schema: MESSAGE_IDENTITY_SCHEMA.into(),
            conversation_id,
            conversation_kind: kind,
            sender,
            recipients,
            native_message_id,
            counted_message,
        }
    }
}

fn bounded(schema: &SqliteSchema, table: &str, alias: &str, column: &str, limit: usize) -> String {
    if schema.has_column(table, column) {
        format!(
            "CASE WHEN length(CAST({alias}.{column} AS BLOB))<={limit} THEN {alias}.{column} ELSE NULL END"
        )
    } else {
        "NULL".into()
    }
}
