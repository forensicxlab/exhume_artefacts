//! Optional acquired ContactsV2 store. Application paths/roles stay here, not in
//! the shared SQLite materializer. Observations keep the ChatStorage store anchor.
use super::apple::WhatsAppConfig;
use crate::core::identity::{
    AccountReference, ContactObservation, Identifier, IdentifierNamespace, ObservedName,
    whatsapp_identifiers,
};
use crate::core::{ObjectParsed, ParserInput, ParserIssue, ParserIssueCode};
use crate::formats::sqlite::{SqliteConnection, SqliteEvidence, sqlite_source_json};
use anyhow::{Context, Result, ensure};
use serde_json::json;

const MAX_DATABASE: usize = 512 * 1024 * 1024;

pub(super) fn stage(
    input: ParserInput,
    diagnostic: &mut dyn FnMut(ParserIssue) -> Result<()>,
) -> Result<(SqliteEvidence, Option<SqliteEvidence>)> {
    let (main, contacts) = match input {
        ParserInput::Path(path) => {
            let main = SqliteEvidence::from_input_bounded(
                ParserInput::Path(path.clone()),
                "ChatStorage.sqlite",
                MAX_DATABASE,
            )?;
            let related = path.with_file_name("ContactsV2.sqlite");
            let contacts = if related != path && related.try_exists()? {
                SqliteEvidence::from_input_bounded(
                    ParserInput::Path(related),
                    "ContactsV2.sqlite",
                    MAX_DATABASE,
                )
                .map(Some)
            } else {
                Ok(None)
            };
            (main, contacts)
        }
        ParserInput::Compound(mut input) => {
            let main = SqliteEvidence::from_sources_bounded(
                &input.primary,
                &input.companions,
                &mut *input.provider,
                "ChatStorage.sqlite",
                MAX_DATABASE,
            )?;
            let contacts =
                if let Some(source) = input.companions.iter().find(|c| c.role == "contacts") {
                    let mut primary = source.clone();
                    primary.role = "primary".into();
                    let companions: Vec<_> = input
                        .companions
                        .iter()
                        .filter_map(|source| {
                            let role = match source.role.as_str() {
                                "contacts_wal" => "sqlite_wal",
                                "contacts_shm" => "sqlite_shm",
                                _ => return None,
                            };
                            let mut source = source.clone();
                            source.role = role.into();
                            Some(source)
                        })
                        .collect();
                    SqliteEvidence::from_sources_bounded(
                        &primary,
                        &companions,
                        &mut *input.provider,
                        "ContactsV2.sqlite",
                        MAX_DATABASE,
                    )
                    .map(Some)
                } else {
                    Ok(None)
                };
            (main, contacts)
        }
        input => (
            SqliteEvidence::from_input_bounded(input, "ChatStorage.sqlite", MAX_DATABASE)?,
            Ok(None),
        ),
    };
    let contacts = match contacts {
        Ok(value) => value,
        Err(_) => {
            diagnostic(ParserIssue { code: ParserIssueCode::RecordParse, unit: None,
                message: "ContactsV2.sqlite companion could not be staged; chat records remain recoverable".into() })?;
            None
        }
    };
    Ok((main, contacts))
}

pub(super) fn emit(
    cfg: &WhatsAppConfig,
    evidence: &SqliteEvidence,
    anchor: &SqliteEvidence,
    sink: &mut dyn FnMut(ObjectParsed) -> Result<()>,
    diagnostic: &mut dyn FnMut(ParserIssue) -> Result<()>,
) -> Result<()> {
    let conn = SqliteConnection::open(evidence.path())?;
    let schema = conn.schema()?;
    ensure!(
        schema.has_column("ZWAADDRESSBOOKCONTACT", "Z_PK"),
        "unsupported ContactsV2 schema: missing ZWAADDRESSBOOKCONTACT.Z_PK"
    );
    let columns = [
        "ZWHATSAPPID",
        "ZLID",
        "ZPHONENUMBER",
        "ZFULLNAME",
        "ZGIVENNAME",
        "ZLASTNAME",
        "ZBUSINESSNAME",
        "ZUSERNAME",
        "ZLOCALIZEDPHONENUMBER",
        "ZUNIQUEID",
    ];
    let selected: Vec<_> = columns
        .iter()
        .map(|column| {
            if schema.has_column("ZWAADDRESSBOOKCONTACT", column) {
                format!(
                    "CASE WHEN length(CAST({column} AS BLOB))<=4096 THEN {column} ELSE NULL END"
                )
            } else {
                "NULL".into()
            }
        })
        .collect();
    let oversized: Vec<_> = columns
        .iter()
        .filter(|c| schema.has_column("ZWAADDRESSBOOKCONTACT", c))
        .map(|column| format!("CASE WHEN length(CAST({column} AS BLOB))>4096 THEN 1 ELSE 0 END"))
        .collect();
    let oversized = if oversized.is_empty() {
        "0".into()
    } else {
        oversized.join("+")
    };
    let sql = format!(
        "SELECT Z_PK,{},({oversized}) FROM ZWAADDRESSBOOKCONTACT ORDER BY Z_PK",
        selected.join(",")
    );
    conn.query_rows(&sql, |row| {
        let pk = row.i64(0).context("ContactsV2 contact missing Z_PK")?;
        if row.i64(11).is_some_and(|count| count > 0) {
            diagnostic(ParserIssue { code: ParserIssueCode::RecordParse, unit: u64::try_from(pk).ok(),
                message: format!("ZWAADDRESSBOOKCONTACT row {pk}: text exceeds 4096-byte field limit") })?;
        }
        let jid = row.text(1);
        let lid = row.text(2);
        let mut identifiers = jid.as_deref().map(|v| whatsapp_identifiers(v, "ZWAADDRESSBOOKCONTACT.ZWHATSAPPID")).unwrap_or_default();
        if let Some(lid) = lid.as_deref() { identifiers.extend(whatsapp_identifiers(lid, "ZWAADDRESSBOOKCONTACT.ZLID")); }
        if let Some(phone) = row.text(3) { identifiers.push(Identifier::new(IdentifierNamespace::Phone, &phone, "ZWAADDRESSBOOKCONTACT.ZPHONENUMBER")); }
        let local_id = jid.as_deref().or(lid.as_deref()).and_then(|jid| {
            Identifier::new(IdentifierNamespace::WhatsAppJid, jid, "jid").canonical.map(|jid|format!("jid:{jid}"))
        }).unwrap_or_else(|| format!("contacts:{pk}"));
        let names = [(4,"full_name"),(5,"given_name"),(6,"family_name"),(7,"business_name"),(8,"username")].into_iter().filter_map(|(index,kind)| {
            row.text(index).filter(|v| !v.trim().is_empty()).map(|value| ObservedName {value, kind:kind.into(), field:format!("ZWAADDRESSBOOKCONTACT.{}",columns[(index-1) as usize])})
        }).collect();
        let observation = ContactObservation::new(AccountReference { local_id, provider:"whatsapp".into(), identifiers, is_self:None }, names);
        let mut source = sqlite_source_json(evidence, "ZWAADDRESSBOOKCONTACT", pk, "apple_whatsapp_contactsv2_v1");
        if evidence.path() != anchor.path() {
            // Primary identifies the account store; source.path/table/rowid
            // identify the observation. Auxiliary files retain their own paths.
            let mut files = sqlite_source_json(anchor,"ZWACHATSESSION",0,cfg.schema_variant)["files"].as_array().cloned().unwrap_or_default();
            if let Some(related) = source["files"].as_array() {
                files.extend(related.iter().cloned().map(|mut file| {
                    file["role"] = json!(match file["role"].as_str() { Some("primary") => "contacts", Some("sqlite_wal") => "contacts_wal", _ => "contacts_shm" }); file
                }));
            }
            source["files"] = json!(files);
        }
        let name = row.text(4).unwrap_or_default();
        sink(ObjectParsed { parser: cfg.parser_name, kind: "mobile.contact.person", text:name.clone(), json:json!({
            "platform":cfg.platform,"app":"whatsapp","record_type":"person", "source":source,
            "contact_observation":observation,
            "contact":{"rowid":pk,"display_name":name,"jid":jid,"lid":lid,"phone":row.text(3),"localized_phone":row.text(9),"unique_id":row.text(10)},
        }) })
    })
}
