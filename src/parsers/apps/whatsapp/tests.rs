use crate::core::identity::{ContactObservation, ConversationKind, MessageIdentity};
use crate::formats::sqlite::SqliteConnection;
use crate::{ParserInput, parsers::build_registry, run_parser_by_name};
use anyhow::{Context, Result};

#[test]
fn both_apple_adapters_emit_contacts_direct_parties_and_group_authors() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("ChatStorage.sqlite");
    SqliteConnection::create_for_test(&path)?.execute_batch(r#"
CREATE TABLE ZWACHATSESSION(Z_PK INTEGER PRIMARY KEY,ZCONTACTJID TEXT,ZPARTNERNAME TEXT,ZSESSIONTYPE INTEGER);
CREATE TABLE ZWAMESSAGE(Z_PK INTEGER PRIMARY KEY,ZISFROMME INTEGER,ZMESSAGETYPE INTEGER,ZMESSAGESTATUS INTEGER,ZCHATSESSION INTEGER,ZMESSAGEDATE REAL,ZSTANZAID TEXT,ZFROMJID TEXT,ZTOJID TEXT,ZPUSHNAME TEXT,ZTEXT TEXT);
INSERT INTO ZWACHATSESSION VALUES(1,'32475123456@s.whatsapp.net','Alice',0),(2,'12345@g.us','Team',1),(3,'32476123456@s.whatsapp.net','No messages',0);
INSERT INTO ZWAMESSAGE VALUES(1,1,0,0,1,0,'out',NULL,'32475123456@s.whatsapp.net',NULL,'Outgoing');
INSERT INTO ZWAMESSAGE VALUES(2,0,0,0,1,1,'in','32475123456@s.whatsapp.net',NULL,'Alice profile','Incoming');
INSERT INTO ZWAMESSAGE VALUES(3,0,0,0,2,2,'group','32476123456@s.whatsapp.net',NULL,'Group author','To group');
"#)?;
    for parser in ["mobile_ios_whatsapp", "macos_whatsapp"] {
        let mut objects = Vec::new();
        run_parser_by_name(
            &build_registry(),
            parser,
            ParserInput::Path(path.clone()),
            &mut |o| {
                objects.push(o);
                Ok(())
            },
        )?;
        let contacts: Vec<_> = objects
            .iter()
            .filter_map(|o| o.json.get("contact_observation").filter(|v| !v.is_null()))
            .map(|v| serde_json::from_value::<ContactObservation>(v.clone()))
            .collect::<std::result::Result<_, _>>()?;
        assert_eq!(contacts.len(), 2);
        assert!(
            contacts
                .iter()
                .any(|c| c.names.iter().any(|n| n.value == "No messages"))
        );
        assert!(contacts.iter().any(|c| {
            c.account
                .identifiers
                .iter()
                .any(|i| i.canonical.as_deref() == Some("+32475123456"))
        }));
        let messages: Vec<_> = objects
            .iter()
            .filter_map(|o| o.json.get("communication_identity"))
            .map(|v| serde_json::from_value::<MessageIdentity>(v.clone()))
            .collect::<std::result::Result<_, _>>()?;
        assert_eq!(messages.len(), 3);
        assert_eq!(
            messages[0].sender.as_ref().and_then(|a| a.is_self),
            Some(true)
        );
        assert_eq!(messages[0].recipients.len(), 1);
        assert_eq!(
            messages[1].sender.as_ref().and_then(|a| a.is_self),
            Some(false)
        );
        assert_eq!(messages[1].recipients[0].is_self, Some(true));
        assert_eq!(messages[2].conversation_kind, ConversationKind::Group);
        assert!(messages[2].recipients.is_empty());
        assert!(messages[2].sender.as_ref().is_some_and(|s| {
            s.identifiers
                .iter()
                .any(|i| i.raw == "32476123456@s.whatsapp.net")
        }));
    }
    Ok(())
}

#[test]
fn apple_poll_and_location_rows_survive_and_malformed_receipts_are_diagnosed() -> Result<()> {
    use crate::{ParserIssue, ParserOptions, run_parser_with_options};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("ChatStorage.sqlite");
    let conn = SqliteConnection::create_for_test(&path)?;
    conn.execute_batch(&format!(r#"
CREATE TABLE ZWACHATSESSION(Z_PK INTEGER PRIMARY KEY,ZCONTACTJID TEXT);
CREATE TABLE ZWAMESSAGE(Z_PK INTEGER PRIMARY KEY,ZISFROMME INTEGER,ZMESSAGETYPE INTEGER,ZMESSAGESTATUS INTEGER,ZCHATSESSION INTEGER,ZMESSAGEDATE REAL,ZMEDIAITEM INTEGER,ZMESSAGEINFO INTEGER);
CREATE TABLE ZWAMEDIAITEM(Z_PK INTEGER PRIMARY KEY,ZMESSAGE INTEGER,ZLATITUDE REAL,ZLONGITUDE REAL,ZMEDIAURL TEXT,ZVCARDSTRING TEXT);
CREATE TABLE ZWAMESSAGEINFO(Z_PK INTEGER PRIMARY KEY,ZRECEIPTINFO BLOB);
INSERT INTO ZWACHATSESSION VALUES(1,'32475123456@s.whatsapp.net');
INSERT INTO ZWAMESSAGEINFO VALUES(10,X'{}'),(11,X'4280');
INSERT INTO ZWAMEDIAITEM VALUES(1,3,48,8,'https://example.test/location',NULL),(2,4,0,0,NULL,'BEGIN:VCARD');
INSERT INTO ZWAMESSAGE VALUES(1,1,46,0,1,0,NULL,10),(2,1,46,0,1,1,NULL,11),(3,1,5,0,1,2,1,NULL),(4,1,4,0,1,3,2,NULL);
"#,hex::encode(super::poll::fixture())))?;
    drop(conn);
    for name in ["mobile_ios_whatsapp", "macos_whatsapp"] {
        let registry = build_registry();
        let parser = &**registry.get(name).context("parser")?;
        for contextual in [false, true] {
            let mut rows = Vec::new();
            let mut issues = Vec::<ParserIssue>::new();
            let mut sink = |row| {
                rows.push(row);
                Ok(())
            };
            let mut diagnostic = |issue| {
                issues.push(issue);
                Ok(())
            };
            if contextual {
                run_parser_with_options(
                    parser,
                    ParserInput::Path(path.clone()),
                    ParserOptions::default(),
                    &mut sink,
                    &mut diagnostic,
                )?;
            } else {
                parser.run_into_with_diagnostics(
                    ParserInput::Path(path.clone()),
                    &mut sink,
                    &mut diagnostic,
                )?;
            }
            let message = rows
                .iter()
                .find(|r| {
                    r.kind == "mobile.communication.message" && r.json["source"]["rowid"] == 1
                })
                .context("poll")?;
            assert_eq!(
                message.json["details"]["poll"]["options"],
                serde_json::json!(["One", "Two"])
            );
            assert_eq!(message.json["body"], "Question");
            assert_eq!(
                message.json["communication_identity"]["counted_message"],
                true
            );
            assert_eq!(issues.len(), 1);
            assert_eq!(issues[0].unit, Some(2));
            let location = rows
                .iter()
                .find(|r| {
                    r.kind == "mobile.communication.attachment" && r.json["message"]["rowid"] == 3
                })
                .context("location")?;
            assert_eq!(location.json["attachment"]["kind"], "location");
            assert_eq!(location.json["media"]["location"]["latitude"], 48.0);
            let card = rows
                .iter()
                .find(|r| {
                    r.kind == "mobile.communication.attachment" && r.json["message"]["rowid"] == 4
                })
                .context("card")?;
            assert_eq!(card.json["attachment"]["kind"], "contact");
            assert!(
                parser
                    .run_into_with_diagnostics(
                        ParserInput::Path(path.clone()),
                        &mut |_| Ok(()),
                        &mut |_| anyhow::bail!("diagnostic sink stopped")
                    )
                    .is_err()
            );
        }
    }
    Ok(())
}

#[test]
fn optional_contacts_store_includes_no_message_contacts_and_keeps_provenance() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("ChatStorage.sqlite");
    SqliteConnection::create_for_test(&path)?.execute_batch(r#"
CREATE TABLE ZWAMESSAGE(Z_PK INTEGER PRIMARY KEY,ZISFROMME INTEGER,ZMESSAGETYPE INTEGER,ZMESSAGESTATUS INTEGER,ZCHATSESSION INTEGER,ZMESSAGEDATE REAL);
CREATE TABLE ZWACHATSESSION(Z_PK INTEGER PRIMARY KEY,ZCONTACTJID TEXT,ZPARTNERNAME TEXT);
INSERT INTO ZWACHATSESSION VALUES(1,'32475123456@s.whatsapp.net','Chat label');
"#)?;
    let contacts = dir.path().join("ContactsV2.sqlite");
    let conn = SqliteConnection::create_for_test(&contacts)?;
    conn.execute_batch(r#"
PRAGMA journal_mode=WAL;
CREATE TABLE ZWAADDRESSBOOKCONTACT(Z_PK INTEGER PRIMARY KEY,ZWHATSAPPID TEXT,ZLID TEXT,ZPHONENUMBER TEXT,ZFULLNAME TEXT);
INSERT INTO ZWAADDRESSBOOKCONTACT VALUES(1,'32475123456@s.whatsapp.net','12345@lid','+32475123456','Address book name'),(2,'32476123456@s.whatsapp.net',NULL,'+32476123456','No messages');
"#)?;
    for name in ["mobile_ios_whatsapp", "macos_whatsapp"] {
        let mut rows = Vec::new();
        run_parser_by_name(
            &build_registry(),
            name,
            ParserInput::Path(path.clone()),
            &mut |row| {
                rows.push(row);
                Ok(())
            },
        )?;
        assert_eq!(
            rows.iter()
                .filter(|r| r.kind == "mobile.contact.person")
                .count(),
            2
        );
        let contact = rows
            .iter()
            .find(|r| r.kind == "mobile.contact.person")
            .context("contact")?;
        assert!(
            contact.json["source"]["path"]
                .as_str()
                .is_some_and(|p| p.ends_with("ContactsV2.sqlite"))
        );
        assert_eq!(
            contact.json["source"]["copied_sidecars"],
            serde_json::json!(["wal", "shm"])
        );
        assert_eq!(
            contact.json["source"]["files"][0]["path"],
            path.to_string_lossy().as_ref()
        );
        assert!(
            contact.json["source"]["files"]
                .as_array()
                .context("files")?
                .iter()
                .any(|f| f["role"] == "contacts_wal")
        );
        assert_eq!(
            contact.json["contact_observation"]["account"]["local_id"],
            rows[0].json["contact_observation"]["account"]["local_id"]
        );
        let mut standalone = Vec::new();
        run_parser_by_name(
            &build_registry(),
            name,
            ParserInput::Path(contacts.clone()),
            &mut |row| {
                standalone.push(row);
                Ok(())
            },
        )?;
        assert_eq!(standalone.len(), 2);
    }
    drop(conn);
    Ok(())
}

#[test]
fn damaged_optional_contacts_do_not_hide_chat_records() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("ChatStorage.sqlite");
    SqliteConnection::create_for_test(&path)?.execute_batch(r#"
CREATE TABLE ZWAMESSAGE(Z_PK INTEGER PRIMARY KEY,ZISFROMME INTEGER,ZMESSAGETYPE INTEGER,ZMESSAGESTATUS INTEGER,ZCHATSESSION INTEGER,ZMESSAGEDATE REAL);
CREATE TABLE ZWACHATSESSION(Z_PK INTEGER PRIMARY KEY,ZCONTACTJID TEXT);
INSERT INTO ZWACHATSESSION VALUES(1,'32475123456@s.whatsapp.net');
"#)?;
    std::fs::write(dir.path().join("ContactsV2.sqlite"), b"broken sqlite")?;
    let registry = build_registry();
    let parser = &**registry.get("macos_whatsapp").context("parser")?;
    let mut rows = Vec::new();
    let mut issues = Vec::new();
    parser.run_into_with_diagnostics(
        ParserInput::Path(path),
        &mut |row| {
            rows.push(row);
            Ok(())
        },
        &mut |issue| {
            issues.push(issue);
            Ok(())
        },
    )?;
    assert_eq!(rows.len(), 1);
    assert_eq!(issues.len(), 1);
    assert!(issues[0].message.contains("ContactsV2"));
    Ok(())
}
