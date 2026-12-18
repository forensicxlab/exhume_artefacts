use crate::formats::sqlite::SqliteConnection;
use crate::{
    ObjectParsed, ParserInput, ParserOptions, parsers::build_registry, run_parser_with_options,
};
use anyhow::{Context, Result};

#[test]
fn apple_adapters_decode_bodies_preserve_contacts_and_do_not_infer_group_recipients() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("chat.db");
    let conn = SqliteConnection::create_for_test(&path)?;
    conn.execute_batch(&format!(r#"
CREATE TABLE handle(ROWID INTEGER PRIMARY KEY,id TEXT,country TEXT,service TEXT);
CREATE TABLE chat(ROWID INTEGER PRIMARY KEY,chat_identifier TEXT,style INTEGER,group_id TEXT);
CREATE TABLE chat_handle_join(chat_id INTEGER,handle_id INTEGER);
CREATE TABLE chat_message_join(chat_id INTEGER,message_id INTEGER);
CREATE TABLE message(ROWID INTEGER PRIMARY KEY,guid TEXT,date INTEGER,is_from_me INTEGER,handle_id INTEGER,text TEXT,attributedBody BLOB,associated_message_type INTEGER,associated_message_guid TEXT,item_type INTEGER);
INSERT INTO handle VALUES(1,'0475 12 34 56','BE','SMS'),(2,'Alice@EXAMPLE.COM',NULL,'iMessage'),(3,'+32476123456',NULL,'SMS');
INSERT INTO chat VALUES(1,'0475 12 34 56',45,'uuid-also-on-direct-chats'),(2,'group',43,'group-id');
INSERT INTO chat_handle_join VALUES(1,1),(2,2);
INSERT INTO message VALUES(1,'body',0,0,1,NULL,X'{}',0,NULL,0),(2,'plain',1,1,1,'Plain wins',X'00',0,NULL,0),(3,'reaction',2,0,1,NULL,NULL,2000,'target',0),(4,'unknown-author',3,0,0,'Group',NULL,0,NULL,0),(5,'author',4,0,2,'Group',NULL,0,NULL,0),(6,'damaged',5,0,1,NULL,X'00',0,NULL,0),(7,'oversized',6,1,0,NULL,zeroblob(262145),0,NULL,0);
INSERT INTO chat_message_join VALUES(1,1),(1,2),(1,3),(2,4),(2,5),(1,6);
"#,hex::encode(crate::formats::typedstream::fixture("Recovered 🦀"))))?;
    drop(conn);
    for name in ["mobile_ios_imessage", "macos_imessage"] {
        let registry = build_registry();
        let parser = &**registry.get(name).context("parser")?;
        for contextual in [false, true] {
            let mut rows: Vec<ObjectParsed> = Vec::new();
            let mut issues = Vec::new();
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
            assert_eq!(
                rows.iter()
                    .filter(|r| r.kind == "mobile.contact.person")
                    .count(),
                3
            );
            let get = |pk| {
                rows.iter()
                    .find(|r| {
                        r.kind == "mobile.communication.message" && r.json["source"]["rowid"] == pk
                    })
                    .context("message")
            };
            assert_eq!(get(1)?.json["body"], "Recovered 🦀");
            assert_eq!(
                get(1)?.json["details"]["message"]["body_source"],
                "attributedBody"
            );
            assert_eq!(
                get(1)?.json["communication_identity"]["conversation_kind"],
                "direct"
            );
            assert_eq!(get(2)?.json["body"], "Plain wins");
            assert_eq!(
                get(3)?.json["communication_identity"]["counted_message"],
                false
            );
            assert!(get(4)?.json["communication_identity"]["sender"].is_null());
            assert_eq!(
                get(4)?.json["communication_identity"]["conversation_kind"],
                "group"
            );
            assert_eq!(
                get(5)?.json["communication_identity"]["recipients"],
                serde_json::json!([])
            );
            assert!(get(5)?.json["communication_identity"]["sender"].is_object());
            assert!(get(6)?.json["body"].is_null());
            assert_eq!(issues.len(), 2);
            assert!(issues.iter().all(|i| i.message.contains("attributedBody")));
            let contact = rows
                .iter()
                .find(|r| r.kind == "mobile.contact.person" && r.json["source"]["rowid"] == 1)
                .context("contact")?;
            assert_eq!(
                contact.json["contact_observation"]["account"]["identifiers"][0]["canonical"],
                "+32475123456"
            );
            assert!(
                parser
                    .run_into_with_diagnostics(
                        ParserInput::Path(path.clone()),
                        &mut |_| Ok(()),
                        &mut |_| anyhow::bail!("stop")
                    )
                    .is_err()
            );
        }
    }
    Ok(())
}
