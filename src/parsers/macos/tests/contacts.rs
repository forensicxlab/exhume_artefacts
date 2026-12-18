use crate::formats::sqlite::SqliteConnection;
use crate::parsers::macos::MacosContactsParser;
use crate::{Parser, ParserInput, ParserOptions, run_parser_with_options};
use anyhow::{Context, Result};

#[test]
fn coredata_entity_metadata_and_child_owners_control_contact_observations() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("AddressBook-v22.abcddb");
    SqliteConnection::create_for_test(&path)?.execute_batch(r#"
CREATE TABLE Z_PRIMARYKEY(Z_ENT INTEGER,Z_NAME TEXT);
CREATE TABLE ZABCDRECORD(Z_PK INTEGER PRIMARY KEY,Z_ENT INTEGER,ZFIRSTNAME TEXT,ZLASTNAME TEXT,ZUNIQUEID TEXT);
CREATE TABLE ZABCDPHONENUMBER(Z_PK INTEGER PRIMARY KEY,ZOWNER INTEGER,Z27_OWNER INTEGER,ZFULLNUMBER TEXT,ZCOUNTRYCODE TEXT,ZLABEL TEXT);
CREATE TABLE ZABCDEMAILADDRESS(Z_PK INTEGER PRIMARY KEY,ZOWNER INTEGER,Z27_OWNER INTEGER,ZADDRESS TEXT);
INSERT INTO Z_PRIMARYKEY VALUES(27,'ABCDContact'),(31,'CNCDContainer'),(40,'ABCDGroup');
INSERT INTO ZABCDRECORD VALUES(1,27,'Alice','Example','native-id'),(2,27,'Bob',NULL,'another'),(3,31,'Not a contact',NULL,NULL),(4,40,'Group',NULL,NULL);
INSERT INTO ZABCDPHONENUMBER VALUES(1,1,27,'0475 12 34 56','BE','mobile'),(2,2,31,'+32476123456',NULL,'ambiguous');
INSERT INTO ZABCDEMAILADDRESS VALUES(1,1,27,'Alice@EXAMPLE.COM');
"#)?;
    for contextual in [false, true] {
        let mut rows = Vec::new();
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
                &MacosContactsParser,
                ParserInput::Path(path.clone()),
                ParserOptions::default(),
                &mut sink,
                &mut diagnostic,
            )?;
        } else {
            MacosContactsParser.run_into_with_diagnostics(
                ParserInput::Path(path.clone()),
                &mut sink,
                &mut diagnostic,
            )?;
        }
        assert_eq!(rows.len(), 2);
        assert_eq!(issues.len(), 1);
        assert!(issues[0].message.contains("entity discriminator"));
        let alice = rows
            .iter()
            .find(|r| r.json["contact"]["rowid"] == 1)
            .context("Alice")?;
        let ids = alice.json["contact_observation"]["account"]["identifiers"]
            .as_array()
            .context("ids")?;
        assert_eq!(ids.len(), 2);
        assert!(ids.iter().any(|i| i["canonical"] == "+32475123456"
            && i["raw"] == "0475 12 34 56"
            && i["region_hint_source"] == "ZABCDPHONENUMBER.ZCOUNTRYCODE"));
        assert!(ids.iter().any(|i| i["canonical"] == "Alice@example.com"));
        assert_eq!(alice.json["contact"]["unique_id"], "native-id");
        assert!(
            MacosContactsParser
                .run_into_with_diagnostics(
                    ParserInput::Path(path.clone()),
                    &mut |_| Ok(()),
                    &mut |_| anyhow::bail!("stop")
                )
                .is_err()
        );
    }
    Ok(())
}
