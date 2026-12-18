//! macOS Contacts Core Data stores. Entity metadata distinguishes contact rows
//! from containers/groups; native contact IDs remain local observations.
use crate::core::identity::{
    AccountReference, ContactObservation, Identifier, IdentifierNamespace, ObservedName,
    valid_phone_region,
};
use crate::core::{CompanionSpec, ObjectParsed, Parser, ParserInput, ParserIssue, ParserIssueCode};
use crate::formats::sqlite::{
    SqliteConnection, SqliteEvidence, SqliteSchema, select_column, sqlite_source_json,
};
use crate::formats::timestamps::apple_absolute_to_json;
use anyhow::{Context, Result, ensure};
use serde_json::json;

const NAME: &str = "macos_contacts";
const COMPANIONS: &[CompanionSpec] = &[
    CompanionSpec::optional_suffix("sqlite_wal", "-wal"),
    CompanionSpec::optional_suffix("sqlite_shm", "-shm"),
];

#[derive(Default)]
pub struct MacosContactsParser;
impl Parser for MacosContactsParser {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Parse macOS AddressBook Core Data contact entities, phone numbers and emails."
    }
    fn companion_specs(&self) -> &'static [CompanionSpec] {
        COMPANIONS
    }
    fn run_into(
        &self,
        input: ParserInput,
        sink: &mut dyn FnMut(ObjectParsed) -> Result<()>,
    ) -> Result<()> {
        self.run_into_with_diagnostics(input, sink, &mut |issue| {
            log::warn!("{}", issue.message);
            Ok(())
        })
    }
    fn run_into_with_diagnostics(
        &self,
        input: ParserInput,
        sink: &mut dyn FnMut(ObjectParsed) -> Result<()>,
        diagnostic: &mut dyn FnMut(ParserIssue) -> Result<()>,
    ) -> Result<()> {
        let evidence =
            SqliteEvidence::from_input_bounded(input, "AddressBook.abcddb", 512 * 1024 * 1024)?;
        let conn = SqliteConnection::open(evidence.path())?;
        let schema = conn.schema()?;
        for (table, columns) in [
            ("ZABCDRECORD", &["Z_PK", "Z_ENT"][..]),
            ("Z_PRIMARYKEY", &["Z_ENT", "Z_NAME"][..]),
        ] {
            ensure!(
                schema.missing_columns(table, columns).is_empty(),
                "unsupported macOS AddressBook schema: {table}"
            );
        }
        let mut contact_entities = Vec::new();
        conn.query_rows("SELECT Z_ENT FROM Z_PRIMARYKEY WHERE Z_NAME IN ('ABCDContact','ABCDSubscribedContact') ORDER BY Z_ENT",|row| {
            ensure!(contact_entities.len()<64,"too many AddressBook contact entities");
            if let Some(id)=row.i64(0).filter(|id|*id>0) {contact_entities.push(id);}
            Ok(())
        })?;
        ensure!(
            !contact_entities.is_empty(),
            "unsupported AddressBook entity metadata: no known contact classes"
        );
        let fields = [
            "ZFIRSTNAME",
            "ZMIDDLENAME",
            "ZLASTNAME",
            "ZNICKNAME",
            "ZORGANIZATION",
            "ZJOBTITLE",
            "ZUNIQUEID",
            "ZNAME",
        ];
        let selected: Vec<_> = fields
            .iter()
            .map(|column| bounded_column(&schema, "ZABCDRECORD", column))
            .collect();
        let oversized = fields
            .iter()
            .filter(|c| schema.has_column("ZABCDRECORD", c))
            .map(|c| format!("CASE WHEN length(CAST(p.{c} AS BLOB))>4096 THEN 1 ELSE 0 END"))
            .collect::<Vec<_>>()
            .join("+");
        let oversized = if oversized.is_empty() {
            "0".into()
        } else {
            oversized
        };
        let sql = format!(
            "SELECT p.Z_PK,{}, {}, {}, ({oversized}), p.Z_ENT FROM ZABCDRECORD p WHERE p.Z_ENT IN (SELECT Z_ENT FROM Z_PRIMARYKEY WHERE Z_NAME IN ('ABCDContact','ABCDSubscribedContact')) ORDER BY p.Z_PK",
            selected.join(","),
            select_column(&schema, "ZABCDRECORD", "p", "ZCREATIONDATE", "created"),
            select_column(&schema, "ZABCDRECORD", "p", "ZMODIFICATIONDATE", "modified")
        );
        // Core Data stores a record FK in ZOWNER and may store its entity
        // discriminator in Z<entity>_OWNER. The latter is not a second FK.
        for (table, column) in [
            ("ZABCDPHONENUMBER", "ZFULLNUMBER"),
            ("ZABCDEMAILADDRESS", "ZADDRESS"),
        ] {
            if !schema.has_table(table) {
                continue;
            }
            ensure!(
                schema
                    .missing_columns(table, &["Z_PK", "ZOWNER", column])
                    .is_empty(),
                "unsupported AddressBook value schema: {table}"
            );
            let tags = owner_tags(&schema, table, &contact_entities);
            let valid = valid_owner_tags(&tags, "r.Z_ENT");
            let entities = contact_entities
                .iter()
                .map(i64::to_string)
                .collect::<Vec<_>>()
                .join(",");
            conn.query_rows(&format!("SELECT p.Z_PK FROM {table} p LEFT JOIN ZABCDRECORD r ON r.Z_PK=p.ZOWNER WHERE p.ZOWNER IS NOT NULL AND p.ZOWNER!=0 AND (r.Z_PK IS NULL OR r.Z_ENT NOT IN ({entities}) OR NOT ({valid}))"),|row| {
                issue(diagnostic,table,row.i64(0),"owner record or entity discriminator does not resolve to a supported contact; value left unattributed")
            })?;
        }
        conn.query_rows(&sql,|row| {
            let pk=row.i64(0).context("AddressBook contact missing Z_PK")?;
            let values:Vec<_>=(1..=8).map(|i|row.text(i)).collect();
            if row.i64(11).is_some_and(|v|v>0) { issue(diagnostic,"ZABCDRECORD",Some(pk),"text exceeds field limit")?; }
            let display=[values[0].as_deref(),values[1].as_deref(),values[2].as_deref()].into_iter().flatten().filter(|v|!v.trim().is_empty()).collect::<Vec<_>>().join(" ");
            let display=if display.is_empty() { values[3].clone().or_else(||values[4].clone()).or_else(||values[7].clone()).unwrap_or_default() }else{display};
            let mut entries=Vec::new();
            let mut identifiers=Vec::new();
            for (table,column,namespace) in [("ZABCDPHONENUMBER","ZFULLNUMBER",IdentifierNamespace::Phone),("ZABCDEMAILADDRESS","ZADDRESS",IdentifierNamespace::Email)] {
                if !schema.has_table(table) {continue;}
                ensure!(schema.has_column(table,"Z_PK") && schema.has_column(table,column),"unsupported AddressBook value schema: {table}");
                let entity=row.i64(12).context("AddressBook contact missing entity discriminator")?;
                let tags=owner_tags(&schema,table,&contact_entities);
                let no_conflict=format!("AND ({})",valid_owner_tags(&tags,&entity.to_string()));
                let country=bounded_column(&schema,table,"ZCOUNTRYCODE");
                let labels=bounded_column(&schema,table,"ZLABEL");
                let sql=format!("SELECT Z_PK,{}, {country}, {labels}, length(CAST(p.{column} AS BLOB)) FROM {table} p WHERE p.ZOWNER={pk} AND p.ZOWNER!=0 {no_conflict} ORDER BY Z_PK LIMIT 257",bounded_column(&schema,table,column));
                let mut value_count=0;
                conn.query_rows(&sql,|value| {
                    let child=value.i64(0).context("AddressBook value missing Z_PK")?;
                    value_count+=1;
                    if value_count>256 { issue(diagnostic,table,Some(child),"contact exceeds 256 values per type")?; return Ok(()); }
                    if value.i64(4).is_some_and(|v|v>4096) {issue(diagnostic,table,Some(child),"text exceeds field limit")?;return Ok(());}
                    let Some(raw)=value.text(1) else {return Ok(());};
                    let country=value.text(2).filter(|v|valid_phone_region(v));
                    let mut identifier=Identifier::with_region(namespace,&raw,&format!("{table}.{column}"),country.as_deref());
                    if country.is_some() {identifier.region_hint_source=Some(format!("{table}.ZCOUNTRYCODE"));}
                    identifiers.push(identifier);
                    entries.push(json!({"table":table,"rowid":child,"value":raw,"label":value.text(3),"owner":pk,"owner_entity":entity,"country":value.text(2)}));
                    Ok(())
                })?;
            }
            let names=values.iter().zip(fields).filter_map(|(value,field)| value.as_ref().filter(|v|!v.trim().is_empty()).and_then(|value| {
                let kind=match field {"ZFIRSTNAME"=>"given_name","ZMIDDLENAME"=>"middle_name","ZLASTNAME"=>"family_name","ZNICKNAME"=>"nickname","ZORGANIZATION"=>"organization","ZNAME"=>"display_name",_=>return None};
                Some(ObservedName{value:value.clone(),kind:kind.into(),field:format!("ZABCDRECORD.{field}")})
            })).collect();
            let observation=ContactObservation::new(AccountReference{local_id:format!("ZABCDRECORD:{pk}"),provider:"address_book".into(),identifiers,is_self:None},names);
            let phones:Vec<_>=entries.iter().filter(|e|e["table"]=="ZABCDPHONENUMBER").map(|e|e["value"].clone()).collect();
            let emails:Vec<_>=entries.iter().filter(|e|e["table"]=="ZABCDEMAILADDRESS").map(|e|e["value"].clone()).collect();
            sink(ObjectParsed{parser:NAME,kind:"mobile.contact.person",text:display.clone(),json:json!({
                "platform":"macos","app":"contacts","record_type":"person","contact_observation":observation,
                "source":sqlite_source_json(&evidence,"ZABCDRECORD",pk,"macos_addressbook_coredata_v1"),
                "contact":{"rowid":pk,"display_name":display,"first":values[0],"middle":values[1],"last":values[2],"nickname":values[3],"organization":values[4],"job_title":values[5],"unique_id":values[6],"phones":phones,"emails":emails,"entries":entries},
                "timestamps":{"created":apple_absolute_to_json(row.f64(9)),"modified":apple_absolute_to_json(row.f64(10))}
            })})
        })
    }
}

fn bounded_column(schema: &SqliteSchema, table: &str, column: &str) -> String {
    if schema.has_column(table, column) {
        format!("CASE WHEN length(CAST(p.{column} AS BLOB))<=4096 THEN p.{column} ELSE NULL END")
    } else {
        "NULL".into()
    }
}
fn issue(
    diagnostic: &mut dyn FnMut(ParserIssue) -> Result<()>,
    table: &str,
    row: Option<i64>,
    message: &str,
) -> Result<()> {
    diagnostic(ParserIssue {
        code: ParserIssueCode::RecordParse,
        unit: row.and_then(|v| u64::try_from(v).ok()),
        message: format!("{table} row {row:?}: {message}"),
    })
}

fn owner_tags(schema: &SqliteSchema, table: &str, entities: &[i64]) -> Vec<String> {
    entities
        .iter()
        .map(|id| format!("Z{id}_OWNER"))
        .filter(|column| schema.has_column(table, column))
        .collect()
}
fn valid_owner_tags(columns: &[String], entity: &str) -> String {
    let clauses: Vec<_> = columns
        .iter()
        .map(|column| format!("(p.{column} IS NULL OR p.{column}=0 OR p.{column}={entity})"))
        .collect();
    if clauses.is_empty() {
        "1".into()
    } else {
        clauses.join(" AND ")
    }
}
