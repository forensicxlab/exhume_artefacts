//! The observed Apple receipt envelope: field 8 contains a poll, field 2 its
//! question and repeated field 3 an option (label in field 1). Vote and selection
//! semantics are deliberately not inferred from other fields.
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

pub(super) const MAX_BYTES: usize = 1024 * 1024;

struct Field<'a> {
    number: u64,
    bytes: Option<&'a [u8]>,
}

fn integer(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut value = 0;
    for shift in (0..70).step_by(7) {
        let byte = *data.get(*pos).context("truncated protobuf integer")?;
        *pos += 1;
        ensure!(shift != 63 || byte <= 1, "overflowing protobuf integer");
        value |= u64::from(byte & 127) << shift;
        if byte & 128 == 0 {
            return Ok(value);
        }
    }
    bail!("overflowing protobuf integer")
}

fn fields(data: &[u8]) -> Result<Vec<Field<'_>>> {
    ensure!(data.len() <= MAX_BYTES, "poll receipt exceeds byte limit");
    let mut pos = 0;
    let mut result = Vec::new();
    while pos < data.len() {
        ensure!(result.len() < 4096, "poll receipt exceeds field limit");
        let tag = integer(data, &mut pos)?;
        let number = tag >> 3;
        ensure!(
            (1..=0x1fff_ffff).contains(&number),
            "invalid protobuf field"
        );
        let mut bytes = None;
        let length = match tag & 7 {
            0 => {
                integer(data, &mut pos)?;
                0
            }
            1 => 8,
            2 => usize::try_from(integer(data, &mut pos)?)?,
            5 => 4,
            _ => bail!("unsupported protobuf wire type"),
        };
        let end = pos
            .checked_add(length)
            .context("protobuf length overflow")?;
        let slice = data.get(pos..end).context("truncated protobuf field")?;
        if tag & 7 == 2 {
            bytes = Some(slice);
        }
        pos = end;
        result.push(Field { number, bytes });
    }
    Ok(result)
}

fn one<'a>(fields: &[Field<'a>], number: u64) -> Result<&'a [u8]> {
    let mut found = fields.iter().filter(|field| field.number == number);
    let value = found.next().context("missing poll field")?;
    ensure!(found.next().is_none(), "ambiguous duplicate poll field");
    value.bytes.context("unexpected poll field wire type")
}

fn text(data: &[u8]) -> Result<&str> {
    ensure!(data.len() <= 65536, "poll text exceeds byte limit");
    std::str::from_utf8(data).context("poll text is not UTF-8")
}

pub(super) fn decode(data: &[u8]) -> Result<Value> {
    let envelope = fields(data)?;
    let poll = fields(one(&envelope, 8)?)?;
    let question = text(one(&poll, 2)?)?;
    let mut options = Vec::new();
    for option in poll.iter().filter(|field| field.number == 3) {
        ensure!(options.len() < 256, "poll exceeds option limit");
        let option = fields(option.bytes.context("unexpected option wire type")?)?;
        options.push(text(one(&option, 1)?)?.to_owned());
    }
    ensure!(!options.is_empty(), "poll options are missing");
    Ok(json!({
        "question": question, "options": options, "allowMultiple": null,
        "source_field": "ZWAMESSAGEINFO.ZRECEIPTINFO",
        "format": "apple_whatsapp_receipt_poll_v1",
        "votes": null,
    }))
}

#[cfg(test)]
pub(super) fn fixture() -> Vec<u8> {
    let payload = b"\x12\x08Question\x1a\x05\x0a\x03One\x1a\x05\x0a\x03Two";
    let mut data = vec![0x42, payload.len() as u8];
    data.extend_from_slice(payload);
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_question_options_without_inventing_vote_semantics() -> Result<()> {
        let poll = decode(&fixture())?;
        assert_eq!(poll["question"], "Question");
        assert_eq!(poll["options"], json!(["One", "Two"]));
        assert!(poll["votes"].is_null());
        assert!(poll["allowMultiple"].is_null());
        Ok(())
    }

    #[test]
    fn rejects_every_truncation_overflow_and_oversized_input() {
        let data = fixture();
        for end in 0..data.len() {
            assert!(decode(&data[..end]).is_err());
        }
        assert!(decode(&[0xff; 12]).is_err());
        assert!(decode(&vec![0; MAX_BYTES + 1]).is_err());
        assert!(decode(b"\x42\x04\x12\x00\x12\x00").is_err());
    }
}
