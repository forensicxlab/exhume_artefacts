//! Bounded extraction of a Foundation string's backing text. Attributes are not
//! flattened into text, and unrelated string primitives are never concatenated.
use anyhow::{Result, anyhow, ensure};

pub(crate) const MAX_BYTES: usize = 256 * 1024;

pub(crate) fn backing_string(data: &[u8]) -> Result<String> {
    ensure!(
        data.len() <= MAX_BYTES,
        "typedstream exceeds 256 KiB byte limit"
    );
    ensure!(
        data.last() == Some(&0x86),
        "truncated or unsupported typedstream terminator"
    );
    // crabstep recursively reads inline objects and type descriptors. Bound
    // their total possible nesting BEFORE invoking it, including markers inside
    // strings (a conservative false rejection is explicit, never a stack crash).
    // Actual descriptor slot expansions are also bounded by its remaining input.
    ensure!(
        data.iter()
            .filter(|b| matches!(b, 0x84 | b'[' | b'{'))
            .count()
            <= 128,
        "typedstream exceeds structural marker budget"
    );
    let mut decoder = crabstep::TypedStreamDeserializer::new(data);
    let root = decoder
        .root()
        .map_err(|_| anyhow!("malformed or unsupported typedstream archive"))?;
    let value = root
        .as_string()
        .ok_or_else(|| anyhow!("typedstream root is not a supported Foundation string"))?;
    Ok(value.to_owned())
}

#[cfg(test)]
pub(crate) fn fixture(text: &str) -> Vec<u8> {
    // A standalone NSString archive is enough to test the format boundary;
    // acquired NSAttributedString bodies are tested independently off-repository.
    assert!(text.len() < 128);
    let mut data = b"\x04\x0bstreamtyped\x81\xe8\x03\x84\x01@\x84\x84\x84\x08NSString\x01\x84\x84\x08NSObject\x00\x85\x84\x01+".to_vec();
    data.push(text.len() as u8);
    data.extend_from_slice(text.as_bytes());
    data.push(0x86);
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_a_string_and_rejects_truncation_and_limits() -> Result<()> {
        let data = fixture("Hello 🦀");
        assert_eq!(backing_string(&data)?, "Hello 🦀");
        for end in 0..data.len() {
            assert!(backing_string(&data[..end]).is_err());
        }
        assert!(backing_string(&vec![0; MAX_BYTES + 1]).is_err());
        assert!(backing_string(&[0x84; 129]).is_err());
        Ok(())
    }
}
