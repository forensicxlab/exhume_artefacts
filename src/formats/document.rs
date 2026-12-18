//! Bounded text/DOCX decoding, independent of agent sessions and inference.
use anyhow::{Context, Result, bail};
use quick_xml::{Reader, events::Event};
use serde::{Deserialize, Serialize};
use std::io::{Cursor, Read};

pub const MAX_DOCUMENT_BYTES: usize = 20 * 1024 * 1024;
const MAX_XML_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_TEXT_BYTES: usize = 128 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Passage {
    pub locator: String,
    pub text: String,
}

/// Reject oversized and malformed input rather than treating corruption as empty text.
pub fn decode(content: &[u8], docx: bool) -> Result<Vec<Passage>> {
    if content.len() > MAX_DOCUMENT_BYTES {
        bail!("Document exceeds 20 MiB");
    }
    if !docx {
        let text = std::str::from_utf8(content).context("Text document is not UTF-8")?;
        if text.len() > MAX_TEXT_BYTES {
            bail!("Text exceeds the bounded document context");
        }
        return Ok(text
            .lines()
            .enumerate()
            .filter(|(_, s)| !s.trim().is_empty())
            .map(|(i, s)| Passage {
                locator: format!("line:{}", i + 1),
                text: s.into(),
            })
            .collect());
    }
    let mut archive =
        zip::ZipArchive::new(Cursor::new(content)).context("Invalid DOCX ZIP archive")?;
    if archive.len() > 4096 {
        bail!("DOCX archive contains too many members");
    }
    archive
        .validate_header_consistency()
        .context("Inconsistent DOCX ZIP headers")?;
    let mut file = archive
        .by_name("word/document.xml")
        .context("DOCX body is missing")?;
    if file.size() > MAX_XML_BYTES {
        bail!("DOCX body exceeds the XML limit");
    }
    let mut xml = Vec::new();
    file.by_ref()
        .take(MAX_XML_BYTES + 1)
        .read_to_end(&mut xml)?;
    if xml.len() as u64 > MAX_XML_BYTES {
        bail!("DOCX body exceeds the XML limit");
    }
    let mut reader = Reader::from_reader(xml.as_slice());
    reader.config_mut().expand_empty_elements = true;
    let mut depth = 0usize;
    let mut root_seen = false;
    let mut paragraphs = Vec::new();
    let mut text = String::new();
    let mut in_text = false;
    let mut run_depth = None;
    let mut total = 0usize;
    let mut paragraph = 0usize;
    loop {
        let event = reader.read_event()?;
        match &event {
            Event::Start(e) => {
                if depth == 0 {
                    if root_seen || e.local_name().as_ref() != b"document" {
                        bail!("Invalid DOCX document root");
                    }
                    root_seen = true;
                }
                depth += 1;
                if depth > 128 {
                    bail!("DOCX nesting exceeds limit");
                }
            }
            Event::End(_) => {
                depth = depth
                    .checked_sub(1)
                    .context("Invalid DOCX element nesting")?
            }
            Event::Eof if !root_seen || depth != 0 => bail!("Truncated DOCX XML document"),
            _ => {}
        }
        match event {
            Event::Start(e) if e.local_name().as_ref() == b"r" => run_depth = Some(depth),
            Event::End(e) if e.local_name().as_ref() == b"r" => run_depth = None,
            Event::Start(e) if e.local_name().as_ref() == b"t" => in_text = true,
            Event::End(e) if e.local_name().as_ref() == b"t" => in_text = false,
            Event::Text(e) if in_text => {
                let decoded = e.decode()?;
                text.push_str(&quick_xml::escape::unescape(&decoded)?);
            }
            Event::CData(e) if in_text => text.push_str(&e.decode()?),
            Event::Start(e)
                if run_depth == Some(depth - 1) && e.local_name().as_ref() == b"tab" =>
            {
                text.push('\t');
            }
            Event::Start(e)
                if run_depth == Some(depth - 1)
                    && matches!(e.local_name().as_ref(), b"br" | b"cr") =>
            {
                text.push('\n');
            }
            Event::GeneralRef(e) if in_text => {
                let reference = format!("&{};", e.decode()?);
                text.push_str(&quick_xml::escape::unescape(&reference)?);
            }
            Event::End(e) if e.local_name().as_ref() == b"p" => {
                paragraph += 1;
                total = total.saturating_add(text.len());
                if total > MAX_TEXT_BYTES || paragraph > 10_000 {
                    bail!("DOCX text exceeds context limits");
                }
                if !text.trim().is_empty() {
                    paragraphs.push(Passage {
                        locator: format!("paragraph:{paragraph}"),
                        text: std::mem::take(&mut text),
                    });
                }
                text.clear();
            }
            Event::DocType(_) => bail!("DOCX document type declarations are unsupported"),
            Event::Eof => break,
            _ => {}
        }
        if text.len() > MAX_TEXT_BYTES {
            bail!("DOCX paragraph exceeds context limits");
        }
    }
    Ok(paragraphs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn docx(xml: &str) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file(
            "word/document.xml",
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        zip.write_all(xml.as_bytes()).unwrap();
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn docx_preserves_cdata_and_word_text_controls() {
        let result = decode(&docx("<w:document xmlns:w='x'><w:body><w:p><w:r><w:t><![CDATA[A & <B>]]></w:t><w:tab/><w:t>C</w:t><w:br/><w:t>D</w:t><w:cr/><w:t>E</w:t></w:r></w:p></w:body></w:document>"), true).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].locator, "paragraph:1");
        assert_eq!(result[0].text, "A & <B>\tC\nD\nE");
    }

    #[test]
    fn docx_rejects_conflicting_local_and_central_headers() {
        let valid = docx("<document><p><r><t>Evidence</t></r></p></document>");
        assert_eq!(decode(&valid, true).unwrap()[0].text, "Evidence");

        // The fixed local header is 30 bytes. Leave the central directory
        // intact while changing either the local filename or compression.
        for offset in [30, 8] {
            let mut corrupted = valid.clone();
            corrupted[offset] ^= 1;
            let error = decode(&corrupted, true).unwrap_err();
            assert!(error.to_string().contains("Inconsistent DOCX ZIP headers"));
        }
    }

    #[test]
    fn docx_cdata_and_controls_obey_text_limits() {
        for content in [
            format!("<t><![CDATA[{}]]></t>", "x".repeat(MAX_TEXT_BYTES + 1)),
            "<tab/>".repeat(MAX_TEXT_BYTES + 1),
        ] {
            let bytes = docx(&format!("<document><p><r>{content}</r></p></document>"));
            assert!(
                decode(&bytes, true)
                    .unwrap_err()
                    .to_string()
                    .contains("limit")
            );
        }
    }

    #[test]
    fn docx_tab_stop_definitions_do_not_become_text() {
        let result = decode(&docx("<w:document xmlns:w='x'><w:body><w:p><w:pPr><w:tabs><w:tab w:pos='720'/></w:tabs></w:pPr><w:r><w:t>Text</w:t></w:r></w:p></w:body></w:document>"), true).unwrap();
        assert_eq!(result[0].text, "Text");
    }

    #[test]
    fn docx_preserves_paragraph_locations_and_escaped_text() {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file(
            "word/document.xml",
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        zip.write_all(b"<w:document xmlns:w='x'><w:body><w:p><w:r><w:t>A &amp; B</w:t></w:r></w:p><w:p/><w:p><w:r><w:t>Invoice</w:t></w:r></w:p></w:body></w:document>").unwrap();
        let bytes = zip.finish().unwrap().into_inner();
        let result = decode(&bytes, true).unwrap();
        assert_eq!(result[0].text, "A & B");
        assert_eq!(result[0].locator, "paragraph:1");
        assert_eq!(result[1].locator, "paragraph:3");
    }
    #[test]
    fn corrupt_and_oversized_documents_fail() {
        assert!(decode(b"not a zip", true).is_err());
        assert!(decode(&[255], false).is_err());
        assert!(decode(&vec![b'x'; MAX_TEXT_BYTES + 1], false).is_err());
        assert_eq!(
            decode(b"first\n\nthird", false).unwrap()[1].locator,
            "line:3"
        );
    }

    #[test]
    fn docx_rejects_truncated_xml_and_declarations() {
        for xml in [
            "<document><p><t>truncated",
            "<!DOCTYPE document [<!ENTITY x 'expansion'>]><document/>",
        ] {
            let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
            zip.start_file(
                "word/document.xml",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            zip.write_all(xml.as_bytes()).unwrap();
            assert!(decode(&zip.finish().unwrap().into_inner(), true).is_err());
        }
    }
}
