//! استيراد قائمة البصمات. يدعم:
//! - ملف CSV بصيغة MalwareBazaar (تُتجاهل أسطر `#`، ويُكتشف عمود `sha256_hash` و`signature` من الترويسة)
//! - ملف نصي بسيط: بصمة واحدة في كل سطر

use std::io::Read;

use super::hash::is_valid_sha256;
use crate::error::Result;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlocklistEntry {
    pub sha256: String,
    pub family: Option<String>,
}

#[derive(Debug, Default)]
pub struct ParseOutcome {
    pub entries: Vec<BlocklistEntry>,
    /// عدد الأسطر التي لم تكن بصمة صالحة (تُتجاهل).
    pub invalid_rows: usize,
}

pub fn parse_csv<R: Read>(reader: R) -> Result<ParseOutcome> {
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .comment(Some(b'#'))
        .from_reader(reader);

    let mut outcome = ParseOutcome::default();
    let mut sha_col = 0usize;
    let mut family_col: Option<usize> = None;
    let mut first = true;

    for record in rdr.records() {
        let record = record?;
        if first {
            first = false;
            let lowered: Vec<String> = record.iter().map(|f| f.trim().to_ascii_lowercase()).collect();
            if let Some(idx) = lowered.iter().position(|h| h == "sha256_hash" || h == "sha256") {
                sha_col = idx;
                family_col = lowered.iter().position(|h| h == "signature");
                continue; // سطر الترويسة
            }
        }

        let sha = record.get(sha_col).map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
        if !is_valid_sha256(&sha) {
            outcome.invalid_rows += 1;
            continue;
        }
        let family = family_col
            .and_then(|i| record.get(i))
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "null")
            .map(str::to_string);
        outcome.entries.push(BlocklistEntry { sha256: sha, family });
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn parses_malwarebazaar_style_csv() {
        let csv = format!(
            "# comment line\n\"first_seen_utc\",\"sha256_hash\",\"md5_hash\",\"reporter\",\"file_name\",\"signature\"\n\
             \"2026-01-01 00:00:00\",\"{SHA_A}\",\"x\",\"r\",\"a, b.exe\",\"FakeFam\"\n"
        );
        let out = parse_csv(csv.as_bytes()).unwrap();
        assert_eq!(out.entries.len(), 1);
        assert_eq!(out.entries[0].sha256, SHA_A);
        assert_eq!(out.entries[0].family.as_deref(), Some("FakeFam"));
        assert_eq!(out.invalid_rows, 0);
    }

    #[test]
    fn parses_plain_hash_list_and_counts_invalid() {
        let text = format!("{SHA_A}\nnot-a-hash\n");
        let out = parse_csv(text.as_bytes()).unwrap();
        assert_eq!(out.entries.len(), 1);
        assert_eq!(out.invalid_rows, 1);
    }
}
