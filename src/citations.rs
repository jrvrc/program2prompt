use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

const HEX_PREFIXES: [&str; 3] = ["fn:0x", "str:0x", "glb:0x"];
const IMPORT_PREFIX: &str = "imp:";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CitationCounts {
    pub valid: usize,
    pub missing: usize,
    pub total: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CitationReport {
    pub valid: Vec<String>,
    pub missing: Vec<String>,
    pub counts: CitationCounts,
}

fn is_left_boundary(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_import_suffix_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'@' | b'$' | b'-' | b':' | b'%')
}

/// Extract canonical node IDs from free-form text.
///
/// Identifiers are recognized even when adjacent to common punctuation
/// (backticks, brackets, quotes, commas, periods, parentheses, etc.), while
/// longer identifier-like tokens (for example `xfn:0x1` or `fn:0x1zz`) are
/// rejected rather than partially matched. Results are sorted and deduplicated.
pub fn extract_citation_ids(input: &str) -> Vec<String> {
    let bytes = input.as_bytes();
    let mut found = BTreeSet::new();
    let mut index = 0usize;
    while index < bytes.len() {
        // `index` is always on a UTF-8 character boundary. Advance by the
        // current character's encoded length so non-ASCII text never produces
        // an invalid string slice at `&input[index..]` (or a later ASCII scan
        // boundary). ASCII prefix/suffix scans only consume single-byte ASCII.
        let rest = &input[index..];
        let char_len = rest.chars().next().map_or(1, char::len_utf8);
        let is_identifier_continuation = index > 0 && is_left_boundary(bytes[index - 1]);
        if !is_identifier_continuation {
            if let Some(prefix) = HEX_PREFIXES
                .iter()
                .find(|prefix| rest.starts_with(**prefix))
            {
                let start = index;
                let mut end = index + prefix.len();
                let hex_start = end;
                while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                    end += 1;
                }
                let trailing_is_identifier =
                    end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
                if end > hex_start && !trailing_is_identifier {
                    found.insert(input[start..end].to_ascii_lowercase());
                    index = end;
                    continue;
                }
            } else if rest.starts_with(IMPORT_PREFIX) {
                let start = index;
                let prefix_end = index + IMPORT_PREFIX.len();
                let mut end = prefix_end;
                while end < bytes.len() && is_import_suffix_byte(bytes[end]) {
                    end += 1;
                }
                // Strip common sentence/list punctuation that follows an import ID.
                while end > prefix_end && matches!(bytes[end - 1], b'.' | b':') {
                    end -= 1;
                }
                if end > prefix_end {
                    found.insert(input[start..end].to_string());
                    index = end;
                    continue;
                }
            }
        }
        index += char_len;
    }
    found.into_iter().collect()
}

pub fn build_citation_report(input: &str, known_ids: &BTreeSet<String>) -> CitationReport {
    let mut valid = Vec::new();
    let mut missing = Vec::new();
    for id in extract_citation_ids(input) {
        if known_ids.contains(&id) {
            valid.push(id);
        } else {
            missing.push(id);
        }
    }
    let counts = CitationCounts {
        valid: valid.len(),
        missing: missing.len(),
        total: valid.len() + missing.len(),
    };
    CitationReport {
        valid,
        missing,
        counts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_punctuation_adjacent_ids_deduped_and_sorted() {
        let input = concat!(
            "Missing [fn:0x4010B0], duplicate `fn:0x401000` and \"imp:puts\".",
            " Then (str:0x402000); {glb:0x403000}! Again fn:0x401000, imp:puts.\n",
            "Ignore xfn:0x999999 and fn:0x401000zz and imp:puts_extra? ",
            "Actually imp:puts_extra is a token: check it."
        );
        assert_eq!(
            extract_citation_ids(input),
            vec![
                "fn:0x401000".to_string(),
                "fn:0x4010b0".to_string(),
                "glb:0x403000".to_string(),
                "imp:puts".to_string(),
                "imp:puts_extra".to_string(),
                "str:0x402000".to_string(),
            ]
        );
    }

    #[test]
    fn malformed_prefixes_do_not_emit_partial_ids() {
        assert!(extract_citation_ids("fn:0x fn:0xzz fn:0x12g").is_empty());
        assert!(extract_citation_ids("imp: ximp:puts").is_empty());
    }

    #[test]
    fn report_separates_valid_and_missing_canonically() {
        let known: BTreeSet<String> = ["fn:0x401000", "imp:puts", "str:0x402000", "glb:0x403000"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let report = build_citation_report(
            "`fn:0x401000` `fn:0x401000` fn:0xdead imp:puts str:0x402000 glb:0x403000`",
            &known,
        );
        assert_eq!(
            report.valid,
            vec![
                "fn:0x401000".to_string(),
                "glb:0x403000".to_string(),
                "imp:puts".to_string(),
                "str:0x402000".to_string(),
            ]
        );
        assert_eq!(report.missing, vec!["fn:0xdead".to_string()]);
        assert_eq!(
            report.counts,
            CitationCounts {
                valid: 4,
                missing: 1,
                total: 5
            }
        );
    }

    #[test]
    fn extracts_ids_around_non_ascii_utf8_without_panicking() {
        let input = concat!(
            "Distant ASCII prose cites fn:0x401000 before more text.\n",
            "Arrows →fn:0x5120— and dashes –imp:puts—.\n",
            "Smart quotes “str:0x10079” and accents äöüß fn:0x4010b0.\n",
            "CJK 「str:0x10079」 日本語glb:0x403000.\n",
            "4-byte emoji 🦀imp:puts and 🦀fn:0xdead—.\n",
            "Still reject xfn:0x999999 and fn:0x401000zz — imp:puts_hallucinated.\n"
        );
        let expected = vec![
            "fn:0x401000".to_string(),
            "fn:0x4010b0".to_string(),
            "fn:0x5120".to_string(),
            "fn:0xdead".to_string(),
            "glb:0x403000".to_string(),
            "imp:puts".to_string(),
            "imp:puts_hallucinated".to_string(),
            "str:0x10079".to_string(),
        ];
        assert_eq!(extract_citation_ids(input), expected);
        for _ in 0..3 {
            assert_eq!(extract_citation_ids(input), expected);
        }
    }

    #[test]
    fn non_ascii_report_is_deterministic_and_does_not_panic() {
        let known: BTreeSet<String> = ["fn:0x5120", "imp:puts", "str:0x10079"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let input = "→fn:0x5120— 🦀imp:puts 「str:0x10079」 äöüß 日本語 — imp:missing—";
        let first = build_citation_report(input, &known);
        let second = build_citation_report(input, &known);
        assert_eq!(first, second);
        assert_eq!(
            first.valid,
            vec![
                "fn:0x5120".to_string(),
                "imp:puts".to_string(),
                "str:0x10079".to_string(),
            ]
        );
        assert_eq!(first.missing, vec!["imp:missing".to_string()]);
        assert_eq!(
            first.counts,
            CitationCounts {
                valid: 3,
                missing: 1,
                total: 4
            }
        );
    }
}
