// Published-standard constant indicators (self-owned pattern table; no
// third-party rule packs or implementation code copied). Sources:
// - IEEE 802.3 Ethernet CRC-32 (reflected 0xEDB88320 / normal 0x04C11DB7);
//   table prefixes derived with the standard 8-bit table recurrence.
// - RFC 3720 / RFC 3385 CRC-32C Castagnoli polynomial.
// - FIPS 180-4 SHA-256 initial hash values and round constants.
// - RFC 1321 MD5 initial state.
// - FIPS 197 AES forward S-box prefix.
// - RFC 8439 ChaCha20 sigma constant.
// Matches are heuristic constant indicators only; they do not prove full
// parameters or runtime usage.

use serde::{Deserialize, Serialize};

use crate::elf::ElfImage;

/// A deterministic raw-byte match for a published-standard constant.
///
/// Matches are heuristic constant indicators only: seeing a constant's bytes
/// in a mapped read-only segment does not prove full parameters or runtime
/// usage.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConstantMatch {
    pub kind: String,
    pub algorithm: String,
    pub label: String,
    pub constant: String,
    pub byte_order: String,
    pub offset: u64,
    pub virtual_address: u64,
    pub section: String,
    pub provenance: String,
    pub heuristic: bool,
}

struct Pattern {
    algorithm: &'static str,
    label: String,
    constant: String,
    byte_order: &'static str,
    bytes: Vec<u8>,
}

fn u32_patterns(
    patterns: &mut Vec<Pattern>,
    algorithm: &'static str,
    name: &str,
    value: u32,
    include_be: bool,
) {
    patterns.push(Pattern {
        algorithm,
        label: name.to_string(),
        constant: format!("0x{value:08x}"),
        byte_order: "le",
        bytes: value.to_le_bytes().to_vec(),
    });
    if include_be {
        patterns.push(Pattern {
            algorithm,
            label: name.to_string(),
            constant: format!("0x{value:08x}"),
            byte_order: "be",
            bytes: value.to_be_bytes().to_vec(),
        });
    }
}

fn raw_pattern(
    patterns: &mut Vec<Pattern>,
    algorithm: &'static str,
    label: &str,
    constant: &str,
    byte_order: &'static str,
    bytes: &[u8],
) {
    patterns.push(Pattern {
        algorithm,
        label: label.to_string(),
        constant: constant.to_string(),
        byte_order,
        bytes: bytes.to_vec(),
    });
}

/// Published-standard constant patterns (self-owned table assembled from the
/// standards text, with no third-party rule packs).
fn standard_patterns() -> Vec<Pattern> {
    let mut patterns = Vec::new();

    // IEEE 802.3 CRC-32 (zlib crc32) polynomial and table-prefix bytes.
    // Labels are deliberately neutral about CRC parameterization: the matched
    // constant alone does not prove bit order/reflection, init, or xorout.
    const CRC32_CAVEAT: &str =
        "bit-order/reflection (refin/refout), init, and xorout are NOT proven by this match alone";
    let crc32_poly_label =
        format!("CRC-32 polynomial constant indicator (IEEE 802.3; {CRC32_CAVEAT})");
    let crc32_table_label = format!(
        "CRC-32 table-prefix constant indicator (IEEE 802.3, 4 entries, LE; {CRC32_CAVEAT})"
    );
    u32_patterns(
        &mut patterns,
        "crc32_ieee_802_3",
        &crc32_poly_label,
        0xEDB8_8320,
        true,
    );
    u32_patterns(
        &mut patterns,
        "crc32_ieee_802_3",
        &crc32_poly_label,
        0x04C1_1DB7,
        true,
    );
    raw_pattern(
        &mut patterns,
        "crc32_ieee_802_3",
        &crc32_table_label,
        "table-prefix-reflected-4",
        "le",
        &[
            0x00, 0x00, 0x00, 0x00, 0x96, 0x30, 0x07, 0x77, 0x2c, 0x61, 0x0e, 0xee, 0xba, 0x51,
            0x09, 0x99,
        ],
    );
    raw_pattern(
        &mut patterns,
        "crc32_ieee_802_3",
        &crc32_table_label,
        "table-prefix-normal-4",
        "le",
        &[
            0x00, 0x00, 0x00, 0x00, 0xb7, 0x1d, 0xc1, 0x04, 0x6e, 0x3b, 0x82, 0x09, 0xd9, 0x26,
            0x43, 0x0d,
        ],
    );

    // Castagnoli CRC-32C.
    let crc32c_label =
        format!("CRC-32C polynomial constant indicator (Castagnoli; {CRC32_CAVEAT})");
    u32_patterns(
        &mut patterns,
        "crc32c_castagnoli",
        &crc32c_label,
        0x82F6_3B78,
        true,
    );
    u32_patterns(
        &mut patterns,
        "crc32c_castagnoli",
        &crc32c_label,
        0x1EDC_6F41,
        true,
    );

    // FIPS 180-4 SHA-256 initial hash values H0..H7.
    const SHA256_H: [u32; 8] = [
        0x6A09_E667,
        0xBB67_AE85,
        0x3C6E_F372,
        0xA54F_F53A,
        0x510E_527F,
        0x9B05_688C,
        0x1F83_D9AB,
        0x5BE0_CD19,
    ];
    for (index, value) in SHA256_H.iter().enumerate() {
        u32_patterns(
            &mut patterns,
            "sha256",
            &format!("SHA-256 constant indicator (FIPS 180-4 initial hash value H{index})"),
            *value,
            true,
        );
    }
    // FIPS 180-4 SHA-256 round-constant prefix K[0..4].
    const SHA256_K: [u32; 4] = [0x428A_2F98, 0x7137_4491, 0xB5C0_FBCF, 0xE9B5_DBA5];
    for (index, value) in SHA256_K.iter().enumerate() {
        u32_patterns(
            &mut patterns,
            "sha256",
            &format!("SHA-256 constant indicator (FIPS 180-4 round constant K[{index}])"),
            *value,
            true,
        );
    }

    // RFC 1321 MD5 initial state A..D.
    const MD5_STATE: [u32; 4] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476];
    for (index, value) in MD5_STATE.iter().enumerate() {
        let name = ['A', 'B', 'C', 'D'][index];
        u32_patterns(
            &mut patterns,
            "md5",
            &format!("MD5 constant indicator (RFC 1321 initial state {name})"),
            *value,
            true,
        );
    }

    // FIPS 197 AES S-box prefix (first 16 bytes).
    raw_pattern(
        &mut patterns,
        "aes_sbox",
        "AES S-box constant indicator (FIPS 197 forward S-box prefix, first 16 bytes)",
        "637c777bf26b6fc53001672bfed7ab76",
        "prefix",
        &[
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
            0xab, 0x76,
        ],
    );

    // RFC 8439 ChaCha20 sigma constant.
    raw_pattern(
        &mut patterns,
        "chacha20",
        "ChaCha20 constant indicator (RFC 8439 sigma constant)",
        "expand 32-byte k",
        "bytes",
        b"expand 32-byte k",
    );

    patterns
}

fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return Vec::new();
    }
    let mut matches = Vec::new();
    let first = needle[0];
    let limit = haystack.len() - needle.len();
    for offset in 0..=limit {
        if haystack[offset] == first && &haystack[offset..offset + needle.len()] == needle {
            matches.push(offset);
        }
    }
    matches
}

/// Scan mapped read-only bytes for published-standard constants. Results are
/// sorted by `(algorithm, offset, constant, byte_order)` and deduplicated.
pub fn scan_standard_constants(elf: &ElfImage) -> Vec<ConstantMatch> {
    let patterns = standard_patterns();
    let mut matches = Vec::new();
    for segment in elf.read_only_ranges() {
        let Ok(start) = usize::try_from(segment.offset) else {
            continue;
        };
        let Ok(size) = usize::try_from(segment.filesz) else {
            continue;
        };
        let Some(end) = start.checked_add(size) else {
            continue;
        };
        let Some(slice) = elf.bytes().get(start..end) else {
            continue;
        };
        for pattern in &patterns {
            for position in find_all(slice, &pattern.bytes) {
                let file_offset = segment.offset.saturating_add(position as u64);
                let virtual_address = segment.vaddr.saturating_add(position as u64);
                matches.push(ConstantMatch {
                    kind: "constant_match".to_string(),
                    algorithm: pattern.algorithm.to_string(),
                    label: pattern.label.clone(),
                    constant: pattern.constant.clone(),
                    byte_order: pattern.byte_order.to_string(),
                    offset: file_offset,
                    virtual_address,
                    section: elf
                        .section_for_offset(file_offset)
                        .unwrap_or("")
                        .to_string(),
                    provenance: "binary_bytes_pattern".to_string(),
                    heuristic: true,
                });
            }
        }
    }
    matches.sort_by(|a, b| {
        (
            a.algorithm.as_str(),
            a.offset,
            a.constant.as_str(),
            a.byte_order.as_str(),
            a.label.as_str(),
        )
            .cmp(&(
                b.algorithm.as_str(),
                b.offset,
                b.constant.as_str(),
                b.byte_order.as_str(),
                b.label.as_str(),
            ))
    });
    matches.dedup_by(|a, b| {
        a.algorithm == b.algorithm
            && a.offset == b.offset
            && a.constant == b.constant
            && a.byte_order == b.byte_order
            && a.virtual_address == b.virtual_address
            && a.section == b.section
    });
    matches
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::test_support::minimal_elf64;

    #[test]
    fn detects_crc32_reflected_bytes_and_provenance() {
        let mut ro = b"prefix\0".to_vec();
        let value_offset = ro.len();
        ro.extend_from_slice(&0xEDB8_8320u32.to_le_bytes());
        ro.push(0);
        let elf = ElfImage::parse(minimal_elf64(&[(0x400000, 4, &ro)])).unwrap();
        let matches = scan_standard_constants(&elf);
        assert_eq!(matches.len(), 1);
        let hit = &matches[0];
        assert_eq!(hit.kind, "constant_match");
        assert_eq!(hit.algorithm, "crc32_ieee_802_3");
        assert_eq!(hit.constant, "0xedb88320");
        assert_eq!(hit.byte_order, "le");
        assert_eq!(hit.offset, 0x400 + value_offset as u64);
        assert_eq!(hit.virtual_address, 0x400000 + value_offset as u64);
        assert_eq!(hit.provenance, "binary_bytes_pattern");
        assert!(hit.heuristic);
    }

    #[test]
    fn detects_crc32_normal_polynomial_and_table_prefix() {
        let table = [0x0000_0000u32, 0x04C1_1DB7, 0x0982_3B6E, 0x0D43_26D9];
        let mut ro = Vec::new();
        for entry in table {
            ro.extend_from_slice(&entry.to_le_bytes());
        }
        let elf = ElfImage::parse(minimal_elf64(&[(0x400000, 4, &ro)])).unwrap();
        let matches = scan_standard_constants(&elf);
        assert!(matches.iter().any(|hit| hit.algorithm == "crc32_ieee_802_3"
            && hit.constant == "0x04c11db7"
            && hit.byte_order == "le"));
        assert!(matches
            .iter()
            .any(|hit| hit.algorithm == "crc32_ieee_802_3"
                && hit.constant == "table-prefix-normal-4"));
    }

    #[test]
    fn detects_published_standard_algorithm_families() {
        let mut ro = Vec::new();
        ro.extend_from_slice(&0x6A09_E667u32.to_le_bytes()); // SHA-256 H0
        ro.extend_from_slice(&0x6745_2301u32.to_le_bytes()); // MD5 A
        ro.extend_from_slice(&[
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
            0xab, 0x76,
        ]);
        ro.extend_from_slice(b"expand 32-byte k");
        ro.extend_from_slice(&0x82F6_3B78u32.to_be_bytes()); // CRC32C BE
        let elf = ElfImage::parse(minimal_elf64(&[(0x400000, 4, &ro)])).unwrap();
        let algorithms: std::collections::BTreeSet<String> = scan_standard_constants(&elf)
            .into_iter()
            .map(|hit| hit.algorithm)
            .collect();
        for expected in ["sha256", "md5", "aes_sbox", "chacha20", "crc32c_castagnoli"] {
            assert!(algorithms.contains(expected), "missing {expected}");
        }
    }

    #[test]
    fn constant_labels_are_neutral_and_factual() {
        let patterns = standard_patterns();
        let caveat = "bit-order/reflection (refin/refout), init, and xorout are NOT proven by this match alone";
        for pattern in &patterns {
            assert!(
                pattern.label.contains("constant indicator"),
                "label is not marked as a constant indicator: {}",
                pattern.label
            );
            for forbidden in ["reflected", "normal", "MSB-first", "LSB-first", "proved"] {
                assert!(
                    !pattern.label.contains(forbidden),
                    "label nudges parameterization with `{forbidden}`: {}",
                    pattern.label
                );
            }
            if pattern.algorithm.starts_with("crc32") {
                assert!(
                    pattern.label.contains(caveat),
                    "CRC label lacks parameter caveat: {}",
                    pattern.label
                );
            } else {
                assert!(
                    !pattern.label.contains(caveat),
                    "non-CRC label unexpectedly has CRC caveat: {}",
                    pattern.label
                );
            }
        }
        for expected in [
            "crc32_ieee_802_3",
            "crc32c_castagnoli",
            "sha256",
            "md5",
            "aes_sbox",
            "chacha20",
        ] {
            assert!(
                patterns.iter().any(|p| p.algorithm == expected),
                "missing algorithm pattern {expected}"
            );
        }
    }

    #[test]
    fn minimal_binary_without_standard_constants_has_no_matches() {
        let ro = b"hello world\0";
        let elf = ElfImage::parse(minimal_elf64(&[(0x400000, 4, ro)])).unwrap();
        assert!(scan_standard_constants(&elf).is_empty());
    }
}
