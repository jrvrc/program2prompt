use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::constants::{scan_standard_constants, ConstantMatch};
use crate::elf::{ElfImage, MAX_RECOVERED_STRING_BYTES};
use crate::util::sha256_hex;

pub mod fixture;
pub mod zword_cli;

/// zword 0.2.6 silently truncates long string literals at 256 bytes. Any
/// zword string at or above this threshold is treated as a recovery candidate.
pub const ZWORD_STRING_TRUNCATION_THRESHOLD: usize = 250;

pub use fixture::FixtureExtractor;
pub use zword_cli::ZwordCliExtractor;

pub const NORMALIZED_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FunctionRecord {
    pub id: String,
    pub name: String,
    pub address: Option<u64>,
    pub entry: bool,
    pub export: bool,
    pub library: bool,
    #[serde(default)]
    pub library_provenance: String,
    pub status: String,
    pub body: String,
    pub assumes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportRecord {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub category: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StringRecord {
    pub id: String,
    pub value: String,
    #[serde(default)]
    pub string_provenance: String,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GlobalRecord {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct EdgeRecord {
    #[serde(rename = "from")]
    pub from_id: String,
    #[serde(rename = "to")]
    pub to_id: String,
    pub kind: String,
}

/// Normalized extraction result independent of the concrete extractor.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Extraction {
    pub schema_version: u32,
    pub extractor: String,
    pub binary_sha256: String,
    pub binary_name: String,
    pub zword_version: String,
    pub sig_db_sha256: String,
    #[serde(default)]
    pub sig_db_provenance: String,
    pub functions: Vec<FunctionRecord>,
    pub imports: Vec<ImportRecord>,
    pub strings: Vec<StringRecord>,
    pub globals: Vec<GlobalRecord>,
    pub edges: Vec<EdgeRecord>,
    #[serde(default)]
    pub constant_matches: Vec<ConstantMatch>,
}

pub trait Extractor {
    fn kind(&self) -> &'static str;
    fn extract(&self, binary: &Path) -> Result<Extraction>;
}

#[derive(Debug, Deserialize)]
struct FixtureFile {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    zword_version: String,
    #[serde(default)]
    sig_db_sha256: String,
    #[serde(default)]
    sig_db_provenance: String,
    #[serde(default)]
    functions: Vec<FixtureFunction>,
    #[serde(default)]
    imports: Vec<FixtureImport>,
    #[serde(default)]
    strings: Vec<FixtureString>,
    #[serde(default)]
    globals: Vec<FixtureGlobal>,
    #[serde(default)]
    edges: Vec<FixtureEdge>,
    #[serde(default)]
    constant_matches: Vec<ConstantMatch>,
}

fn default_schema_version() -> u32 {
    NORMALIZED_SCHEMA_VERSION
}

fn default_status() -> String {
    "complete".to_string()
}

#[derive(Debug, Deserialize)]
struct FixtureFunction {
    id: String,
    name: String,
    #[serde(default)]
    address: Option<u64>,
    #[serde(default)]
    entry: bool,
    #[serde(default)]
    export: bool,
    #[serde(default)]
    library: bool,
    #[serde(default)]
    library_provenance: String,
    #[serde(default = "default_status")]
    status: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    assumes: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct FixtureImport {
    id: String,
    name: String,
    #[serde(default)]
    category: String,
}

#[derive(Debug, Deserialize)]
struct FixtureString {
    id: String,
    value: String,
    #[serde(default)]
    string_provenance: String,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    xrefs: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct FixtureGlobal {
    id: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct FixtureEdge {
    from: String,
    to: String,
    kind: String,
}

pub(crate) fn binary_identity(binary: &Path) -> Result<(String, String)> {
    let bytes = fs::read(binary)
        .with_context(|| format!("failed to read binary input {}", binary.display()))?;
    let sha256 = sha256_hex(&bytes);
    let name = binary
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("binary")
        .to_string();
    Ok((sha256, name))
}

pub(crate) fn validate_id(id: &str, expected_prefix: &str) -> Result<()> {
    if !id.starts_with(expected_prefix) {
        bail!("invalid node id '{id}': expected prefix '{expected_prefix}'");
    }
    let suffix = &id[expected_prefix.len()..];
    if suffix.is_empty() {
        bail!("invalid node id '{id}': empty suffix");
    }
    if id.chars().any(|c| {
        c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '`' | '\\')
    }) {
        bail!("invalid node id '{id}': contains forbidden characters");
    }
    Ok(())
}

pub(crate) fn validate_kind(kind: &str) -> Result<()> {
    if kind.is_empty()
        || kind
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
    {
        bail!("invalid edge kind '{kind}'");
    }
    Ok(())
}

/// Remove `// assumes:` marker lines from a body, preserving all other lines
/// (including newlines) exactly, and return the collected assumptions.
pub fn split_assumes(body: &str) -> (String, Vec<String>) {
    let mut kept = String::with_capacity(body.len());
    let mut assumes = Vec::new();
    for line in body.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if let Some(rest) = trimmed.trim_start().strip_prefix("// assumes:") {
            assumes.push(rest.trim().to_string());
        } else {
            kept.push_str(line);
        }
    }
    (kept, assumes)
}

pub const MAX_SIG_DB_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct ValidatedSigDb {
    pub path: std::path::PathBuf,
    pub sha256: String,
}

/// Validate a user-supplied signature set path (regular file, not a symlink,
/// bounded size) and return its SHA-256. We pass the file to pinned `zword
/// libsig-apply --set-file`; `program2prompt` does not parse the format itself.
pub fn validate_and_hash_sig_db(path: &Path) -> Result<ValidatedSigDb> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("failed to inspect --sig-db path {}", path.display()))?;
    if metadata.file_type().is_symlink() {
        bail!("--sig-db path {} must not be a symlink", path.display());
    }
    if !metadata.file_type().is_file() {
        bail!("--sig-db path {} must be a regular file", path.display());
    }
    if metadata.len() > MAX_SIG_DB_BYTES {
        bail!(
            "--sig-db file {} is too large ({} bytes; maximum is {} bytes)",
            path.display(),
            metadata.len(),
            MAX_SIG_DB_BYTES
        );
    }
    let bytes = fs::read(path)
        .with_context(|| format!("failed to read --sig-db file {}", path.display()))?;
    Ok(ValidatedSigDb {
        path: path.to_path_buf(),
        sha256: sha256_hex(&bytes),
    })
}

/// Apply provenance metadata and ensure fixture-supplied library flags are
/// classified as `inferred` (never confused with verified symbol-table names)
/// unless the fixture explicitly supplied provenance.
pub fn finalize_sig_db_metadata(
    extraction: &mut Extraction,
    supplied: Option<&ValidatedSigDb>,
    is_fixture: bool,
) {
    if let Some(sig_db) = supplied {
        if is_fixture || extraction.sig_db_sha256.is_empty() {
            extraction.sig_db_sha256 = sig_db.sha256.clone();
        }
        if is_fixture {
            extraction.sig_db_provenance = "inferred".to_string();
        } else if extraction.sig_db_provenance.is_empty() {
            extraction.sig_db_provenance = "libsig".to_string();
        }
    }
    if extraction.sig_db_provenance.is_empty() {
        extraction.sig_db_provenance = if extraction.sig_db_sha256.is_empty() {
            "none".to_string()
        } else {
            "inferred".to_string()
        };
    }
    for function in &mut extraction.functions {
        if function.library && function.library_provenance.is_empty() {
            function.library_provenance = if extraction.sig_db_sha256.is_empty() {
                "inferred".to_string()
            } else {
                extraction.sig_db_provenance.clone()
            };
        }
    }
}

fn string_address(id: &str) -> Option<u64> {
    id.strip_prefix("str:0x")
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
}

/// Recover long/truncated zword strings from the binary's mapped read-only
/// ELF64 bytes. If the binary cannot be mapped or the address is outside a
/// read-only segment, known-truncated zword strings stay marked `truncated`.
pub fn recover_strings_from_binary(extraction: &mut Extraction, binary: &Path) -> Result<()> {
    let needs_recovery = extraction
        .strings
        .iter()
        .any(|string| string.truncated || string.value.len() >= ZWORD_STRING_TRUNCATION_THRESHOLD);
    if !needs_recovery {
        for string in &mut extraction.strings {
            if string.string_provenance.is_empty() {
                string.string_provenance = if extraction.extractor == "zword-cli" {
                    "zword".to_string()
                } else {
                    "fixture".to_string()
                };
            }
        }
        return Ok(());
    }
    let bytes = fs::read(binary)
        .with_context(|| format!("failed to read binary input {}", binary.display()))?;
    let elf = ElfImage::parse(bytes).ok();
    let is_zword = extraction.extractor == "zword-cli";
    for string in &mut extraction.strings {
        if string.string_provenance.is_empty() {
            string.string_provenance = if is_zword {
                "zword".to_string()
            } else {
                "fixture".to_string()
            };
        }
        let candidate = string.truncated || string.value.len() >= ZWORD_STRING_TRUNCATION_THRESHOLD;
        if !candidate {
            continue;
        }
        let recovered = elf.as_ref().and_then(|image| {
            string_address(&string.id)
                .and_then(|addr| image.read_c_string(addr, MAX_RECOVERED_STRING_BYTES))
        });
        match recovered {
            Some((value, truncated)) => {
                string.value = value;
                string.string_provenance = "binary_bytes".to_string();
                string.truncated = truncated;
            }
            None => {
                if is_zword {
                    string.truncated = true;
                }
            }
        }
    }
    Ok(())
}

/// Scan mapped read-only ELF64 bytes for published-standard constants and store
/// deterministic matches on the extraction. Non-ELF/fixture inputs preserve any
/// fixture-supplied matches and never fail extraction.
pub fn scan_constants_from_binary(extraction: &mut Extraction, binary: &Path) -> Result<()> {
    let bytes = fs::read(binary)
        .with_context(|| format!("failed to read binary input {}", binary.display()))?;
    if let Ok(elf) = ElfImage::parse(bytes) {
        extraction.constant_matches = scan_standard_constants(&elf);
    }
    Ok(())
}

fn extract_libc_start_main_first_arg(body: &str) -> Option<String> {
    for raw_line in body.lines() {
        let line = raw_line.trim_start();
        if line.starts_with("//") {
            continue;
        }
        let Some(index) = line.find("__libc_start_main") else {
            continue;
        };
        if line[..index]
            .chars()
            .next_back()
            .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        {
            continue;
        }
        let after_name = &line[index + "__libc_start_main".len()..];
        let after_trim = after_name.trim_start();
        let Some(after_open) = after_trim.strip_prefix('(') else {
            continue;
        };
        let end = after_open.find([',', ')']).unwrap_or(after_open.len());
        let argument = after_open[..end].trim();
        if !argument.is_empty() {
            return Some(argument.to_string());
        }
    }
    None
}

fn resolve_entry_callback_target(
    argument: &str,
    by_address: &BTreeMap<u64, String>,
    by_name: &BTreeMap<String, Vec<String>>,
) -> Option<String> {
    if let Some(index) = argument.find("0x") {
        let digits: String = argument[index + 2..]
            .chars()
            .take_while(|ch| ch.is_ascii_hexdigit())
            .collect();
        if !digits.is_empty() {
            if let Ok(address) = u64::from_str_radix(&digits, 16) {
                if let Some(id) = by_address.get(&address) {
                    return Some(id.clone());
                }
            }
        }
    }
    let token = argument
        .split(|ch: char| ch.is_whitespace() || matches!(ch, ',' | ')' | '/' | '('))
        .next()
        .unwrap_or("")
        .trim();
    if let Some(hex) = token.strip_prefix("sub_") {
        return u64::from_str_radix(hex, 16)
            .ok()
            .and_then(|address| by_address.get(&address).cloned());
    }
    let ids = by_name.get(token)?;
    if ids.len() == 1 {
        Some(ids[0].clone())
    } else {
        None
    }
}

/// Infer a distinct `entry_callback` edge when an entrypoint passes a resolved
/// function reference as the first argument to `__libc_start_main(...)`.
/// This is based on observed zword 0.2.6 output for glibc CRT entrypoints.
pub(crate) fn infer_entry_callback_edges<'a>(
    functions: impl IntoIterator<Item = &'a FunctionRecord>,
) -> BTreeSet<EdgeRecord> {
    let records: Vec<&FunctionRecord> = functions.into_iter().collect();
    let mut by_address = BTreeMap::new();
    let mut by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for record in &records {
        if let Some(address) = record.address {
            by_address.insert(address, record.id.clone());
        }
        by_name
            .entry(record.name.clone())
            .or_default()
            .push(record.id.clone());
    }
    let mut edges = BTreeSet::new();
    for record in &records {
        if !record.entry {
            continue;
        }
        let Some(argument) = extract_libc_start_main_first_arg(&record.body) else {
            continue;
        };
        let Some(target) = resolve_entry_callback_target(&argument, &by_address, &by_name) else {
            continue;
        };
        if target != record.id {
            edges.insert(EdgeRecord {
                from_id: record.id.clone(),
                to_id: target,
                kind: "entry_callback".to_string(),
            });
        }
    }
    edges
}

fn parse_fixture_json(json: &str, binary: &Path, extractor_kind: &str) -> Result<Extraction> {
    let fixture: FixtureFile =
        serde_json::from_str(json).context("failed to parse normalized zword JSON")?;
    if fixture.schema_version != NORMALIZED_SCHEMA_VERSION {
        bail!(
            "unsupported normalized schema_version {} (expected {})",
            fixture.schema_version,
            NORMALIZED_SCHEMA_VERSION
        );
    }
    if fixture.zword_version.trim().is_empty() {
        bail!("normalized JSON must include a non-empty zword_version");
    }

    let (binary_sha256, binary_name) = binary_identity(binary)?;
    let mut known_ids: BTreeMap<String, String> = BTreeMap::new();

    let mut functions = Vec::with_capacity(fixture.functions.len());
    for func in fixture.functions {
        validate_id(&func.id, "fn:")?;
        if let Some(prev) = known_ids.insert(func.id.clone(), "function".to_string()) {
            bail!("duplicate node id '{}' (was {prev})", func.id);
        }
        let status = {
            let lowered = func.status.trim().to_ascii_lowercase();
            if lowered.is_empty() {
                "complete".to_string()
            } else {
                lowered
            }
        };
        let (body_without_assumes, body_assumes) = split_assumes(&func.body);
        let mut assumes = body_assumes;
        for extra in func.assumes {
            if !assumes.contains(&extra) {
                assumes.push(extra);
            }
        }
        functions.push(FunctionRecord {
            id: func.id,
            name: func.name,
            address: func.address,
            entry: func.entry,
            export: func.export,
            library: func.library,
            library_provenance: func.library_provenance,
            status,
            body: body_without_assumes,
            assumes,
        });
    }

    let mut imports = Vec::with_capacity(fixture.imports.len());
    for import in fixture.imports {
        validate_id(&import.id, "imp:")?;
        if let Some(prev) = known_ids.insert(import.id.clone(), "import".to_string()) {
            bail!("duplicate node id '{}' (was {prev})", import.id);
        }
        imports.push(ImportRecord {
            id: import.id,
            name: import.name,
            category: import.category,
        });
    }

    let mut strings = Vec::with_capacity(fixture.strings.len());
    let mut derived_edges = Vec::new();
    for string in fixture.strings {
        validate_id(&string.id, "str:")?;
        if let Some(prev) = known_ids.insert(string.id.clone(), "string".to_string()) {
            bail!("duplicate node id '{}' (was {prev})", string.id);
        }
        for xref in string.xrefs {
            derived_edges.push(EdgeRecord {
                from_id: xref,
                to_id: string.id.clone(),
                kind: "string".to_string(),
            });
        }
        strings.push(StringRecord {
            id: string.id,
            value: string.value,
            string_provenance: if string.string_provenance.is_empty() {
                "fixture".to_string()
            } else {
                string.string_provenance
            },
            truncated: string.truncated,
        });
    }

    let mut globals = Vec::with_capacity(fixture.globals.len());
    for global in fixture.globals {
        validate_id(&global.id, "glb:")?;
        if let Some(prev) = known_ids.insert(global.id.clone(), "global".to_string()) {
            bail!("duplicate node id '{}' (was {prev})", global.id);
        }
        globals.push(GlobalRecord {
            id: global.id,
            name: global.name,
        });
    }

    let mut edge_set = BTreeSet::new();
    let fixture_edges = fixture
        .edges
        .into_iter()
        .map(|edge| EdgeRecord {
            from_id: edge.from,
            to_id: edge.to,
            kind: edge.kind,
        })
        .chain(derived_edges);
    for edge in fixture_edges {
        validate_kind(&edge.kind)?;
        if !known_ids.contains_key(&edge.from_id) {
            bail!("edge references unknown source node '{}'", edge.from_id);
        }
        if !known_ids.contains_key(&edge.to_id) {
            bail!("edge references unknown target node '{}'", edge.to_id);
        }
        edge_set.insert(edge);
    }

    functions.sort_by(|a, b| a.id.cmp(&b.id));
    imports.sort_by(|a, b| a.id.cmp(&b.id));
    strings.sort_by(|a, b| a.id.cmp(&b.id));
    globals.sort_by(|a, b| a.id.cmp(&b.id));

    for edge in infer_entry_callback_edges(functions.iter()) {
        if known_ids.contains_key(&edge.from_id) && known_ids.contains_key(&edge.to_id) {
            edge_set.insert(edge);
        }
    }

    Ok(Extraction {
        schema_version: NORMALIZED_SCHEMA_VERSION,
        extractor: extractor_kind.to_string(),
        binary_sha256,
        binary_name,
        zword_version: fixture.zword_version,
        sig_db_sha256: fixture.sig_db_sha256,
        sig_db_provenance: fixture.sig_db_provenance,
        functions,
        imports,
        strings,
        globals,
        edges: edge_set.into_iter().collect(),
        constant_matches: fixture.constant_matches,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_callback_fixture_from_recorded_zword_output() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/zword-0.2.6/entry-libc-start-main.json"
        ))
        .unwrap();
        let body = fixture["pseudocode"].as_str().unwrap().to_string();
        let source_address = u64::from_str_radix(
            fixture["source_address"]
                .as_str()
                .unwrap()
                .trim_start_matches("0x"),
            16,
        )
        .unwrap();
        let target_address = u64::from_str_radix(
            fixture["target_address"]
                .as_str()
                .unwrap()
                .trim_start_matches("0x"),
            16,
        )
        .unwrap();
        let records = vec![
            FunctionRecord {
                id: format!("fn:0x{source_address:x}"),
                name: format!("sub_{source_address:x}"),
                address: Some(source_address),
                entry: true,
                export: false,
                library: false,
                library_provenance: String::new(),
                status: "partial".to_string(),
                body,
                assumes: Vec::new(),
            },
            FunctionRecord {
                id: format!("fn:0x{target_address:x}"),
                name: format!("sub_{target_address:x}"),
                address: Some(target_address),
                entry: false,
                export: false,
                library: false,
                library_provenance: String::new(),
                status: "partial".to_string(),
                body: String::new(),
                assumes: Vec::new(),
            },
        ];
        let edges = infer_entry_callback_edges(records.iter());
        assert_eq!(edges.len(), 1);
        let edge = edges.into_iter().next().unwrap();
        assert_eq!(edge.from_id, format!("fn:0x{source_address:x}"));
        assert_eq!(edge.to_id, format!("fn:0x{target_address:x}"));
        assert_eq!(edge.kind, "entry_callback");
    }

    #[test]
    fn entry_callback_handles_named_target_and_rejects_unknown() {
        let entry = FunctionRecord {
            id: "fn:0x1000".to_string(),
            name: "_start".to_string(),
            address: Some(0x1000),
            entry: true,
            export: false,
            library: false,
            library_provenance: String::new(),
            status: "complete".to_string(),
            body: "void _start() {\n    __libc_start_main(main /* 0x1100 */, 0, 0);\n}\n"
                .to_string(),
            assumes: Vec::new(),
        };
        let main = FunctionRecord {
            id: "fn:0x1100".to_string(),
            name: "main".to_string(),
            address: Some(0x1100),
            entry: false,
            export: true,
            library: false,
            library_provenance: String::new(),
            status: "complete".to_string(),
            body: String::new(),
            assumes: Vec::new(),
        };
        let edges = infer_entry_callback_edges(vec![&entry, &main].into_iter());
        assert_eq!(edges.len(), 1);
        let edge = edges.into_iter().next().unwrap();
        assert_eq!(edge.to_id, "fn:0x1100");

        let unknown = FunctionRecord {
            body: "void _start() { __libc_start_main(sub_9999, 0, 0); }".to_string(),
            ..entry
        };
        assert!(infer_entry_callback_edges(vec![&unknown, &main].into_iter()).is_empty());
    }

    #[test]
    fn sig_db_path_validation_rejects_invalid_inputs_and_hashes_regular_files() {
        let temp = tempfile::tempdir().unwrap();
        let valid = temp.path().join("synthetic.libsig");
        fs::write(&valid, "synthetic self-owned signature set\n").unwrap();
        let validated = validate_and_hash_sig_db(&valid).unwrap();
        assert_eq!(
            validated.sha256,
            sha256_hex(b"synthetic self-owned signature set\n")
        );
        assert_eq!(validated.path, valid);

        let missing = temp.path().join("missing.libsig");
        assert!(validate_and_hash_sig_db(&missing).is_err());
        let dir_err = validate_and_hash_sig_db(temp.path()).unwrap_err();
        assert!(dir_err.to_string().contains("must be a regular file"));

        #[cfg(unix)]
        {
            let symlink = temp.path().join("link.libsig");
            std::os::unix::fs::symlink(&valid, &symlink).unwrap();
            let err = validate_and_hash_sig_db(&symlink).unwrap_err();
            assert!(err.to_string().contains("must not be a symlink"));
        }

        let oversize = temp.path().join("oversize.libsig");
        let file = fs::File::create(&oversize).unwrap();
        file.set_len(MAX_SIG_DB_BYTES + 1).unwrap();
        let err = validate_and_hash_sig_db(&oversize).unwrap_err();
        assert!(err.to_string().contains("too large"));
    }

    #[test]
    fn sig_db_fixture_provenance_is_inferred_and_never_verified() {
        let temp = tempfile::tempdir().unwrap();
        let sig_path = temp.path().join("fixture.libsig");
        fs::write(&sig_path, "self-owned fixture").unwrap();
        let sig_db = validate_and_hash_sig_db(&sig_path).unwrap();
        let mut extraction = Extraction {
            schema_version: NORMALIZED_SCHEMA_VERSION,
            extractor: "fixture".to_string(),
            binary_sha256: "abc".to_string(),
            binary_name: "sample".to_string(),
            zword_version: "0.2.6".to_string(),
            sig_db_sha256: String::new(),
            sig_db_provenance: String::new(),
            functions: vec![FunctionRecord {
                id: "fn:0x1000".to_string(),
                name: "library_fn".to_string(),
                address: Some(0x1000),
                entry: false,
                export: false,
                library: true,
                library_provenance: String::new(),
                status: "complete".to_string(),
                body: String::new(),
                assumes: Vec::new(),
            }],
            imports: Vec::new(),
            strings: Vec::new(),
            globals: Vec::new(),
            edges: Vec::new(),
            constant_matches: Vec::new(),
        };
        finalize_sig_db_metadata(&mut extraction, Some(&sig_db), true);
        assert_eq!(extraction.sig_db_sha256, sig_db.sha256);
        assert_eq!(extraction.sig_db_provenance, "inferred");
        assert_eq!(extraction.functions[0].library_provenance, "inferred");

        let mut without_sig_db = extraction.clone();
        without_sig_db.sig_db_sha256 = "deadbeef".to_string();
        without_sig_db.sig_db_provenance = String::new();
        without_sig_db.functions[0].library_provenance = String::new();
        finalize_sig_db_metadata(&mut without_sig_db, None, true);
        assert_eq!(without_sig_db.sig_db_provenance, "inferred");
        assert_eq!(without_sig_db.functions[0].library_provenance, "inferred");
    }
}
