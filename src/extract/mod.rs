use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::util::sha256_hex;

pub mod fixture;
pub mod zword_cli;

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
    pub functions: Vec<FunctionRecord>,
    pub imports: Vec<ImportRecord>,
    pub strings: Vec<StringRecord>,
    pub globals: Vec<GlobalRecord>,
    pub edges: Vec<EdgeRecord>,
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
    functions: Vec<FixtureFunction>,
    #[serde(default)]
    imports: Vec<FixtureImport>,
    #[serde(default)]
    strings: Vec<FixtureString>,
    #[serde(default)]
    globals: Vec<FixtureGlobal>,
    #[serde(default)]
    edges: Vec<FixtureEdge>,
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

    Ok(Extraction {
        schema_version: NORMALIZED_SCHEMA_VERSION,
        extractor: extractor_kind.to_string(),
        binary_sha256,
        binary_name,
        zword_version: fixture.zword_version,
        sig_db_sha256: fixture.sig_db_sha256,
        functions,
        imports,
        strings,
        globals,
        edges: edge_set.into_iter().collect(),
    })
}
