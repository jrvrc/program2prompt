use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};

use crate::extract::{EdgeRecord, Extraction};
use crate::graph::Graph;

pub const DB_SCHEMA_VERSION: &str = "3";

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT '',
    address INTEGER,
    is_entry INTEGER NOT NULL DEFAULT 0,
    is_export INTEGER NOT NULL DEFAULT 0,
    is_import INTEGER NOT NULL DEFAULT 0,
    is_library INTEGER NOT NULL DEFAULT 0,
    library_provenance TEXT NOT NULL DEFAULT '',
    noise TEXT NOT NULL DEFAULT 'app',
    relevance INTEGER NOT NULL DEFAULT 0,
    token_count INTEGER NOT NULL DEFAULT 0,
    scc_id TEXT,
    topo_order INTEGER,
    distance INTEGER,
    status TEXT NOT NULL DEFAULT 'complete',
    untrusted INTEGER NOT NULL DEFAULT 1,
    string_provenance TEXT NOT NULL DEFAULT '',
    truncated INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS edges (
    from_id TEXT NOT NULL,
    to_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    PRIMARY KEY (from_id, to_id, kind)
);

CREATE TABLE IF NOT EXISTS bodies (
    node_id TEXT PRIMARY KEY NOT NULL,
    text TEXT NOT NULL,
    status TEXT NOT NULL,
    assumes_json TEXT NOT NULL,
    untrusted INTEGER NOT NULL DEFAULT 1
);
"#;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeRow {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub category: String,
    pub address: Option<u64>,
    pub is_entry: bool,
    pub is_export: bool,
    pub is_import: bool,
    pub is_library: bool,
    pub library_provenance: String,
    pub noise: String,
    pub relevance: i64,
    pub token_count: usize,
    pub scc_id: Option<String>,
    pub topo_order: Option<u32>,
    pub distance: Option<u32>,
    pub status: String,
    pub untrusted: bool,
    pub string_provenance: String,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgeRow {
    pub from_id: String,
    pub to_id: String,
    pub kind: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BodyRecord {
    pub text: String,
    pub status: String,
    pub assumes: Vec<String>,
    pub untrusted: bool,
}

pub fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(SCHEMA_SQL)
        .context("failed to initialize SQLite schema")?;
    Ok(())
}

fn bool_to_int(value: bool) -> i64 {
    i64::from(value)
}

pub fn write_extraction(conn: &mut Connection, extraction: &Extraction) -> Result<()> {
    init_schema(conn)?;
    let tx = conn.transaction().context("failed to start transaction")?;
    tx.execute("DELETE FROM bodies", [])?;
    tx.execute("DELETE FROM edges", [])?;
    tx.execute("DELETE FROM nodes", [])?;
    tx.execute("DELETE FROM meta", [])?;

    let mut nodes: Vec<NodeRow> = Vec::new();
    for func in &extraction.functions {
        nodes.push(NodeRow {
            id: func.id.clone(),
            kind: "function".to_string(),
            name: func.name.clone(),
            category: String::new(),
            address: func.address,
            is_entry: func.entry,
            is_export: func.export,
            is_import: false,
            is_library: func.library,
            library_provenance: func.library_provenance.clone(),
            noise: "app".to_string(),
            relevance: 0,
            token_count: 0,
            scc_id: None,
            topo_order: None,
            distance: None,
            status: func.status.clone(),
            untrusted: true,
            string_provenance: String::new(),
            truncated: false,
        });
    }
    for import in &extraction.imports {
        nodes.push(NodeRow {
            id: import.id.clone(),
            kind: "import".to_string(),
            name: import.name.clone(),
            category: import.category.clone(),
            address: None,
            is_entry: false,
            is_export: false,
            is_import: true,
            is_library: false,
            library_provenance: String::new(),
            noise: "data".to_string(),
            relevance: 0,
            token_count: 0,
            scc_id: None,
            topo_order: None,
            distance: None,
            status: "complete".to_string(),
            untrusted: true,
            string_provenance: String::new(),
            truncated: false,
        });
    }
    for string in &extraction.strings {
        nodes.push(NodeRow {
            id: string.id.clone(),
            kind: "string".to_string(),
            name: string.value.clone(),
            category: String::new(),
            address: None,
            is_entry: false,
            is_export: false,
            is_import: false,
            is_library: false,
            library_provenance: String::new(),
            noise: "data".to_string(),
            relevance: 0,
            token_count: 0,
            scc_id: None,
            topo_order: None,
            distance: None,
            status: "complete".to_string(),
            untrusted: true,
            string_provenance: string.string_provenance.clone(),
            truncated: string.truncated,
        });
    }
    for global in &extraction.globals {
        nodes.push(NodeRow {
            id: global.id.clone(),
            kind: "global".to_string(),
            name: global.name.clone(),
            category: String::new(),
            address: None,
            is_entry: false,
            is_export: false,
            is_import: false,
            is_library: false,
            library_provenance: String::new(),
            noise: "data".to_string(),
            relevance: 0,
            token_count: 0,
            scc_id: None,
            topo_order: None,
            distance: None,
            status: "complete".to_string(),
            untrusted: true,
            string_provenance: String::new(),
            truncated: false,
        });
    }
    nodes.sort_by(|a, b| a.id.cmp(&b.id));

    {
        let mut stmt = tx.prepare(
            "INSERT INTO nodes (id, kind, name, category, address, is_entry, is_export, \
             is_import, is_library, library_provenance, noise, relevance, token_count, scc_id, \
             topo_order, distance, status, untrusted, string_provenance, truncated) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
        )?;
        for node in &nodes {
            stmt.execute(params![
                node.id,
                node.kind,
                node.name,
                node.category,
                node.address.map(|a| a as i64),
                bool_to_int(node.is_entry),
                bool_to_int(node.is_export),
                bool_to_int(node.is_import),
                bool_to_int(node.is_library),
                node.library_provenance,
                node.noise,
                node.relevance,
                node.token_count as i64,
                node.scc_id,
                node.topo_order.map(i64::from),
                node.distance.map(i64::from),
                node.status,
                bool_to_int(node.untrusted),
                node.string_provenance,
                bool_to_int(node.truncated),
            ])?;
        }
    }

    {
        let mut stmt = tx.prepare(
            "INSERT INTO bodies (node_id, text, status, assumes_json, untrusted) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        let mut functions = extraction.functions.clone();
        functions.sort_by(|a, b| a.id.cmp(&b.id));
        for func in &functions {
            let assumes_json = serde_json::to_string(&func.assumes)?;
            stmt.execute(params![
                func.id,
                func.body,
                func.status,
                assumes_json,
                bool_to_int(true),
            ])?;
        }
    }

    let edge_set: BTreeSet<EdgeRecord> = extraction.edges.iter().cloned().collect();
    {
        let mut stmt =
            tx.prepare("INSERT INTO edges (from_id, to_id, kind) VALUES (?1, ?2, ?3)")?;
        for edge in &edge_set {
            stmt.execute(params![edge.from_id, edge.to_id, edge.kind])?;
        }
    }

    let meta = BTreeMap::from([
        ("schema_version", DB_SCHEMA_VERSION.to_string()),
        ("extractor", extraction.extractor.clone()),
        ("binary_sha256", extraction.binary_sha256.clone()),
        ("binary_name", extraction.binary_name.clone()),
        ("zword_version", extraction.zword_version.clone()),
        ("sig_db_sha256", extraction.sig_db_sha256.clone()),
        ("sig_db_provenance", extraction.sig_db_provenance.clone()),
        (
            "constant_matches_json",
            serde_json::to_string(&extraction.constant_matches)
                .context("failed to serialize constant matches")?,
        ),
    ]);
    {
        let mut stmt = tx.prepare("INSERT INTO meta (key, value) VALUES (?1, ?2)")?;
        for (key, value) in &meta {
            stmt.execute(params![key, value])?;
        }
    }

    tx.commit().context("failed to commit extraction")?;
    Ok(())
}

pub fn load_meta(conn: &Connection) -> Result<BTreeMap<String, String>> {
    let mut stmt = conn.prepare("SELECT key, value FROM meta ORDER BY key")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut meta = BTreeMap::new();
    for row in rows {
        let (key, value) = row?;
        meta.insert(key, value);
    }
    Ok(meta)
}

pub fn load_node_ids(conn: &Connection) -> Result<BTreeSet<String>> {
    let mut stmt = conn.prepare("SELECT id FROM nodes ORDER BY id")?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut ids = BTreeSet::new();
    for row in rows {
        ids.insert(row?);
    }
    Ok(ids)
}

pub fn load_nodes(conn: &Connection) -> Result<Vec<NodeRow>> {
    let mut stmt = conn.prepare(
        "SELECT id, kind, name, category, address, is_entry, is_export, is_import, \
         is_library, library_provenance, noise, relevance, token_count, scc_id, topo_order, \
         distance, status, untrusted, string_provenance, truncated FROM nodes ORDER BY id",
    )?;
    let rows = stmt.query_map([], |row| {
        let address: Option<i64> = row.get(4)?;
        let topo_order: Option<i64> = row.get(14)?;
        let distance: Option<i64> = row.get(15)?;
        let token_count: i64 = row.get(12)?;
        Ok(NodeRow {
            id: row.get(0)?,
            kind: row.get(1)?,
            name: row.get(2)?,
            category: row.get(3)?,
            address: address.map(|v| v as u64),
            is_entry: row.get::<_, i64>(5)? != 0,
            is_export: row.get::<_, i64>(6)? != 0,
            is_import: row.get::<_, i64>(7)? != 0,
            is_library: row.get::<_, i64>(8)? != 0,
            library_provenance: row.get(9)?,
            noise: row.get(10)?,
            relevance: row.get(11)?,
            token_count: token_count.max(0) as usize,
            scc_id: row.get(13)?,
            topo_order: topo_order.map(|v| v.max(0) as u32),
            distance: distance.map(|v| v.max(0) as u32),
            status: row.get(16)?,
            untrusted: row.get::<_, i64>(17)? != 0,
            string_provenance: row.get(18)?,
            truncated: row.get::<_, i64>(19)? != 0,
        })
    })?;
    let mut nodes = Vec::new();
    for row in rows {
        nodes.push(row?);
    }
    Ok(nodes)
}

pub fn load_edges(conn: &Connection) -> Result<Vec<EdgeRow>> {
    let mut stmt =
        conn.prepare("SELECT from_id, to_id, kind FROM edges ORDER BY from_id, to_id, kind")?;
    let rows = stmt.query_map([], |row| {
        Ok(EdgeRow {
            from_id: row.get(0)?,
            to_id: row.get(1)?,
            kind: row.get(2)?,
        })
    })?;
    let mut edges = Vec::new();
    for row in rows {
        edges.push(row?);
    }
    Ok(edges)
}

pub fn load_bodies(conn: &Connection) -> Result<BTreeMap<String, BodyRecord>> {
    let mut stmt = conn.prepare(
        "SELECT node_id, text, status, assumes_json, untrusted FROM bodies ORDER BY node_id",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, i64>(4)? != 0,
        ))
    })?;
    let mut bodies = BTreeMap::new();
    for row in rows {
        let (node_id, text, status, assumes_json, untrusted) = row?;
        let assumes: Vec<String> = serde_json::from_str(&assumes_json)
            .with_context(|| format!("invalid assumes_json for body {node_id}"))?;
        bodies.insert(
            node_id,
            BodyRecord {
                text,
                status,
                assumes,
                untrusted,
            },
        );
    }
    Ok(bodies)
}

pub fn persist_analysis(conn: &mut Connection, graph: &Graph) -> Result<()> {
    let tx = conn
        .transaction()
        .context("failed to start analysis transaction")?;
    {
        let mut stmt = tx.prepare(
            "UPDATE nodes SET noise = ?2, relevance = ?3, token_count = ?4, scc_id = ?5, \
             topo_order = ?6, distance = ?7 WHERE id = ?1",
        )?;
        for node in &graph.nodes {
            let updated = stmt.execute(params![
                node.id,
                node.noise,
                node.relevance,
                node.token_count as i64,
                node.scc_id,
                Some(i64::from(node.topo_order)),
                node.distance.map(i64::from),
            ])?;
            if updated != 1 {
                anyhow::bail!("node '{}' missing while persisting analysis", node.id);
            }
        }
    }
    {
        let mut stmt = tx.prepare(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )?;
        let entries = [
            ("tokenizer", graph.tool.tokenizer.clone()),
            ("tokenizer_version", graph.tool.tokenizer_version.clone()),
            (
                "prompt_template_version",
                graph.tool.prompt_template_version.clone(),
            ),
            (
                "prompt_template_sha256",
                graph.tool.prompt_template_sha256.clone(),
            ),
        ];
        for (key, value) in entries {
            stmt.execute(params![key, value])?;
        }
    }
    tx.commit().context("failed to commit graph analysis")?;
    Ok(())
}

#[allow(dead_code)]
pub fn meta_value(conn: &Connection, key: &str) -> Result<Option<String>> {
    let value = conn
        .query_row(
            "SELECT value FROM meta WHERE key = ?1 ORDER BY key",
            params![key],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    Ok(value)
}
