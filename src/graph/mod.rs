use std::collections::{BTreeMap, BTreeSet, VecDeque};

use anyhow::{bail, Context, Result};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use crate::constants::ConstantMatch;
use crate::db::{self, BodyRecord, EdgeRow, NodeRow};
use crate::tokenizer::Tokenizer;

pub mod imports;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BinaryInfo {
    pub sha256: String,
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolInfo {
    pub zword_version: String,
    pub sig_db_sha256: String,
    #[serde(default)]
    pub sig_db_provenance: String,
    pub tokenizer: String,
    pub tokenizer_version: String,
    pub prompt_template_version: String,
    pub prompt_template_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphNode {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub category: String,
    pub address: Option<u64>,
    pub is_entry: bool,
    pub is_export: bool,
    pub is_import: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub library_provenance: String,
    pub noise: String,
    pub status: String,
    pub untrusted: bool,
    pub scc_id: Option<String>,
    pub topo_order: u32,
    pub distance: Option<u32>,
    pub in_degree: u32,
    pub out_degree: u32,
    pub string_refs: u32,
    pub import_refs: u32,
    pub relevance: i64,
    pub token_count: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub string_provenance: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct GraphEdge {
    #[serde(rename = "from")]
    pub from_id: String,
    #[serde(rename = "to")]
    pub to_id: String,
    pub kind: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Scc {
    pub id: String,
    pub members: Vec<String>,
    pub cyclic: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct CondensationEdge {
    #[serde(rename = "from")]
    pub from_id: String,
    #[serde(rename = "to")]
    pub to_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct GraphStats {
    pub total_nodes: usize,
    pub functions: usize,
    pub app: usize,
    pub library: usize,
    pub thunk: usize,
    pub stub: usize,
    pub crt: usize,
    pub data: usize,
    pub edges: usize,
    pub sccs: usize,
    pub cyclic_sccs: usize,
    pub app_node_tokens: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Graph {
    pub schema_version: u32,
    pub binary: BinaryInfo,
    pub tool: ToolInfo,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub sccs: Vec<Scc>,
    pub condensation_edges: Vec<CondensationEdge>,
    #[serde(default)]
    pub constant_matches: Vec<ConstantMatch>,
    pub stats: GraphStats,
}

/// Edge kinds that participate in call-graph analysis. `entry_callback` is an
/// inferred glibc startup callback and stays distinct from direct `call` edges.
pub fn is_call_like_kind(kind: &str) -> bool {
    matches!(kind, "call" | "entry_callback")
}

pub fn classify_noise(node: &NodeRow, body: Option<&BodyRecord>) -> String {
    if node.kind != "function" {
        return "data".to_string();
    }
    if node.is_library {
        return "library".to_string();
    }
    if is_crt_name(&node.name) {
        return "crt".to_string();
    }
    if is_thunk(node, body) {
        return "thunk".to_string();
    }
    if is_stub(node, body) {
        return "stub".to_string();
    }
    "app".to_string()
}

fn is_crt_name(name: &str) -> bool {
    matches!(
        name,
        "_start"
            | "_init"
            | "_fini"
            | "_dl_relocate_static_pie"
            | "frame_dummy"
            | "register_tm_clones"
            | "deregister_tm_clones"
            | "__libc_csu_init"
            | "__libc_csu_fini"
            | "__libc_start_main"
            | "__do_global_dtors_aux"
            | "mainCRTStartup"
    ) || name.starts_with("__crt")
        || name.starts_with("_dl_")
}

fn is_thunk(node: &NodeRow, body: Option<&BodyRecord>) -> bool {
    let lower = node.name.to_ascii_lowercase();
    if lower.contains("thunk") || lower.ends_with("@plt") || node.name.starts_with("__imp_") {
        return true;
    }
    if let Some(body) = body {
        // zword 0.2.6 labels import/PLT thunks with `tail call: thunk`; the
        // unnamed `.plt` resolver only emits `tail call` and stays app.
        if body.text.contains("tail call: thunk") {
            return true;
        }
        let instructions: Vec<&str> = body
            .text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("//"))
            .collect();
        if instructions.len() == 1
            && (instructions[0].starts_with("jmp") || instructions[0].starts_with("tailcall"))
        {
            return true;
        }
    }
    false
}

fn is_stub(node: &NodeRow, body: Option<&BodyRecord>) -> bool {
    let lower = node.name.to_ascii_lowercase();
    if lower.contains("stub") {
        return true;
    }
    match body {
        None => true,
        Some(body) => {
            let text = body.text.trim();
            text.is_empty() || matches!(text, "return;" | "return 0;" | "{}" | "{ }" | ";")
        }
    }
}

pub fn canonical_snippet(node: &NodeRow, body: Option<&BodyRecord>) -> String {
    let status = body
        .map(|b| b.status.as_str())
        .unwrap_or(node.status.as_str());
    let mut out = String::new();
    out.push_str("id: ");
    out.push_str(&node.id);
    out.push('\n');
    out.push_str("kind: ");
    out.push_str(&node.kind);
    out.push('\n');
    out.push_str("name: ");
    out.push_str(&node.name);
    out.push('\n');
    out.push_str("status: ");
    out.push_str(status);
    out.push('\n');
    if let Some(body) = body {
        for assume in &body.assumes {
            out.push_str("// assumes: ");
            out.push_str(assume);
            out.push('\n');
        }
        out.push_str(&body.text);
    }
    out
}

pub fn analyze_db(conn: &Connection, tokenizer: &dyn Tokenizer) -> Result<Graph> {
    let meta = db::load_meta(conn)?;
    let node_rows = db::load_nodes(conn)?;
    let edge_rows = db::load_edges(conn)?;
    let bodies = db::load_bodies(conn)?;
    analyze(&meta, &node_rows, &edge_rows, &bodies, tokenizer)
}

fn required_meta(meta: &BTreeMap<String, String>, key: &str) -> Result<String> {
    meta.get(key)
        .cloned()
        .with_context(|| format!("missing required meta key '{key}'"))
}

pub fn analyze(
    meta: &BTreeMap<String, String>,
    node_rows: &[NodeRow],
    edge_rows: &[EdgeRow],
    bodies: &BTreeMap<String, BodyRecord>,
    tokenizer: &dyn Tokenizer,
) -> Result<Graph> {
    let mut nodes: Vec<GraphNode> = Vec::with_capacity(node_rows.len());
    let mut row_by_id: BTreeMap<String, &NodeRow> = BTreeMap::new();

    let mut sorted_rows: Vec<&NodeRow> = node_rows.iter().collect();
    sorted_rows.sort_by(|a, b| a.id.cmp(&b.id));

    for row in &sorted_rows {
        if row_by_id.insert(row.id.clone(), row).is_some() {
            bail!("duplicate node id '{}' in database", row.id);
        }
        let body = bodies.get(&row.id);
        let noise = classify_noise(row, body);
        let snippet = canonical_snippet(row, body);
        let token_count = tokenizer.count_tokens(&snippet);
        let category = if row.kind == "import" {
            imports::classify_import(&row.name).to_string()
        } else {
            row.category.clone()
        };
        nodes.push(GraphNode {
            id: row.id.clone(),
            kind: row.kind.clone(),
            name: row.name.clone(),
            category,
            address: row.address,
            is_entry: row.is_entry,
            is_export: row.is_export,
            is_import: row.is_import,
            library_provenance: row.library_provenance.clone(),
            noise,
            status: row.status.clone(),
            untrusted: row.untrusted,
            scc_id: None,
            topo_order: 0,
            distance: None,
            in_degree: 0,
            out_degree: 0,
            string_refs: 0,
            import_refs: 0,
            relevance: 0,
            token_count,
            string_provenance: row.string_provenance.clone(),
            truncated: row.truncated,
        });
    }

    let mut edges: Vec<GraphEdge> = edge_rows
        .iter()
        .map(|edge| GraphEdge {
            from_id: edge.from_id.clone(),
            to_id: edge.to_id.clone(),
            kind: edge.kind.clone(),
        })
        .collect();
    edges.sort();
    edges.dedup();

    let index_by_id: BTreeMap<String, usize> = nodes
        .iter()
        .enumerate()
        .map(|(idx, node)| (node.id.clone(), idx))
        .collect();

    let mut outgoing: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut incoming: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut call_out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut call_in: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for node in &nodes {
        if node.kind == "function" {
            call_out.entry(node.id.clone()).or_default();
            call_in.entry(node.id.clone()).or_default();
        }
    }

    for edge in &edges {
        let from_idx = *index_by_id
            .get(&edge.from_id)
            .with_context(|| format!("edge references unknown source '{}'", edge.from_id))?;
        let to_idx = *index_by_id
            .get(&edge.to_id)
            .with_context(|| format!("edge references unknown target '{}'", edge.to_id))?;
        outgoing
            .entry(edge.from_id.clone())
            .or_default()
            .push(to_idx);
        incoming
            .entry(edge.to_id.clone())
            .or_default()
            .push(from_idx);
        nodes[from_idx].out_degree = nodes[from_idx].out_degree.saturating_add(1);
        nodes[to_idx].in_degree = nodes[to_idx].in_degree.saturating_add(1);
        let target_kind = nodes[to_idx].kind.as_str();
        if target_kind == "string" {
            nodes[from_idx].string_refs = nodes[from_idx].string_refs.saturating_add(1);
        } else if target_kind == "import" {
            nodes[from_idx].import_refs = nodes[from_idx].import_refs.saturating_add(1);
        }
        if is_call_like_kind(&edge.kind)
            && nodes[from_idx].kind == "function"
            && nodes[to_idx].kind == "function"
        {
            call_out
                .entry(edge.from_id.clone())
                .or_default()
                .push(edge.to_id.clone());
            call_in
                .entry(edge.to_id.clone())
                .or_default()
                .push(edge.from_id.clone());
        }
    }

    for neighbors in call_out.values_mut() {
        neighbors.sort();
        neighbors.dedup();
    }
    for neighbors in call_in.values_mut() {
        neighbors.sort();
        neighbors.dedup();
    }

    compute_distances(&mut nodes, &call_out);

    let (sccs, condensation_edges) = compute_sccs(&nodes, &call_out, &edges)?;
    let scc_id_by_node: BTreeMap<String, String> = sccs
        .iter()
        .flat_map(|scc| {
            scc.members
                .iter()
                .map(move |member| (member.clone(), scc.id.clone()))
        })
        .collect();
    let topo_by_scc = condensation_topological_ranks(&sccs, &condensation_edges);

    for node in &mut nodes {
        if node.kind == "function" {
            if let Some(scc_id) = scc_id_by_node.get(&node.id) {
                node.scc_id = Some(scc_id.clone());
            }
            if let Some(scc_id) = &node.scc_id {
                let scc_idx: usize = scc_id
                    .strip_prefix("scc:")
                    .and_then(|s| s.parse().ok())
                    .expect("canonical scc id");
                node.topo_order = topo_by_scc.get(&scc_idx).copied().unwrap_or(0) as u32;
            }
        }
    }

    let cyclic_sccs: BTreeSet<String> = sccs
        .iter()
        .filter(|scc| scc.cyclic)
        .map(|scc| scc.id.clone())
        .collect();

    for node in &mut nodes {
        node.relevance = relevance_score(
            node,
            cyclic_sccs.contains(node.scc_id.as_deref().unwrap_or("")),
        );
    }

    let mut stats = GraphStats {
        total_nodes: nodes.len(),
        edges: edges.len(),
        sccs: sccs.len(),
        cyclic_sccs: cyclic_sccs.len(),
        ..GraphStats::default()
    };
    for node in &nodes {
        if node.kind == "function" {
            stats.functions += 1;
        }
        match node.noise.as_str() {
            "app" => stats.app += 1,
            "library" => stats.library += 1,
            "thunk" => stats.thunk += 1,
            "stub" => stats.stub += 1,
            "crt" => stats.crt += 1,
            _ => stats.data += 1,
        }
        if node.noise == "app" {
            stats.app_node_tokens += node.token_count;
        }
    }

    let binary = BinaryInfo {
        sha256: required_meta(meta, "binary_sha256")?,
        name: required_meta(meta, "binary_name")?,
    };
    let sig_db_sha256 = meta.get("sig_db_sha256").cloned().unwrap_or_default();
    let sig_db_provenance = meta
        .get("sig_db_provenance")
        .cloned()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| {
            if sig_db_sha256.is_empty() {
                "none".to_string()
            } else {
                "inferred".to_string()
            }
        });
    let constant_matches = match meta.get("constant_matches_json") {
        Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw)
            .context("invalid constant_matches_json in extraction metadata")?,
        _ => Vec::new(),
    };
    let tool = ToolInfo {
        zword_version: required_meta(meta, "zword_version")?,
        sig_db_sha256,
        sig_db_provenance,
        tokenizer: tokenizer.name().to_string(),
        tokenizer_version: tokenizer.version().to_string(),
        prompt_template_version: crate::render::PROMPT_TEMPLATE_VERSION.to_string(),
        prompt_template_sha256: crate::render::prompt_template_sha256(),
    };

    Ok(Graph {
        schema_version: 1,
        binary,
        tool,
        nodes,
        edges,
        sccs,
        condensation_edges,
        constant_matches,
        stats,
    })
}

fn compute_distances(nodes: &mut [GraphNode], call_out: &BTreeMap<String, Vec<String>>) {
    let mut sources: Vec<String> = nodes
        .iter()
        .filter(|node| node.kind == "function" && node.is_entry)
        .map(|node| node.id.clone())
        .collect();
    if sources.is_empty() {
        sources = nodes
            .iter()
            .filter(|node| node.kind == "function" && node.is_export)
            .map(|node| node.id.clone())
            .collect();
    }
    sources.sort();
    sources.dedup();

    let mut distances: BTreeMap<String, u32> = BTreeMap::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for source in sources {
        distances.insert(source.clone(), 0);
        queue.push_back(source);
    }
    while let Some(current) = queue.pop_front() {
        let current_dist = distances[&current];
        if let Some(neighbors) = call_out.get(&current) {
            for neighbor in neighbors {
                if !distances.contains_key(neighbor) {
                    distances.insert(neighbor.clone(), current_dist.saturating_add(1));
                    queue.push_back(neighbor.clone());
                }
            }
        }
    }
    for node in nodes {
        if let Some(&distance) = distances.get(&node.id) {
            node.distance = Some(distance);
        }
    }
}

fn compute_sccs(
    nodes: &[GraphNode],
    call_out: &BTreeMap<String, Vec<String>>,
    edges: &[GraphEdge],
) -> Result<(Vec<Scc>, Vec<CondensationEdge>)> {
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in nodes {
        if node.kind == "function" {
            adj.insert(node.id.clone(), Vec::new());
        }
    }
    let function_ids: BTreeSet<String> = adj.keys().cloned().collect();
    for (from, targets) in call_out {
        if let Some(entry) = adj.get_mut(from) {
            for target in targets {
                if function_ids.contains(target) && !entry.contains(target) {
                    entry.push(target.clone());
                }
            }
            entry.sort();
        }
    }

    let mut tarjan = Tarjan::new(&adj);
    for id in adj.keys() {
        if !tarjan.indices.contains_key(id) {
            tarjan.strongconnect(id);
        }
    }
    let mut components = tarjan.components;
    components.sort_by(|a, b| a.first().cmp(&b.first()));

    let self_loops: BTreeSet<(String, String)> = edges
        .iter()
        .filter(|e| is_call_like_kind(&e.kind) && e.from_id == e.to_id)
        .map(|e| (e.from_id.clone(), e.to_id.clone()))
        .collect();

    let mut sccs = Vec::with_capacity(components.len());
    let mut scc_by_member: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, mut members) in components.into_iter().enumerate() {
        members.sort();
        members.dedup();
        let cyclic = members.len() > 1
            || members
                .first()
                .map(|m| self_loops.contains(&(m.clone(), m.clone())))
                .unwrap_or(false);
        for member in &members {
            scc_by_member.insert(member.clone(), idx);
        }
        sccs.push(Scc {
            id: format!("scc:{idx}"),
            members,
            cyclic,
        });
    }

    let mut condensation_set: BTreeSet<(usize, usize)> = BTreeSet::new();
    for edge in edges {
        if !is_call_like_kind(&edge.kind) {
            continue;
        }
        let (Some(&from_scc), Some(&to_scc)) = (
            scc_by_member.get(&edge.from_id),
            scc_by_member.get(&edge.to_id),
        ) else {
            continue;
        };
        if from_scc != to_scc {
            condensation_set.insert((from_scc, to_scc));
        }
    }
    let condensation_edges: Vec<CondensationEdge> = condensation_set
        .into_iter()
        .map(|(from, to)| CondensationEdge {
            from_id: format!("scc:{from}"),
            to_id: format!("scc:{to}"),
        })
        .collect();

    Ok((sccs, condensation_edges))
}

fn condensation_topological_ranks(
    sccs: &[Scc],
    condensation_edges: &[CondensationEdge],
) -> BTreeMap<usize, usize> {
    let mut adj: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut indegree: BTreeMap<usize, usize> = BTreeMap::new();
    for idx in 0..sccs.len() {
        adj.insert(idx, BTreeSet::new());
        indegree.insert(idx, 0);
    }
    for edge in condensation_edges {
        let from: usize = edge
            .from_id
            .strip_prefix("scc:")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let to: usize = edge
            .to_id
            .strip_prefix("scc:")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if adj.get_mut(&from).is_some_and(|set| set.insert(to)) {
            *indegree.entry(to).or_default() += 1;
        }
    }
    let mut ready: BTreeSet<usize> = indegree
        .iter()
        .filter(|(_, &deg)| deg == 0)
        .map(|(&idx, _)| idx)
        .collect();
    let mut ranks = BTreeMap::new();
    let mut rank = 0usize;
    while let Some(&current) = ready.iter().next() {
        ready.remove(&current);
        ranks.insert(current, rank);
        rank += 1;
        if let Some(neighbors) = adj.get(&current) {
            for &neighbor in neighbors {
                if let Some(deg) = indegree.get_mut(&neighbor) {
                    *deg -= 1;
                    if *deg == 0 {
                        ready.insert(neighbor);
                    }
                }
            }
        }
    }
    ranks
}

fn relevance_score(node: &GraphNode, in_cyclic_scc: bool) -> i64 {
    let mut score: i64 = 0;
    if node.is_entry {
        score += 10_000;
    }
    if node.is_export {
        score += 5_000;
    }
    score += 25 * i64::from(node.in_degree);
    score += 5 * i64::from(node.out_degree);
    score += 10 * i64::from(node.string_refs);
    score += 20 * i64::from(node.import_refs);
    if let Some(distance) = node.distance {
        score += 100 / (1 + i64::from(distance));
    }
    if in_cyclic_scc {
        score += 50;
    }
    if node.noise == "app" {
        score += 50;
    }
    score
}

struct Tarjan<'a> {
    adj: &'a BTreeMap<String, Vec<String>>,
    index: usize,
    indices: BTreeMap<String, usize>,
    lowlinks: BTreeMap<String, usize>,
    on_stack: BTreeSet<String>,
    stack: Vec<String>,
    components: Vec<Vec<String>>,
}

impl<'a> Tarjan<'a> {
    fn new(adj: &'a BTreeMap<String, Vec<String>>) -> Self {
        Self {
            adj,
            index: 0,
            indices: BTreeMap::new(),
            lowlinks: BTreeMap::new(),
            on_stack: BTreeSet::new(),
            stack: Vec::new(),
            components: Vec::new(),
        }
    }

    fn strongconnect(&mut self, v: &str) {
        self.indices.insert(v.to_string(), self.index);
        self.lowlinks.insert(v.to_string(), self.index);
        self.index += 1;
        self.stack.push(v.to_string());
        self.on_stack.insert(v.to_string());

        let neighbors = self.adj.get(v).cloned().unwrap_or_default();
        for w in neighbors {
            if !self.indices.contains_key(&w) {
                self.strongconnect(&w);
                let low_w = self.lowlinks[&w];
                let low_v = self.lowlinks[v];
                if low_w < low_v {
                    self.lowlinks.insert(v.to_string(), low_w);
                }
            } else if self.on_stack.contains(&w) {
                let index_w = self.indices[&w];
                let low_v = self.lowlinks[v];
                if index_w < low_v {
                    self.lowlinks.insert(v.to_string(), index_w);
                }
            }
        }

        if self.lowlinks[v] == self.indices[v] {
            let mut component = Vec::new();
            while let Some(w) = self.stack.pop() {
                self.on_stack.remove(&w);
                let done = w.as_str() == v;
                component.push(w);
                if done {
                    break;
                }
            }
            component.sort();
            self.components.push(component);
        }
    }
}
