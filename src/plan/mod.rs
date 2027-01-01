use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

use crate::db::BodyRecord;
use crate::elf::ElfImage;
use crate::graph::imports::{classify_import, IMPORT_CATEGORIES};
use crate::graph::{is_call_like_kind, BinaryInfo, Graph, GraphEdge, GraphNode, ToolInfo};
use crate::mini::MiniAccounting;
use crate::render::{
    build_digest_body, decompiled_body_line_count, digest_counts, quote_untrusted_inline,
    reduce_leaf_extra_text, render_edge_lines, render_stub_body, render_untrusted_value,
    split_zword_headers,
};
use crate::tokenizer::Tokenizer;
use crate::util::sha256_hex;

const PRUNING_SUMMARY_RESERVE_TOKENS: usize = 64;
const BASE_PROMPT_OVERHEAD_TOKENS: usize = 256 + PRUNING_SUMMARY_RESERVE_TOKENS;
const NODE_RENDER_OVERHEAD_TOKENS: usize = 24;
const DIGEST_BUDGET_SAFETY_TOKENS: usize = 256;
const MAP_REDUCE_LEAF_SAFETY_TOKENS: usize = 384;
const MAP_REDUCE_REDUCE_SAFETY_TOKENS: usize = 192;
const SKELETON_KEY_STRING_LIMIT: usize = 12;
const SKELETON_TOP_EDGE_LIMIT: usize = 64;
const ALTERNATE_DAG_PATH_CAP: u64 = 1000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct PlanEdge {
    #[serde(rename = "from")]
    pub from_id: String,
    #[serde(rename = "to")]
    pub to_id: String,
    pub kind: String,
}

impl PlanEdge {
    fn from_graph(edge: &GraphEdge) -> Self {
        Self {
            from_id: edge.from_id.clone(),
            to_id: edge.to_id.clone(),
            kind: edge.kind.clone(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportGroup {
    pub category: String,
    pub count: usize,
    pub ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanRepresentation {
    pub id: String,
    pub representation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt_lines: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_tokens: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_callee_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_string_count: Option<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanStep {
    pub step_id: String,
    pub title: String,
    pub node_ids: Vec<String>,
    pub representations: Vec<PlanRepresentation>,
    pub estimated_tokens: usize,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub leaf_step_ids: Vec<String>,
    pub entrypoint_ids: Vec<String>,
    pub export_ids: Vec<String>,
    pub import_groups: Vec<ImportGroup>,
    pub key_string_ids: Vec<String>,
    pub edges: Vec<PlanEdge>,
    pub edge_stubs: Vec<PlanEdge>,
    pub top_edges: Vec<PlanEdge>,
    pub hub_node_ids: Vec<String>,
    #[serde(skip)]
    pub sink_section_lines: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FocusCategoryMatch {
    pub category: String,
    pub matched_sink_ids: Vec<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SinkPathStatus {
    #[default]
    Included,
    BudgetStarved,
    UnreachableFromEntry,
}

impl SinkPathStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            SinkPathStatus::Included => "included",
            SinkPathStatus::BudgetStarved => "budget_starved",
            SinkPathStatus::UnreachableFromEntry => "unreachable_from_entry",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SinkRecord {
    pub sink_id: String,
    pub total_xrefs: usize,
    pub included_xrefs: usize,
    pub omitted_xrefs: usize,
    #[serde(default)]
    pub path_status: SinkPathStatus,
    pub reachable_from_entry: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortest_path: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortest_path_len: Option<usize>,
    pub alternate_dag_paths: u64,
    pub alternate_dag_paths_saturated: bool,
    pub alternate_dag_paths_kind: String,
    pub alternate_dag_paths_cap: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PruningAccounting {
    pub total_app_functions: usize,
    pub full: usize,
    pub digest: usize,
    pub stub: usize,
    pub omitted: usize,
    pub total_edges: usize,
    pub edges_included: usize,
    pub edges_stubbed: usize,
    pub edges_omitted: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub focus_category_matches: Vec<FocusCategoryMatch>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_sinks: Vec<String>,
    #[serde(default)]
    pub matching_sink_xrefs_total: usize,
    #[serde(default)]
    pub matching_sink_xrefs_included: usize,
    #[serde(default)]
    pub matching_sink_xrefs_omitted: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sink_records: Vec<SinkRecord>,
    #[serde(default)]
    pub sink_paths_included: usize,
    #[serde(default)]
    pub sink_paths_budget_starved: usize,
    #[serde(default)]
    pub sink_paths_unreachable_from_entry: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub library_functions: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub library_inferred: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub library_libsig: usize,
}

fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

impl PruningAccounting {
    pub fn summary_line(&self) -> String {
        let mut line = format!(
            "app_functions full={} digest={} stub={} omitted={} total={}; edges included={} stubbed={} omitted={} total={}; sink_xrefs included={} omitted={} total={}",
            self.full,
            self.digest,
            self.stub,
            self.omitted,
            self.total_app_functions,
            self.edges_included,
            self.edges_stubbed,
            self.edges_omitted,
            self.total_edges,
            self.matching_sink_xrefs_included,
            self.matching_sink_xrefs_omitted,
            self.matching_sink_xrefs_total,
        );
        if self.sink_paths_included > 0
            || self.sink_paths_budget_starved > 0
            || self.sink_paths_unreachable_from_entry > 0
        {
            line.push_str(&format!(
                "; sink_paths included={} budget_starved={} unreachable_from_entry={}",
                self.sink_paths_included,
                self.sink_paths_budget_starved,
                self.sink_paths_unreachable_from_entry
            ));
        }
        if self.library_functions > 0 || self.library_inferred > 0 || self.library_libsig > 0 {
            line.push_str(&format!(
                "; library_functions={} (inferred={}, libsig={})",
                self.library_functions, self.library_inferred, self.library_libsig
            ));
        }
        line
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Plan {
    pub schema_version: u32,
    pub mode: String,
    #[serde(default = "default_prompt_style")]
    pub style: String,
    pub binary: BinaryInfo,
    pub tool: ToolInfo,
    pub budget: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reduce_budget: Option<usize>,
    pub estimated_tokens: usize,
    pub full_app_tokens: usize,
    #[serde(default = "default_direction")]
    pub direction: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub focus_categories: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sinks: Vec<String>,
    #[serde(default)]
    pub pruning: PruningAccounting,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mini: Option<MiniAccounting>,
    pub requested_seeds: Vec<String>,
    pub resolved_seeds: Vec<String>,
    pub steps: Vec<PlanStep>,
}

fn default_direction() -> String {
    "forward".to_string()
}

fn default_prompt_style() -> String {
    "code".to_string()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanMode {
    Auto,
    Full,
    Slice,
    Skeleton,
    MapReduce,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanDirection {
    Forward,
    Backward,
    Both,
}

impl PlanDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            PlanDirection::Forward => "forward",
            PlanDirection::Backward => "backward",
            PlanDirection::Both => "both",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PromptStyle {
    #[default]
    Code,
    Spec,
    Hybrid,
    Mini,
    Arch,
}

impl PromptStyle {
    pub fn as_str(self) -> &'static str {
        match self {
            PromptStyle::Code => "code",
            PromptStyle::Spec => "spec",
            PromptStyle::Hybrid => "hybrid",
            PromptStyle::Mini => "mini",
            PromptStyle::Arch => "arch",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "spec" => PromptStyle::Spec,
            "hybrid" => PromptStyle::Hybrid,
            "mini" => PromptStyle::Mini,
            "arch" => PromptStyle::Arch,
            _ => PromptStyle::Code,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanOptions {
    pub mode: PlanMode,
    pub direction: PlanDirection,
    pub focus_categories: Vec<String>,
    pub sinks: Vec<String>,
    pub reduce_budget: Option<usize>,
    pub style: PromptStyle,
    pub keep_unreachable: bool,
}

impl Default for PlanOptions {
    fn default() -> Self {
        Self {
            mode: PlanMode::Auto,
            direction: PlanDirection::Forward,
            focus_categories: Vec::new(),
            sinks: Vec::new(),
            reduce_budget: None,
            style: PromptStyle::Code,
            keep_unreachable: false,
        }
    }
}

pub fn sink_record_line(record: &SinkRecord) -> String {
    let path = match record.path_status {
        SinkPathStatus::Included => match &record.shortest_path {
            Some(path) => {
                let ids: Vec<String> = path.iter().map(|id| format!("`{id}`")).collect();
                format!("shortest_path={}", ids.join(" -> "))
            }
            None => format!("unreachable_from_entry (xrefs: {})", record.total_xrefs),
        },
        SinkPathStatus::BudgetStarved => format!(
            "budget_starved (path exists, len: {}, xrefs: {}; raise --budget or narrow focus)",
            record.shortest_path_len.unwrap_or(0),
            record.total_xrefs
        ),
        SinkPathStatus::UnreachableFromEntry => {
            format!("unreachable_from_entry (xrefs: {})", record.total_xrefs)
        }
    };
    format!(
        "- `{}`: {}; xrefs included={} omitted={} total={}; alternate_dag_paths={}{} (condensation_dag, cap={})",
        record.sink_id,
        path,
        record.included_xrefs,
        record.omitted_xrefs,
        record.total_xrefs,
        record.alternate_dag_paths,
        if record.alternate_dag_paths_saturated {
            "+"
        } else {
            ""
        },
        record.alternate_dag_paths_cap
    )
}

pub const ENTRY_SEED: &str = "entry";

fn entry_callback_targets(graph: &Graph, source_id: &str) -> Vec<String> {
    let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let mut targets = BTreeSet::new();
    for edge in &graph.edges {
        if edge.kind != "entry_callback" || edge.from_id != source_id {
            continue;
        }
        if nodes_by_id
            .get(edge.to_id.as_str())
            .is_some_and(|node| node.kind == "function" && node.noise == "app")
        {
            targets.insert(edge.to_id.clone());
        }
    }
    targets.into_iter().collect()
}

/// Resolve all entrypoints deterministically to app function seeds.
///
/// Entrypoints with outgoing `entry_callback` edges (for example `_start` ->
/// `main`) resolve to their app callback targets; other app entrypoints are
/// used directly. CRT entrypoints without a resolvable callback are skipped.
pub fn resolve_entrypoint_seeds(graph: &Graph) -> Vec<String> {
    let mut resolved = BTreeSet::new();
    for node in &graph.nodes {
        if node.kind != "function" || !node.is_entry {
            continue;
        }
        let targets = entry_callback_targets(graph, &node.id);
        if !targets.is_empty() {
            resolved.extend(targets);
        } else if node.noise == "app" {
            resolved.insert(node.id.clone());
        }
    }
    resolved.into_iter().collect()
}

fn non_app_seed_referencers(
    graph: &Graph,
    nodes_by_id: &BTreeMap<&str, &GraphNode>,
    seed_node: &GraphNode,
) -> Vec<String> {
    let mut referencers = BTreeSet::new();
    let mut callers_of_thunk: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    if seed_node.kind == "import" {
        for edge in &graph.edges {
            if edge.kind != "call" {
                continue;
            }
            let Some(from) = nodes_by_id.get(edge.from_id.as_str()) else {
                continue;
            };
            let Some(to) = nodes_by_id.get(edge.to_id.as_str()) else {
                continue;
            };
            if from.kind == "function"
                && from.noise == "thunk"
                && to.kind == "import"
                && to.id == seed_node.id
            {
                callers_of_thunk.entry(from.id.clone()).or_default();
            }
        }
        for edge in &graph.edges {
            if !is_call_like_kind(&edge.kind) {
                continue;
            }
            if !callers_of_thunk.contains_key(&edge.to_id) {
                continue;
            }
            let Some(from) = nodes_by_id.get(edge.from_id.as_str()) else {
                continue;
            };
            if from.kind == "function" && from.noise == "app" {
                callers_of_thunk
                    .entry(edge.to_id.clone())
                    .or_default()
                    .insert(from.id.clone());
            }
        }
        for callers in callers_of_thunk.values() {
            referencers.extend(callers.iter().cloned());
        }
    }
    for edge in &graph.edges {
        if edge.to_id != seed_node.id {
            continue;
        }
        let Some(from) = nodes_by_id.get(edge.from_id.as_str()) else {
            continue;
        };
        if from.kind == "function" && from.noise == "app" {
            referencers.insert(from.id.clone());
        }
    }
    referencers.into_iter().collect()
}

fn resolve_requested_seeds(
    graph: &Graph,
    nodes_by_id: &BTreeMap<&str, &GraphNode>,
    seeds: &[String],
) -> Result<(Vec<String>, Vec<String>)> {
    let mut requested = BTreeSet::new();
    let mut resolved = BTreeSet::new();
    for seed in seeds {
        requested.insert(seed.clone());
        if seed == ENTRY_SEED {
            let entry_seeds = resolve_entrypoint_seeds(graph);
            if entry_seeds.is_empty() {
                bail!("seed 'entry' did not resolve to any app function");
            }
            resolved.extend(entry_seeds);
            continue;
        }
        let Some(node) = nodes_by_id.get(seed.as_str()) else {
            bail!("unknown seed node '{seed}'");
        };
        if matches!(node.kind.as_str(), "import" | "string" | "global") {
            let referencers = non_app_seed_referencers(graph, nodes_by_id, node);
            if referencers.is_empty() {
                bail!(
                    "seed '{seed}' ({}) is not referenced by any app function",
                    node.kind
                );
            }
            resolved.extend(referencers);
            continue;
        }
        if node.kind != "function" {
            bail!(
                "seed '{seed}' is not a function or a supported sink/string/global node (kind={}, noise={})",
                node.kind,
                node.noise
            );
        }
        if node.noise == "app" {
            resolved.insert(seed.clone());
            continue;
        }
        if node.noise == "crt" && node.is_entry {
            let targets = entry_callback_targets(graph, &node.id);
            if targets.is_empty() {
                bail!(
                    "seed '{seed}' is a crt entrypoint without an entry_callback to an app function"
                );
            }
            resolved.extend(targets);
            continue;
        }
        bail!(
            "seed '{seed}' is not an app function (kind={}, noise={})",
            node.kind,
            node.noise
        );
    }
    Ok((
        requested.into_iter().collect(),
        resolved.into_iter().collect(),
    ))
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SinkXref {
    from_app_id: String,
    sink_id: String,
    via_thunk: Option<String>,
    kind: String,
}

#[derive(Clone, Debug)]
struct SinkPathInfo {
    sink_id: String,
    shortest_path: Option<Vec<String>>,
    shortest_path_len: Option<usize>,
    path_edges: Vec<(String, String, String)>,
    path_app_nodes: Vec<String>,
    alternate_dag_paths: u64,
    alternate_dag_paths_saturated: bool,
}

struct FocusAnalysis {
    active: bool,
    matched_sinks: BTreeSet<String>,
    category_matches: Vec<FocusCategoryMatch>,
    sink_xrefs: Vec<SinkXref>,
    sink_paths: Vec<SinkPathInfo>,
    reserved_path_edges: Vec<GraphEdge>,
    sink_distance: BTreeMap<String, u32>,
    entry_distance: BTreeMap<String, u32>,
}

fn bfs_distances(
    sources: &BTreeSet<String>,
    adjacency: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, u32> {
    let mut distances: BTreeMap<String, u32> = BTreeMap::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for source in sources {
        if distances.insert(source.clone(), 0).is_none() {
            queue.push_back(source.clone());
        }
    }
    while let Some(current) = queue.pop_front() {
        let current_distance = distances[&current];
        if let Some(neighbors) = adjacency.get(&current) {
            for neighbor in neighbors {
                if !distances.contains_key(neighbor) {
                    distances.insert(neighbor.clone(), current_distance.saturating_add(1));
                    queue.push_back(neighbor.clone());
                }
            }
        }
    }
    distances
}

fn sink_xref_included(
    xref: &SinkXref,
    included_edges: &BTreeSet<(String, String, String)>,
) -> bool {
    match &xref.via_thunk {
        Some(thunk_id) => included_edges.contains(&(
            xref.from_app_id.clone(),
            thunk_id.clone(),
            xref.kind.clone(),
        )),
        None => included_edges.contains(&(
            xref.from_app_id.clone(),
            xref.sink_id.clone(),
            xref.kind.clone(),
        )),
    }
}

fn cap_add_u64(a: u64, a_sat: bool, b: u64, b_sat: bool) -> (u64, bool) {
    if a_sat || b_sat {
        return (ALTERNATE_DAG_PATH_CAP, true);
    }
    match a.checked_add(b) {
        Some(sum) if sum > ALTERNATE_DAG_PATH_CAP => (ALTERNATE_DAG_PATH_CAP, true),
        Some(sum) => (sum, false),
        None => (ALTERNATE_DAG_PATH_CAP, true),
    }
}

type CallAdjacency = BTreeMap<String, BTreeSet<String>>;
type CollapsedEdgeMap = BTreeMap<(String, String), Vec<GraphEdge>>;

fn collapsed_call_adjacency(
    graph: &Graph,
    nodes_by_id: &BTreeMap<&str, &GraphNode>,
    matched_sinks: &BTreeSet<String>,
) -> (CallAdjacency, CollapsedEdgeMap) {
    let mut out_edges: BTreeMap<&str, Vec<&GraphEdge>> = BTreeMap::new();
    for edge in &graph.edges {
        if is_call_like_kind(&edge.kind) {
            out_edges
                .entry(edge.from_id.as_str())
                .or_default()
                .push(edge);
        }
    }
    let mut adjacency: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut edge_map: BTreeMap<(String, String), Vec<GraphEdge>> = BTreeMap::new();
    let insert = |from: &str,
                  to: &str,
                  raw_edges: Vec<GraphEdge>,
                  adjacency: &mut BTreeMap<String, BTreeSet<String>>,
                  edge_map: &mut BTreeMap<(String, String), Vec<GraphEdge>>| {
        if from == to || raw_edges.is_empty() {
            return;
        }
        adjacency
            .entry(from.to_string())
            .or_default()
            .insert(to.to_string());
        edge_map
            .entry((from.to_string(), to.to_string()))
            .or_insert(raw_edges);
    };
    for node in &graph.nodes {
        if node.kind != "function" {
            continue;
        }
        adjacency.entry(node.id.clone()).or_default();
        let Some(edges) = out_edges.get(node.id.as_str()) else {
            continue;
        };
        for edge in edges {
            let Some(target) = nodes_by_id.get(edge.to_id.as_str()) else {
                continue;
            };
            if target.kind == "import" && matched_sinks.contains(&target.id) {
                insert(
                    &node.id,
                    &target.id,
                    vec![(*edge).clone()],
                    &mut adjacency,
                    &mut edge_map,
                );
                continue;
            }
            if target.kind != "function" {
                continue;
            }
            if target.noise == "thunk" {
                if let Some(thunk_edges) = out_edges.get(target.id.as_str()) {
                    for thunk_edge in thunk_edges {
                        let Some(thunk_target) = nodes_by_id.get(thunk_edge.to_id.as_str()) else {
                            continue;
                        };
                        if thunk_target.kind == "import" && matched_sinks.contains(&thunk_target.id)
                        {
                            // Thunk-collapsed representation: caller -> sink, with
                            // the raw caller -> thunk edge kept for edge inclusion.
                            insert(
                                &node.id,
                                &thunk_target.id,
                                vec![(*edge).clone()],
                                &mut adjacency,
                                &mut edge_map,
                            );
                        } else if thunk_target.kind == "function" && thunk_target.noise != "thunk" {
                            insert(
                                &node.id,
                                &thunk_target.id,
                                vec![(*edge).clone(), (*thunk_edge).clone()],
                                &mut adjacency,
                                &mut edge_map,
                            );
                        }
                    }
                }
            } else {
                insert(
                    &node.id,
                    &target.id,
                    vec![(*edge).clone()],
                    &mut adjacency,
                    &mut edge_map,
                );
            }
        }
    }
    (adjacency, edge_map)
}

fn shortest_path_to_sink(
    sink_id: &str,
    entry_sources: &BTreeSet<String>,
    adjacency: &BTreeMap<String, BTreeSet<String>>,
) -> Option<Vec<String>> {
    let mut reverse: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (from, targets) in adjacency {
        for to in targets {
            reverse.entry(to.clone()).or_default().insert(from.clone());
        }
    }
    let mut distances: BTreeMap<String, u32> = BTreeMap::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    distances.insert(sink_id.to_string(), 0);
    queue.push_back(sink_id.to_string());
    while let Some(current) = queue.pop_front() {
        let distance = distances[&current];
        if let Some(predecessors) = reverse.get(&current) {
            for predecessor in predecessors {
                if !distances.contains_key(predecessor) {
                    distances.insert(predecessor.clone(), distance.saturating_add(1));
                    queue.push_back(predecessor.clone());
                }
            }
        }
    }
    let mut best_entry: Option<(u32, String)> = None;
    for entry in entry_sources {
        if let Some(&distance) = distances.get(entry) {
            let candidate = (distance, entry.clone());
            if best_entry
                .as_ref()
                .is_none_or(|current| candidate < *current)
            {
                best_entry = Some(candidate);
            }
        }
    }
    let (_, mut current) = best_entry?;
    let mut path = vec![current.clone()];
    while current != sink_id {
        let current_distance = *distances.get(&current)?;
        let next = adjacency
            .get(&current)?
            .iter()
            .find(|neighbor| {
                distances
                    .get(*neighbor)
                    .is_some_and(|&distance| distance + 1 == current_distance)
            })?
            .clone();
        current = next;
        path.push(current.clone());
    }
    Some(path)
}

fn alternate_dag_path_counts(
    graph: &Graph,
    entry_sources: &BTreeSet<String>,
    sink_xrefs: &[SinkXref],
    matched_sinks: &BTreeSet<String>,
) -> BTreeMap<String, (u64, bool)> {
    let mut scc_by_node: BTreeMap<&str, String> = BTreeMap::new();
    for node in &graph.nodes {
        if node.kind == "function" {
            if let Some(scc_id) = &node.scc_id {
                scc_by_node.insert(node.id.as_str(), scc_id.clone());
            }
        }
    }
    for scc in &graph.sccs {
        for member in &scc.members {
            scc_by_node.insert(member.as_str(), scc.id.clone());
        }
    }
    let mut scc_ids: BTreeSet<String> = graph.sccs.iter().map(|scc| scc.id.clone()).collect();
    for scc_id in scc_by_node.values() {
        scc_ids.insert(scc_id.clone());
    }
    let mut adjacency: BTreeMap<String, BTreeSet<String>> = scc_ids
        .iter()
        .map(|id| (id.clone(), BTreeSet::new()))
        .collect();
    for edge in &graph.condensation_edges {
        if edge.from_id != edge.to_id {
            adjacency
                .entry(edge.from_id.clone())
                .or_default()
                .insert(edge.to_id.clone());
            adjacency.entry(edge.to_id.clone()).or_default();
        }
    }
    let mut indegree: BTreeMap<String, usize> =
        adjacency.keys().map(|id| (id.clone(), 0)).collect();
    for targets in adjacency.values() {
        for target in targets {
            *indegree.entry(target.clone()).or_default() += 1;
        }
    }
    let mut ready: BTreeSet<String> = indegree
        .iter()
        .filter(|(_, &degree)| degree == 0)
        .map(|(id, _)| id.clone())
        .collect();
    let mut topo = Vec::with_capacity(adjacency.len());
    while let Some(current) = ready.iter().next().cloned() {
        ready.remove(&current);
        topo.push(current.clone());
        if let Some(targets) = adjacency.get(&current) {
            for target in targets {
                if let Some(degree) = indegree.get_mut(target) {
                    *degree = degree.saturating_sub(1);
                    if *degree == 0 {
                        ready.insert(target.clone());
                    }
                }
            }
        }
    }
    let mut ways: BTreeMap<String, (u64, bool)> = adjacency
        .keys()
        .map(|id| (id.clone(), (0, false)))
        .collect();
    let mut entry_sccs: BTreeSet<String> = BTreeSet::new();
    for entry in entry_sources {
        if let Some(scc_id) = scc_by_node.get(entry.as_str()) {
            entry_sccs.insert(scc_id.clone());
        }
    }
    for scc_id in &entry_sccs {
        ways.insert(scc_id.clone(), (1, false));
    }
    for current in topo {
        let (current_ways, current_saturated) = ways.get(&current).copied().unwrap_or((0, false));
        if current_ways == 0 && !current_saturated {
            continue;
        }
        let targets = adjacency.get(&current).cloned().unwrap_or_default();
        for target in targets {
            let (target_ways, target_saturated) = ways.get(&target).copied().unwrap_or((0, false));
            let (sum, saturated) = cap_add_u64(
                target_ways,
                target_saturated,
                current_ways,
                current_saturated,
            );
            ways.insert(target, (sum, saturated));
        }
    }

    let mut sink_targets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for sink in matched_sinks {
        sink_targets.entry(sink.clone()).or_default();
    }
    for xref in sink_xrefs {
        if let Some(scc_id) = scc_by_node.get(xref.from_app_id.as_str()) {
            sink_targets
                .entry(xref.sink_id.clone())
                .or_default()
                .insert(scc_id.clone());
        }
    }
    let mut counts = BTreeMap::new();
    for (sink_id, target_sccs) in sink_targets {
        let mut total = 0u64;
        let mut saturated = false;
        for scc_id in target_sccs {
            if let Some(&(count, is_saturated)) = ways.get(&scc_id) {
                let (sum, is_sat) = cap_add_u64(total, saturated, count, is_saturated);
                total = sum;
                saturated = is_sat;
            }
        }
        counts.insert(sink_id, (total, saturated));
    }
    counts
}

impl FocusAnalysis {
    fn build(
        graph: &Graph,
        nodes_by_id: &BTreeMap<&str, &GraphNode>,
        focus_categories: &[String],
        requested_sinks: &[String],
    ) -> Self {
        let active = !focus_categories.is_empty() || !requested_sinks.is_empty();
        let mut matched_sinks = BTreeSet::new();
        let mut category_matches = Vec::new();
        for category in focus_categories {
            let mut matched_sink_ids: Vec<String> = graph
                .nodes
                .iter()
                .filter(|node| node.kind == "import" && categorize_import(node) == *category)
                .map(|node| node.id.clone())
                .collect();
            matched_sink_ids.sort();
            matched_sink_ids.dedup();
            matched_sinks.extend(matched_sink_ids.iter().cloned());
            category_matches.push(FocusCategoryMatch {
                category: category.clone(),
                matched_sink_ids,
            });
        }
        matched_sinks.extend(requested_sinks.iter().cloned());

        let mut function_out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for node in &graph.nodes {
            if node.kind == "function" {
                function_out.entry(node.id.clone()).or_default();
            }
        }
        let mut reverse_predecessors: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut thunk_callers: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
        for edge in &graph.edges {
            let Some(from) = nodes_by_id.get(edge.from_id.as_str()) else {
                continue;
            };
            let Some(to) = nodes_by_id.get(edge.to_id.as_str()) else {
                continue;
            };
            if is_call_like_kind(&edge.kind) && from.kind == "function" && to.kind == "function" {
                function_out
                    .entry(from.id.clone())
                    .or_default()
                    .insert(to.id.clone());
            }
            if from.kind != "function" {
                continue;
            }
            if is_call_like_kind(&edge.kind)
                && from.noise == "app"
                && to.kind == "function"
                && to.noise == "thunk"
            {
                thunk_callers
                    .entry(to.id.clone())
                    .or_default()
                    .insert((from.id.clone(), edge.kind.clone()));
            }
            if to.kind == "function" && is_call_like_kind(&edge.kind) {
                reverse_predecessors
                    .entry(to.id.clone())
                    .or_default()
                    .insert(from.id.clone());
            }
            if matched_sinks.contains(&to.id) {
                reverse_predecessors
                    .entry(to.id.clone())
                    .or_default()
                    .insert(from.id.clone());
            }
        }

        let sink_distance = bfs_distances(&matched_sinks, &reverse_predecessors);

        let mut entry_sources: BTreeSet<String> = graph
            .nodes
            .iter()
            .filter(|node| node.kind == "function" && node.is_entry)
            .map(|node| node.id.clone())
            .collect();
        if entry_sources.is_empty() {
            entry_sources = graph
                .nodes
                .iter()
                .filter(|node| node.kind == "function" && node.is_export)
                .map(|node| node.id.clone())
                .collect();
        }
        let entry_distance = bfs_distances(&entry_sources, &function_out);

        let mut sink_xrefs_set = BTreeSet::new();
        for edge in &graph.edges {
            if !matched_sinks.contains(&edge.to_id) {
                continue;
            }
            let Some(from) = nodes_by_id.get(edge.from_id.as_str()) else {
                continue;
            };
            if from.kind != "function" {
                continue;
            }
            if from.noise == "app" {
                sink_xrefs_set.insert(SinkXref {
                    from_app_id: from.id.clone(),
                    sink_id: edge.to_id.clone(),
                    via_thunk: None,
                    kind: edge.kind.clone(),
                });
            } else if from.noise == "thunk" {
                if let Some(callers) = thunk_callers.get(&from.id) {
                    for (app_id, call_kind) in callers {
                        sink_xrefs_set.insert(SinkXref {
                            from_app_id: app_id.clone(),
                            sink_id: edge.to_id.clone(),
                            via_thunk: Some(from.id.clone()),
                            kind: call_kind.clone(),
                        });
                    }
                }
            }
        }
        let sink_xrefs: Vec<SinkXref> = sink_xrefs_set.into_iter().collect();

        let (adjacency, edge_map) = collapsed_call_adjacency(graph, nodes_by_id, &matched_sinks);
        let alternate_counts =
            alternate_dag_path_counts(graph, &entry_sources, &sink_xrefs, &matched_sinks);
        let mut reserved_path_edges: BTreeSet<GraphEdge> = BTreeSet::new();
        let mut sink_paths = Vec::with_capacity(matched_sinks.len());
        for sink_id in &matched_sinks {
            let shortest_path = shortest_path_to_sink(sink_id, &entry_sources, &adjacency);
            let shortest_path_len = shortest_path
                .as_ref()
                .map(|path| path.len().saturating_sub(1));
            let mut path_edges: BTreeSet<(String, String, String)> = BTreeSet::new();
            let mut path_app_nodes: BTreeSet<String> = BTreeSet::new();
            if let Some(path) = &shortest_path {
                for id in path {
                    if nodes_by_id
                        .get(id.as_str())
                        .is_some_and(|node| node.kind == "function" && node.noise == "app")
                    {
                        path_app_nodes.insert(id.clone());
                    }
                }
                for pair in path.windows(2) {
                    if let Some(raw_edges) = edge_map.get(&(pair[0].clone(), pair[1].clone())) {
                        reserved_path_edges.extend(raw_edges.iter().cloned());
                        for edge in raw_edges {
                            path_edges.insert((
                                edge.from_id.clone(),
                                edge.to_id.clone(),
                                edge.kind.clone(),
                            ));
                        }
                    }
                }
            }
            let (alternate_dag_paths, alternate_dag_paths_saturated) =
                alternate_counts.get(sink_id).copied().unwrap_or((0, false));
            sink_paths.push(SinkPathInfo {
                sink_id: sink_id.clone(),
                shortest_path,
                shortest_path_len,
                path_edges: path_edges.into_iter().collect(),
                path_app_nodes: path_app_nodes.into_iter().collect(),
                alternate_dag_paths,
                alternate_dag_paths_saturated,
            });
        }

        Self {
            active,
            matched_sinks,
            category_matches,
            sink_xrefs,
            sink_paths,
            reserved_path_edges: reserved_path_edges.into_iter().collect(),
            sink_distance,
            entry_distance,
        }
    }

    fn sink_records(
        &self,
        included_edges: &BTreeSet<(String, String, String)>,
        included_nodes: &BTreeSet<String>,
    ) -> Vec<SinkRecord> {
        let mut xrefs_by_sink: BTreeMap<&str, Vec<&SinkXref>> = BTreeMap::new();
        for xref in &self.sink_xrefs {
            xrefs_by_sink
                .entry(xref.sink_id.as_str())
                .or_default()
                .push(xref);
        }
        self.sink_paths
            .iter()
            .map(|info| {
                let xrefs = xrefs_by_sink
                    .get(info.sink_id.as_str())
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let total_xrefs = xrefs.len();
                let included_xrefs = xrefs
                    .iter()
                    .filter(|xref| sink_xref_included(xref, included_edges))
                    .count();
                let path_status = if info.shortest_path.is_none() {
                    SinkPathStatus::UnreachableFromEntry
                } else if info
                    .path_edges
                    .iter()
                    .all(|edge| included_edges.contains(edge))
                    && info
                        .path_app_nodes
                        .iter()
                        .all(|id| included_nodes.contains(id))
                {
                    SinkPathStatus::Included
                } else {
                    SinkPathStatus::BudgetStarved
                };
                SinkRecord {
                    sink_id: info.sink_id.clone(),
                    total_xrefs,
                    included_xrefs,
                    omitted_xrefs: total_xrefs.saturating_sub(included_xrefs),
                    path_status,
                    reachable_from_entry: info.shortest_path.is_some(),
                    shortest_path: info.shortest_path.clone(),
                    shortest_path_len: info.shortest_path_len,
                    alternate_dag_paths: info.alternate_dag_paths,
                    alternate_dag_paths_saturated: info.alternate_dag_paths_saturated,
                    alternate_dag_paths_kind: "condensation_dag".to_string(),
                    alternate_dag_paths_cap: ALTERNATE_DAG_PATH_CAP,
                }
            })
            .collect()
    }

    fn sink_section_lines(
        &self,
        included_edges: &BTreeSet<(String, String, String)>,
        included_nodes: &BTreeSet<String>,
    ) -> Vec<String> {
        if !self.active || self.sink_paths.is_empty() {
            return Vec::new();
        }
        self.sink_records(included_edges, included_nodes)
            .iter()
            .map(sink_record_line)
            .collect()
    }

    fn reserved_path_app_nodes(&self, nodes_by_id: &BTreeMap<&str, &GraphNode>) -> Vec<String> {
        if !self.active {
            return Vec::new();
        }
        let mut ids = BTreeSet::new();
        for info in &self.sink_paths {
            if let Some(path) = &info.shortest_path {
                for id in path {
                    if nodes_by_id
                        .get(id.as_str())
                        .is_some_and(|node| node.kind == "function" && node.noise == "app")
                    {
                        ids.insert(id.clone());
                    }
                }
            }
        }
        let mut ids: Vec<String> = ids.into_iter().collect();
        ids.sort_by(|a, b| {
            self.skeleton_key(a)
                .cmp(&self.skeleton_key(b))
                .then_with(|| a.cmp(b))
        });
        ids
    }

    fn slice_rank(&self, id: &str) -> u8 {
        if !self.active {
            return 0;
        }
        match self.sink_distance.get(id) {
            Some(_) if self.entry_distance.contains_key(id) => 0,
            Some(_) => 1,
            None => 2,
        }
    }

    fn skeleton_key(&self, id: &str) -> (u8, u32, u32) {
        if !self.active {
            return (0, 0, 0);
        }
        match self.sink_distance.get(id) {
            Some(&sink_distance) => {
                let tier = if self.entry_distance.contains_key(id) {
                    0
                } else {
                    1
                };
                let entry_distance = self.entry_distance.get(id).copied().unwrap_or(u32::MAX);
                (tier, sink_distance, entry_distance)
            }
            None => (2, u32::MAX, u32::MAX),
        }
    }

    fn preserved_sink_edges_from(
        &self,
        graph: &Graph,
        nodes_by_id: &BTreeMap<&str, &GraphNode>,
        app_id: &str,
    ) -> Vec<GraphEdge> {
        if !self.active || self.matched_sinks.is_empty() {
            return Vec::new();
        }
        let mut edges = BTreeSet::new();
        for edge in &graph.edges {
            if edge.from_id != app_id {
                continue;
            }
            if self.matched_sinks.contains(&edge.to_id) {
                edges.insert(edge.clone());
                continue;
            }
            if !is_call_like_kind(&edge.kind) {
                continue;
            }
            let Some(target) = nodes_by_id.get(edge.to_id.as_str()) else {
                continue;
            };
            if target.kind == "function"
                && target.noise == "thunk"
                && graph.edges.iter().any(|candidate| {
                    candidate.from_id == target.id && self.matched_sinks.contains(&candidate.to_id)
                })
            {
                edges.insert(edge.clone());
            }
        }
        edges.into_iter().collect()
    }
}

fn canonicalize_focus_options(
    nodes_by_id: &BTreeMap<&str, &GraphNode>,
    options: &PlanOptions,
) -> Result<(Vec<String>, Vec<String>)> {
    let mut categories: Vec<String> = options.focus_categories.clone();
    categories.sort();
    categories.dedup();
    for category in &categories {
        if !IMPORT_CATEGORIES.contains(&category.as_str()) {
            bail!(
                "unknown focus category '{}'; valid categories: {}",
                category,
                IMPORT_CATEGORIES.join(", ")
            );
        }
    }
    let mut sinks: Vec<String> = options.sinks.clone();
    sinks.sort();
    sinks.dedup();
    for sink in &sinks {
        if !nodes_by_id.contains_key(sink.as_str()) {
            bail!("unknown sink node '{sink}'");
        }
    }
    Ok((categories, sinks))
}

fn full_representation(id: &str) -> PlanRepresentation {
    PlanRepresentation {
        id: id.to_string(),
        representation: "full".to_string(),
        excerpt_lines: None,
        estimated_tokens: None,
        digest_sha256: None,
        digest_callee_count: None,
        digest_string_count: None,
    }
}

fn body_text_for_digest(body: Option<&BodyRecord>) -> String {
    body.map(|record| split_zword_headers(&record.text).1)
        .unwrap_or_default()
}

fn node_prefix_for_estimate(node: &GraphNode, body: Option<&BodyRecord>) -> String {
    let status = body
        .map(|record| record.status.clone())
        .filter(|status| !status.is_empty())
        .unwrap_or_else(|| node.status.clone());
    let mut out = format!(
        "### `{}` — {} [status: {}]\n- scc: `{}`\n- relevance: {}\n- token_count: {}\n- topo_order: {}\n",
        node.id,
        quote_untrusted_inline(&node.name),
        status,
        node.scc_id.as_deref().unwrap_or("-"),
        node.relevance,
        node.token_count,
        node.topo_order,
    );
    if !node.library_provenance.is_empty() {
        out.push_str(&format!(
            "- library_provenance: `{}`\n",
            node.library_provenance
        ));
    }
    if let Some(body) = body {
        for assume in &body.assumes {
            out.push_str(&format!(
                "- // assumes: {}\n",
                quote_untrusted_inline(assume)
            ));
        }
    }
    out
}

fn digest_node_cost(
    graph: &Graph,
    node: &GraphNode,
    bodies: &BTreeMap<String, BodyRecord>,
    excerpt_lines: usize,
    tokenizer: &dyn Tokenizer,
) -> usize {
    let body = bodies.get(&node.id);
    let body_text = body_text_for_digest(body);
    let digest = build_digest_body(graph, node, &body_text, excerpt_lines);
    tokenizer.count_tokens(&node_prefix_for_estimate(node, body))
        + tokenizer.count_tokens(&digest)
        + DIGEST_BUDGET_SAFETY_TOKENS
}

fn stub_node_cost(
    node: &GraphNode,
    bodies: &BTreeMap<String, BodyRecord>,
    tokenizer: &dyn Tokenizer,
) -> usize {
    let body = bodies.get(&node.id);
    tokenizer.count_tokens(&node_prefix_for_estimate(node, body))
        + tokenizer.count_tokens(render_stub_body())
        + 8
}

fn full_node_cost_exact(
    node: &GraphNode,
    bodies: &BTreeMap<String, BodyRecord>,
    tokenizer: &dyn Tokenizer,
) -> usize {
    let body = bodies.get(&node.id);
    let body_text = body_text_for_digest(body);
    let rendered = render_untrusted_value("body", &node.id, &body_text);
    tokenizer.count_tokens(&node_prefix_for_estimate(node, body))
        + tokenizer.count_tokens(&rendered)
        + 8
}

fn representation_node_cost_with_model(
    graph: &Graph,
    node: &GraphNode,
    bodies: &BTreeMap<String, BodyRecord>,
    representation: &PlanRepresentation,
    tokenizer: &dyn Tokenizer,
    exact_full: bool,
) -> usize {
    match representation.representation.as_str() {
        "digest" => digest_node_cost(
            graph,
            node,
            bodies,
            representation.excerpt_lines.unwrap_or(0),
            tokenizer,
        ),
        "stub" => stub_node_cost(node, bodies, tokenizer),
        _ if exact_full => full_node_cost_exact(node, bodies, tokenizer),
        _ => node.token_count + NODE_RENDER_OVERHEAD_TOKENS,
    }
}

fn representation_node_cost(
    graph: &Graph,
    node: &GraphNode,
    bodies: &BTreeMap<String, BodyRecord>,
    representation: &PlanRepresentation,
    tokenizer: &dyn Tokenizer,
) -> usize {
    representation_node_cost_with_model(graph, node, bodies, representation, tokenizer, false)
}

fn max_digest_lines_for_allowance(
    graph: &Graph,
    node: &GraphNode,
    bodies: &BTreeMap<String, BodyRecord>,
    allowance: usize,
    tokenizer: &dyn Tokenizer,
) -> Option<usize> {
    let total_lines = bodies
        .get(&node.id)
        .map(|record| decompiled_body_line_count(&record.text))
        .unwrap_or(0);
    if digest_node_cost(graph, node, bodies, 0, tokenizer) > allowance {
        return None;
    }
    let mut low = 0usize;
    let mut high = total_lines;
    while low < high {
        let mid = low + (high - low).div_ceil(2);
        if digest_node_cost(graph, node, bodies, mid, tokenizer) <= allowance {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    Some(low)
}

fn select_representation_for_allowance(
    graph: &Graph,
    node: &GraphNode,
    bodies: &BTreeMap<String, BodyRecord>,
    allowance: usize,
    tokenizer: &dyn Tokenizer,
) -> Option<PlanRepresentation> {
    if node.token_count + NODE_RENDER_OVERHEAD_TOKENS <= allowance {
        return Some(full_representation(&node.id));
    }
    if let Some(lines) = max_digest_lines_for_allowance(graph, node, bodies, allowance, tokenizer) {
        return Some(PlanRepresentation {
            id: node.id.clone(),
            representation: "digest".to_string(),
            excerpt_lines: Some(lines),
            estimated_tokens: None,
            digest_sha256: None,
            digest_callee_count: None,
            digest_string_count: None,
        });
    }
    if stub_node_cost(node, bodies, tokenizer) <= allowance {
        return Some(PlanRepresentation {
            id: node.id.clone(),
            representation: "stub".to_string(),
            excerpt_lines: None,
            estimated_tokens: None,
            digest_sha256: None,
            digest_callee_count: None,
            digest_string_count: None,
        });
    }
    None
}

pub fn build_plan(
    graph: &Graph,
    bodies: &BTreeMap<String, BodyRecord>,
    budget: usize,
    seeds: &[String],
    tokenizer: &dyn Tokenizer,
) -> Result<Plan> {
    build_plan_with_mode(graph, bodies, budget, seeds, tokenizer, PlanMode::Auto)
}

pub fn build_plan_with_mode(
    graph: &Graph,
    bodies: &BTreeMap<String, BodyRecord>,
    budget: usize,
    seeds: &[String],
    tokenizer: &dyn Tokenizer,
    requested_mode: PlanMode,
) -> Result<Plan> {
    build_plan_with_options(
        graph,
        bodies,
        budget,
        seeds,
        tokenizer,
        &PlanOptions {
            mode: requested_mode,
            ..PlanOptions::default()
        },
    )
}

pub fn build_plan_with_options(
    graph: &Graph,
    bodies: &BTreeMap<String, BodyRecord>,
    budget: usize,
    seeds: &[String],
    tokenizer: &dyn Tokenizer,
    options: &PlanOptions,
) -> Result<Plan> {
    build_plan_with_options_and_elf(graph, bodies, budget, seeds, tokenizer, options, None)
}

pub fn build_plan_with_options_and_elf(
    graph: &Graph,
    bodies: &BTreeMap<String, BodyRecord>,
    budget: usize,
    seeds: &[String],
    tokenizer: &dyn Tokenizer,
    options: &PlanOptions,
    elf: Option<&ElfImage>,
) -> Result<Plan> {
    let requested_mode = options.mode;
    let direction = options.direction;
    let style = options.style;
    if matches!(
        style,
        PromptStyle::Spec | PromptStyle::Mini | PromptStyle::Arch
    ) && requested_mode == PlanMode::MapReduce
    {
        bail!(
            "--style {} cannot be combined with --mode map-reduce",
            style.as_str()
        );
    }
    let hybrid_header_text = if style == PromptStyle::Hybrid {
        crate::spec::render_spec_body_with_elf(graph, bodies, true, elf)
    } else {
        String::new()
    };
    let hybrid_header_tokens = if style == PromptStyle::Hybrid {
        tokenizer.count_tokens(&hybrid_header_text) + 64
    } else {
        0
    };
    let planning_budget = budget.saturating_sub(hybrid_header_tokens);
    let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();

    let (focus_categories, requested_sinks) = canonicalize_focus_options(&nodes_by_id, options)?;
    let focus = FocusAnalysis::build(graph, &nodes_by_id, &focus_categories, &requested_sinks);

    let (requested_seeds, resolved_seeds) = resolve_requested_seeds(graph, &nodes_by_id, seeds)?;

    let full_step = make_full_step(graph);
    let full_cost = estimate_plan_step_with_bodies(graph, bodies, &full_step, tokenizer);

    if requested_mode == PlanMode::MapReduce {
        let adjusted_reduce_budget = options
            .reduce_budget
            .map(|value| value.saturating_sub(hybrid_header_tokens));
        let mut plan = build_map_reduce_plan(
            graph,
            bodies,
            (planning_budget, adjusted_reduce_budget),
            full_cost,
            direction,
            (requested_seeds, resolved_seeds),
            tokenizer,
        )?;
        plan.budget = budget;
        plan.reduce_budget = Some(options.reduce_budget.unwrap_or(budget));
        plan.style = style.as_str().to_string();
        plan.focus_categories = focus_categories;
        plan.sinks = requested_sinks;
        finalize_pruning_accounting(&mut plan, graph, &focus);
        enrich_representation_metadata(graph, bodies, tokenizer, &mut plan);
        apply_style_token_estimates(&mut plan, graph, bodies, style, tokenizer, elf);
        return Ok(plan);
    }

    let (mode, mut step, estimated_tokens) = match requested_mode {
        PlanMode::Auto => {
            if full_cost <= planning_budget {
                ("full", full_step, full_cost)
            } else if !resolved_seeds.is_empty() {
                let step = make_slice_step(
                    graph,
                    bodies,
                    &resolved_seeds,
                    direction,
                    &focus,
                    planning_budget,
                    tokenizer,
                );
                let estimate = estimate_plan_step_with_bodies(graph, bodies, &step, tokenizer);
                ("slice", step, estimate)
            } else {
                let step = make_skeleton_step(graph, bodies, &focus, planning_budget, tokenizer);
                let estimate = estimate_plan_step_with_bodies(graph, bodies, &step, tokenizer);
                ("skeleton", step, estimate)
            }
        }
        PlanMode::Full => {
            if full_cost > planning_budget {
                bail!(
                    "full mode requires at least {} tokens (minimum budget {})",
                    full_cost.saturating_add(hybrid_header_tokens),
                    full_cost.saturating_add(hybrid_header_tokens)
                );
            }
            ("full", full_step, full_cost)
        }
        PlanMode::Slice => {
            if resolved_seeds.is_empty() {
                bail!("slice mode requires at least one --seed");
            }
            let step = make_slice_step(
                graph,
                bodies,
                &resolved_seeds,
                direction,
                &focus,
                planning_budget,
                tokenizer,
            );
            let estimate = estimate_plan_step_with_bodies(graph, bodies, &step, tokenizer);
            ("slice", step, estimate)
        }
        PlanMode::Skeleton => {
            let step = make_skeleton_step(graph, bodies, &focus, planning_budget, tokenizer);
            let estimate = estimate_plan_step_with_bodies(graph, bodies, &step, tokenizer);
            ("skeleton", step, estimate)
        }
        PlanMode::MapReduce => unreachable!(),
    };
    step.estimated_tokens = estimated_tokens;

    let mut plan = Plan {
        schema_version: 1,
        mode: mode.to_string(),
        style: style.as_str().to_string(),
        binary: graph.binary.clone(),
        tool: graph.tool.clone(),
        budget,
        reduce_budget: None,
        estimated_tokens,
        full_app_tokens: full_cost,
        direction: direction.as_str().to_string(),
        focus_categories,
        sinks: requested_sinks,
        pruning: PruningAccounting::default(),
        mini: None,
        requested_seeds,
        resolved_seeds,
        steps: vec![step],
    };
    finalize_pruning_accounting(&mut plan, graph, &focus);
    enrich_representation_metadata(graph, bodies, tokenizer, &mut plan);
    if style == PromptStyle::Mini {
        plan.mini = Some(crate::mini::build_accounting(
            graph,
            bodies,
            options.keep_unreachable,
        ));
    }
    apply_style_token_estimates(&mut plan, graph, bodies, style, tokenizer, elf);
    Ok(plan)
}

fn apply_style_token_estimates(
    plan: &mut Plan,
    graph: &Graph,
    bodies: &BTreeMap<String, BodyRecord>,
    style: PromptStyle,
    tokenizer: &dyn Tokenizer,
    elf: Option<&ElfImage>,
) {
    match style {
        PromptStyle::Code => {}
        PromptStyle::Spec => {
            let body = crate::spec::render_spec_body_with_elf(graph, bodies, true, elf);
            let estimate = tokenizer.count_tokens(&body) + 320;
            if let Some(step) = plan.steps.first_mut() {
                step.estimated_tokens = estimate;
            }
            plan.estimated_tokens = estimate;
        }
        PromptStyle::Hybrid => {
            let header = crate::spec::render_spec_body_with_elf(graph, bodies, true, elf);
            let header_tokens = tokenizer.count_tokens(&header) + 8;
            for step in &mut plan.steps {
                step.estimated_tokens = step.estimated_tokens.saturating_add(header_tokens);
            }
            plan.estimated_tokens = plan.steps.iter().map(|step| step.estimated_tokens).sum();
        }
        PromptStyle::Mini => {
            let rendered = crate::mini::render_prompt(graph, bodies, plan);
            let estimate = tokenizer.count_tokens(&rendered);
            if let Some(step) = plan.steps.first_mut() {
                step.estimated_tokens = estimate;
            }
            plan.estimated_tokens = estimate;
        }
        PromptStyle::Arch => {
            let arch = crate::arch::build_arch(graph, bodies, plan);
            let rendered = crate::arch::render_prompt(&arch);
            let estimate = tokenizer.count_tokens(&rendered);
            if let Some(step) = plan.steps.first_mut() {
                step.estimated_tokens = estimate;
            }
            plan.estimated_tokens = estimate;
        }
    }
}

fn body_sort_key(node: &GraphNode) -> (u32, u64, String) {
    (
        node.topo_order,
        node.address.unwrap_or(u64::MAX),
        node.id.clone(),
    )
}

fn sorted_app_functions_by_render(graph: &Graph) -> Vec<&GraphNode> {
    let mut nodes: Vec<&GraphNode> = graph
        .nodes
        .iter()
        .filter(|node| node.kind == "function" && node.noise == "app")
        .collect();
    nodes.sort_by_key(|node| body_sort_key(node));
    nodes
}

fn all_entries(graph: &Graph) -> Vec<String> {
    let mut ids: Vec<String> = graph
        .nodes
        .iter()
        .filter(|node| node.kind == "function" && node.is_entry)
        .map(|node| node.id.clone())
        .collect();
    ids.sort();
    ids
}

fn all_exports(graph: &Graph) -> Vec<String> {
    let mut ids: Vec<String> = graph
        .nodes
        .iter()
        .filter(|node| node.kind == "function" && node.is_export)
        .map(|node| node.id.clone())
        .collect();
    ids.sort();
    ids
}

fn app_entries(graph: &Graph) -> Vec<String> {
    let mut ids: Vec<String> = graph
        .nodes
        .iter()
        .filter(|node| node.kind == "function" && node.noise == "app" && node.is_entry)
        .map(|node| node.id.clone())
        .collect();
    ids.sort();
    ids
}

fn app_exports(graph: &Graph) -> Vec<String> {
    let mut ids: Vec<String> = graph
        .nodes
        .iter()
        .filter(|node| node.kind == "function" && node.noise == "app" && node.is_export)
        .map(|node| node.id.clone())
        .collect();
    ids.sort();
    ids
}

fn all_string_ids(graph: &Graph) -> Vec<String> {
    let mut ids: Vec<String> = graph
        .nodes
        .iter()
        .filter(|node| node.kind == "string")
        .map(|node| node.id.clone())
        .collect();
    ids.sort();
    ids
}

fn categorize_import(node: &GraphNode) -> String {
    if !node.category.trim().is_empty() {
        return node.category.trim().to_string();
    }
    classify_import(&node.name).to_string()
}

fn import_groups(graph: &Graph, allowed: Option<&BTreeSet<String>>) -> Vec<ImportGroup> {
    let mut by_category: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in &graph.nodes {
        if node.kind != "import" {
            continue;
        }
        if let Some(allowed) = allowed {
            if !allowed.contains(&node.id) {
                continue;
            }
        }
        by_category
            .entry(categorize_import(node))
            .or_default()
            .push(node.id.clone());
    }
    by_category
        .into_iter()
        .map(|(category, mut ids)| {
            ids.sort();
            ids.dedup();
            let count = ids.len();
            ImportGroup {
                category,
                count,
                ids,
            }
        })
        .collect()
}

fn make_full_step(graph: &Graph) -> PlanStep {
    let node_ids: Vec<String> = sorted_app_functions_by_render(graph)
        .into_iter()
        .map(|node| node.id.clone())
        .collect();
    let edges: Vec<PlanEdge> = graph.edges.iter().map(PlanEdge::from_graph).collect();
    let representations = node_ids.iter().map(|id| full_representation(id)).collect();
    PlanStep {
        step_id: "001".to_string(),
        title: "Full app graph".to_string(),
        node_ids,
        representations,
        estimated_tokens: 0,
        depends_on: Vec::new(),
        leaf_step_ids: Vec::new(),
        entrypoint_ids: all_entries(graph),
        export_ids: all_exports(graph),
        import_groups: import_groups(graph, None),
        key_string_ids: all_string_ids(graph),
        edges,
        edge_stubs: Vec::new(),
        top_edges: Vec::new(),
        hub_node_ids: Vec::new(),
        sink_section_lines: Vec::new(),
    }
}

fn app_call_adjacency(
    graph: &Graph,
) -> (
    BTreeMap<String, BTreeSet<String>>,
    BTreeMap<String, BTreeSet<String>>,
) {
    let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let mut outgoing_edges: BTreeMap<&str, Vec<&GraphEdge>> = BTreeMap::new();
    for edge in &graph.edges {
        if is_call_like_kind(&edge.kind) {
            outgoing_edges
                .entry(edge.from_id.as_str())
                .or_default()
                .push(edge);
        }
    }
    let mut forward: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for node in &graph.nodes {
        if node.kind == "function" && node.noise == "app" {
            forward.entry(node.id.clone()).or_default();
        }
    }
    let app_ids: Vec<String> = forward.keys().cloned().collect();
    for app_id in app_ids {
        let mut stack = vec![app_id.clone()];
        let mut visited: BTreeSet<String> = BTreeSet::new();
        visited.insert(app_id.clone());
        while let Some(current) = stack.pop() {
            if let Some(edges) = outgoing_edges.get(current.as_str()) {
                for edge in edges {
                    let Some(target) = nodes_by_id.get(edge.to_id.as_str()) else {
                        continue;
                    };
                    if target.kind != "function" {
                        continue;
                    }
                    if target.noise == "app" {
                        if target.id != app_id {
                            forward
                                .entry(app_id.clone())
                                .or_default()
                                .insert(target.id.clone());
                        }
                    } else if target.noise == "thunk" && visited.insert(target.id.clone()) {
                        stack.push(target.id.clone());
                    }
                }
            }
        }
    }
    let mut backward: BTreeMap<String, BTreeSet<String>> = forward
        .keys()
        .map(|id| (id.clone(), BTreeSet::new()))
        .collect();
    for (from, targets) in &forward {
        for to in targets {
            backward.entry(to.clone()).or_default().insert(from.clone());
        }
    }
    (forward, backward)
}

fn slice_neighbors(
    forward: &BTreeMap<String, BTreeSet<String>>,
    backward: &BTreeMap<String, BTreeSet<String>>,
    id: &str,
    direction: PlanDirection,
) -> BTreeSet<String> {
    let mut neighbors = BTreeSet::new();
    if matches!(direction, PlanDirection::Forward | PlanDirection::Both) {
        if let Some(next) = forward.get(id) {
            neighbors.extend(next.iter().cloned());
        }
    }
    if matches!(direction, PlanDirection::Backward | PlanDirection::Both) {
        if let Some(previous) = backward.get(id) {
            neighbors.extend(previous.iter().cloned());
        }
    }
    neighbors
}

fn compact_representation_for_allowance(
    graph: &Graph,
    node: &GraphNode,
    bodies: &BTreeMap<String, BodyRecord>,
    allowance: usize,
    tokenizer: &dyn Tokenizer,
) -> Option<PlanRepresentation> {
    let mut candidates: Vec<PlanRepresentation> = Vec::new();
    let full = full_representation(&node.id);
    if representation_node_cost(graph, node, bodies, &full, tokenizer) <= allowance {
        candidates.push(full);
    }
    let digest = PlanRepresentation {
        id: node.id.clone(),
        representation: "digest".to_string(),
        excerpt_lines: Some(0),
        estimated_tokens: None,
        digest_sha256: None,
        digest_callee_count: None,
        digest_string_count: None,
    };
    if digest_node_cost(graph, node, bodies, 0, tokenizer) <= allowance {
        candidates.push(digest);
    }
    let stub = PlanRepresentation {
        id: node.id.clone(),
        representation: "stub".to_string(),
        excerpt_lines: None,
        estimated_tokens: None,
        digest_sha256: None,
        digest_callee_count: None,
        digest_string_count: None,
    };
    if stub_node_cost(node, bodies, tokenizer) <= allowance {
        candidates.push(stub);
    }
    candidates.into_iter().min_by_key(|candidate| {
        (
            representation_node_cost(graph, node, bodies, candidate, tokenizer),
            match candidate.representation.as_str() {
                "full" => 0u8,
                "digest" => 1,
                _ => 2,
            },
        )
    })
}

fn included_edge_keys(edges: &[PlanEdge]) -> BTreeSet<(String, String, String)> {
    edges
        .iter()
        .map(|edge| (edge.from_id.clone(), edge.to_id.clone(), edge.kind.clone()))
        .collect()
}

fn make_slice_step(
    graph: &Graph,
    bodies: &BTreeMap<String, BodyRecord>,
    seeds: &[String],
    direction: PlanDirection,
    focus: &FocusAnalysis,
    budget: usize,
    tokenizer: &dyn Tokenizer,
) -> PlanStep {
    let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let (forward, backward) = app_call_adjacency(graph);
    let mut heap: BinaryHeap<Reverse<(u8, u32, i64, String)>> = BinaryHeap::new();
    let mut queued: BTreeSet<String> = BTreeSet::new();
    for seed in seeds {
        if let Some(node) = nodes_by_id.get(seed.as_str()) {
            queued.insert(seed.clone());
            heap.push(Reverse((
                focus.slice_rank(seed),
                0,
                -node.relevance,
                seed.clone(),
            )));
        }
    }

    let mut remaining = budget.saturating_sub(BASE_PROMPT_OVERHEAD_TOKENS);
    let mut selected: BTreeMap<String, PlanRepresentation> = BTreeMap::new();
    let mut included_order: Vec<String> = Vec::new();

    // Reserve compact representations for functions on shortest entry->sink
    // paths before expanding any large digest bodies.
    for id in focus.reserved_path_app_nodes(&nodes_by_id) {
        let Some(node) = nodes_by_id.get(id.as_str()) else {
            continue;
        };
        let Some(representation) =
            compact_representation_for_allowance(graph, node, bodies, remaining, tokenizer)
        else {
            continue;
        };
        let cost = representation_node_cost(graph, node, bodies, &representation, tokenizer);
        if cost > remaining {
            continue;
        }
        remaining -= cost;
        selected.insert(id.clone(), representation);
        included_order.push(id);
    }

    while let Some(Reverse((_, depth, _, id))) = heap.pop() {
        let Some(node) = nodes_by_id.get(id.as_str()) else {
            continue;
        };
        if let Some(existing) = selected.get(&id).cloned() {
            if existing.representation == "stub" {
                let existing_cost =
                    representation_node_cost(graph, node, bodies, &existing, tokenizer);
                let allowance = remaining.saturating_add(existing_cost);
                if let Some(upgraded) =
                    select_representation_for_allowance(graph, node, bodies, allowance, tokenizer)
                {
                    let upgraded_cost =
                        representation_node_cost(graph, node, bodies, &upgraded, tokenizer);
                    if upgraded_cost > existing_cost && upgraded_cost - existing_cost <= remaining {
                        remaining -= upgraded_cost - existing_cost;
                        selected.insert(id.clone(), upgraded);
                    }
                }
            }
        } else {
            let Some(representation) =
                select_representation_for_allowance(graph, node, bodies, remaining, tokenizer)
            else {
                continue;
            };
            let cost = representation_node_cost(graph, node, bodies, &representation, tokenizer);
            if cost > remaining {
                continue;
            }
            remaining -= cost;
            selected.insert(id.clone(), representation);
            included_order.push(id.clone());
        }
        for neighbor in slice_neighbors(&forward, &backward, &id, direction) {
            if queued.insert(neighbor.clone()) {
                if let Some(next_node) = nodes_by_id.get(neighbor.as_str()) {
                    heap.push(Reverse((
                        focus.slice_rank(&neighbor),
                        depth + 1,
                        -next_node.relevance,
                        neighbor.clone(),
                    )));
                }
            }
        }
    }

    fit_slice_step_to_budget(
        graph,
        bodies,
        selected,
        included_order,
        focus,
        budget,
        tokenizer,
    )
}

fn assemble_slice_step(graph: &Graph, selected: &BTreeMap<String, PlanRepresentation>) -> PlanStep {
    assemble_slice_step_with_reserved(graph, selected, &[], None)
}

fn assemble_slice_step_with_reserved(
    graph: &Graph,
    selected: &BTreeMap<String, PlanRepresentation>,
    reserved_edges: &[PlanEdge],
    focus: Option<&FocusAnalysis>,
) -> PlanStep {
    let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();

    let mut selected_nodes: Vec<&GraphNode> = selected
        .keys()
        .filter_map(|id| nodes_by_id.get(id.as_str()).copied())
        .collect();
    selected_nodes.sort_by_key(|node| body_sort_key(node));
    let node_ids: Vec<String> = selected_nodes.iter().map(|n| n.id.clone()).collect();
    let representations: Vec<PlanRepresentation> = node_ids
        .iter()
        .filter_map(|id| selected.get(id).cloned())
        .collect();

    let mut included_edges = BTreeSet::new();
    let mut stub_edges = BTreeSet::new();
    let mut referenced_imports = BTreeSet::new();
    let mut referenced_strings = BTreeSet::new();

    for edge in &graph.edges {
        let from_selected = selected.contains_key(&edge.from_id);
        let to_selected = selected.contains_key(&edge.to_id);
        if from_selected {
            let target_is_app_function = nodes_by_id
                .get(edge.to_id.as_str())
                .is_some_and(|node| node.kind == "function" && node.noise == "app");
            if to_selected || !target_is_app_function {
                included_edges.insert(PlanEdge::from_graph(edge));
                if let Some(target) = nodes_by_id.get(edge.to_id.as_str()) {
                    if target.kind == "import" {
                        referenced_imports.insert(target.id.clone());
                    } else if target.kind == "string" {
                        referenced_strings.insert(target.id.clone());
                    }
                }
            }
        }
        if is_call_like_kind(&edge.kind) && from_selected != to_selected {
            let endpoints_are_app_functions = nodes_by_id
                .get(edge.from_id.as_str())
                .is_some_and(|node| node.kind == "function" && node.noise == "app")
                && nodes_by_id
                    .get(edge.to_id.as_str())
                    .is_some_and(|node| node.kind == "function" && node.noise == "app");
            if endpoints_are_app_functions {
                let plan_edge = PlanEdge::from_graph(edge);
                if !included_edges.contains(&plan_edge) {
                    stub_edges.insert(plan_edge);
                }
            }
        }
    }
    for edge in reserved_edges {
        included_edges.insert(edge.clone());
        if let Some(target) = nodes_by_id.get(edge.to_id.as_str()) {
            if target.kind == "import" {
                referenced_imports.insert(target.id.clone());
            } else if target.kind == "string" {
                referenced_strings.insert(target.id.clone());
            }
        }
    }
    stub_edges.retain(|edge| !included_edges.contains(edge));

    let entrypoint_ids = selected_nodes
        .iter()
        .filter(|node| node.is_entry)
        .map(|node| node.id.clone())
        .collect();
    let export_ids = selected_nodes
        .iter()
        .filter(|node| node.is_export)
        .map(|node| node.id.clone())
        .collect();
    let key_string_ids = referenced_strings.into_iter().collect();
    let edges: Vec<PlanEdge> = included_edges.into_iter().collect();
    let included_nodes: BTreeSet<String> = selected.keys().cloned().collect();
    let sink_section_lines = focus
        .map(|focus| focus.sink_section_lines(&included_edge_keys(&edges), &included_nodes))
        .unwrap_or_default();

    PlanStep {
        step_id: "001".to_string(),
        title: "Seed slice".to_string(),
        node_ids,
        representations,
        estimated_tokens: 0,
        depends_on: Vec::new(),
        leaf_step_ids: Vec::new(),
        entrypoint_ids,
        export_ids,
        import_groups: import_groups(graph, Some(&referenced_imports)),
        key_string_ids,
        edges,
        edge_stubs: stub_edges.into_iter().collect(),
        top_edges: Vec::new(),
        hub_node_ids: Vec::new(),
        sink_section_lines,
    }
}

fn estimate_selected(
    graph: &Graph,
    bodies: &BTreeMap<String, BodyRecord>,
    selected: &BTreeMap<String, PlanRepresentation>,
    reserved_edges: &[PlanEdge],
    focus: Option<&FocusAnalysis>,
    tokenizer: &dyn Tokenizer,
) -> usize {
    let step = assemble_slice_step_with_reserved(graph, selected, reserved_edges, focus);
    estimate_plan_step_with_bodies(graph, bodies, &step, tokenizer)
}

fn fit_slice_step_to_budget(
    graph: &Graph,
    bodies: &BTreeMap<String, BodyRecord>,
    mut selected: BTreeMap<String, PlanRepresentation>,
    mut included_order: Vec<String>,
    focus: &FocusAnalysis,
    budget: usize,
    tokenizer: &dyn Tokenizer,
) -> PlanStep {
    let reserved_edges: Vec<PlanEdge> = focus
        .reserved_path_edges
        .iter()
        .map(PlanEdge::from_graph)
        .collect();
    let focus_for_estimate = focus.active.then_some(focus);
    // First shrink digest excerpts or drop nodes until the step fits.
    loop {
        let estimate = estimate_selected(
            graph,
            bodies,
            &selected,
            &reserved_edges,
            focus_for_estimate,
            tokenizer,
        );
        if estimate <= budget {
            break;
        }
        let mut adjusted = false;
        for id in included_order.iter().rev() {
            let Some(rep) = selected.get(id) else {
                continue;
            };
            if rep.representation != "digest" {
                continue;
            }
            let current = rep.excerpt_lines.unwrap_or(0);
            if current == 0 {
                continue;
            }
            let mut zero = rep.clone();
            zero.excerpt_lines = Some(0);
            let saved = selected.insert(id.clone(), zero);
            let at_zero = estimate_selected(
                graph,
                bodies,
                &selected,
                &reserved_edges,
                focus_for_estimate,
                tokenizer,
            );
            if at_zero > budget {
                // Keep excerpt at zero and let the outer loop remove/trim more.
                adjusted = true;
                break;
            }
            let mut low = 0usize;
            let mut high = current;
            while low < high {
                let mid = low + (high - low).div_ceil(2);
                let mut trial = saved.clone().expect("representation exists");
                trial.excerpt_lines = Some(mid);
                selected.insert(id.clone(), trial);
                if estimate_selected(
                    graph,
                    bodies,
                    &selected,
                    &reserved_edges,
                    focus_for_estimate,
                    tokenizer,
                ) <= budget
                {
                    low = mid;
                } else {
                    high = mid - 1;
                }
            }
            let mut chosen = saved.expect("representation exists");
            chosen.excerpt_lines = Some(low);
            selected.insert(id.clone(), chosen);
            adjusted = true;
            break;
        }
        if adjusted {
            continue;
        }
        let Some(removed) = included_order.pop() else {
            break;
        };
        selected.remove(&removed);
    }

    // Spend any leftover budget by expanding digest excerpts again.
    loop {
        let mut expanded = false;
        for id in included_order.clone() {
            let Some(rep) = selected.get(&id).cloned() else {
                continue;
            };
            if rep.representation != "digest" {
                continue;
            }
            let current = rep.excerpt_lines.unwrap_or(0);
            let total = bodies
                .get(&id)
                .map(|record| decompiled_body_line_count(&record.text))
                .unwrap_or(0);
            if current >= total {
                continue;
            }
            let mut low = current;
            let mut high = total;
            while low < high {
                let mid = low + (high - low).div_ceil(2);
                let mut trial = rep.clone();
                trial.excerpt_lines = Some(mid);
                selected.insert(id.clone(), trial);
                if estimate_selected(
                    graph,
                    bodies,
                    &selected,
                    &reserved_edges,
                    focus_for_estimate,
                    tokenizer,
                ) <= budget
                {
                    low = mid;
                } else {
                    high = mid - 1;
                }
            }
            let mut chosen = rep.clone();
            chosen.excerpt_lines = Some(low);
            selected.insert(id.clone(), chosen);
            if low > current {
                expanded = true;
            }
        }
        if !expanded {
            break;
        }
    }

    assemble_slice_step_with_reserved(graph, &selected, &reserved_edges, focus_for_estimate)
}

fn skeleton_key_strings(graph: &Graph) -> Vec<String> {
    let mut strings: Vec<&GraphNode> = graph
        .nodes
        .iter()
        .filter(|node| node.kind == "string")
        .collect();
    strings.sort_by(|a, b| b.in_degree.cmp(&a.in_degree).then_with(|| a.id.cmp(&b.id)));
    strings
        .into_iter()
        .take(SKELETON_KEY_STRING_LIMIT)
        .map(|node| node.id.clone())
        .collect()
}

fn skeleton_top_edges(graph: &Graph) -> Vec<PlanEdge> {
    let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let mut edges: Vec<&GraphEdge> = graph
        .edges
        .iter()
        .filter(|edge| {
            is_call_like_kind(&edge.kind)
                && nodes_by_id
                    .get(edge.from_id.as_str())
                    .is_some_and(|node| node.kind == "function" && node.noise == "app")
                && nodes_by_id
                    .get(edge.to_id.as_str())
                    .is_some_and(|node| node.kind == "function" && node.noise == "app")
        })
        .collect();
    edges.sort_by_key(|edge| {
        let from_rel = nodes_by_id
            .get(edge.from_id.as_str())
            .map(|node| node.relevance)
            .unwrap_or(0);
        let to_rel = nodes_by_id
            .get(edge.to_id.as_str())
            .map(|node| node.relevance)
            .unwrap_or(0);
        (
            Reverse(from_rel),
            Reverse(to_rel),
            edge.from_id.clone(),
            edge.to_id.clone(),
            edge.kind.clone(),
        )
    });
    edges.truncate(SKELETON_TOP_EDGE_LIMIT);
    edges.into_iter().map(PlanEdge::from_graph).collect()
}

fn refresh_sink_section_lines(step: &mut PlanStep, focus: &FocusAnalysis) {
    if !focus.active {
        step.sink_section_lines.clear();
        return;
    }
    let mut keys = included_edge_keys(&step.edges);
    keys.extend(included_edge_keys(&step.top_edges));
    let included_nodes: BTreeSet<String> = step.node_ids.iter().cloned().collect();
    step.sink_section_lines = focus.sink_section_lines(&keys, &included_nodes);
}

fn make_skeleton_step(
    graph: &Graph,
    bodies: &BTreeMap<String, BodyRecord>,
    focus: &FocusAnalysis,
    budget: usize,
    tokenizer: &dyn Tokenizer,
) -> PlanStep {
    let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let mut hubs: Vec<&GraphNode> = graph
        .nodes
        .iter()
        .filter(|node| node.kind == "function" && node.noise == "app")
        .collect();
    hubs.sort_by(|a, b| {
        focus
            .skeleton_key(&a.id)
            .cmp(&focus.skeleton_key(&b.id))
            .then_with(|| b.relevance.cmp(&a.relevance))
            .then_with(|| a.id.cmp(&b.id))
    });

    let reserved_edges: BTreeSet<PlanEdge> = focus
        .reserved_path_edges
        .iter()
        .map(PlanEdge::from_graph)
        .collect();
    let mut step = PlanStep {
        step_id: "001".to_string(),
        title: "Skeleton".to_string(),
        node_ids: Vec::new(),
        representations: Vec::new(),
        estimated_tokens: 0,
        depends_on: Vec::new(),
        leaf_step_ids: Vec::new(),
        entrypoint_ids: app_entries(graph),
        export_ids: app_exports(graph),
        import_groups: import_groups(graph, None),
        key_string_ids: skeleton_key_strings(graph),
        edges: reserved_edges.iter().cloned().collect(),
        edge_stubs: Vec::new(),
        top_edges: skeleton_top_edges(graph),
        hub_node_ids: Vec::new(),
        sink_section_lines: Vec::new(),
    };

    // Reserve compact representations for functions on shortest entry->sink
    // paths before trimming fixed sections or expanding large digest bodies.
    let mut selected_index: BTreeMap<String, usize> = BTreeMap::new();
    for id in focus.reserved_path_app_nodes(&nodes_by_id) {
        let Some(node) = nodes_by_id.get(id.as_str()) else {
            continue;
        };
        let Some(representation) =
            compact_representation_for_allowance(graph, node, bodies, budget, tokenizer)
        else {
            continue;
        };
        let idx = step.node_ids.len();
        step.node_ids.push(id.clone());
        step.hub_node_ids.push(id.clone());
        step.representations.push(representation);
        selected_index.insert(id, idx);
    }
    refresh_sink_section_lines(&mut step, focus);

    let reserve_for_hubs = budget / 4;
    let fixed_limit = budget
        .saturating_sub(reserve_for_hubs)
        .saturating_add(PRUNING_SUMMARY_RESERVE_TOKENS);
    trim_fixed_sections(
        graph,
        bodies,
        &mut step,
        tokenizer,
        fixed_limit,
        &focus.matched_sinks,
    );

    let fixed_estimate = estimate_plan_step_with_bodies(graph, bodies, &step, tokenizer);
    let mut remaining = budget.saturating_sub(fixed_estimate);
    for hub in hubs {
        if let Some(&idx) = selected_index.get(&hub.id) {
            let current = step.representations[idx].clone();
            if current.representation == "stub" {
                let existing_cost =
                    representation_node_cost(graph, hub, bodies, &current, tokenizer);
                let allowance = remaining.saturating_add(existing_cost);
                if let Some(upgraded) =
                    select_representation_for_allowance(graph, hub, bodies, allowance, tokenizer)
                {
                    let upgraded_cost =
                        representation_node_cost(graph, hub, bodies, &upgraded, tokenizer);
                    if upgraded_cost > existing_cost && upgraded_cost - existing_cost <= remaining {
                        remaining -= upgraded_cost - existing_cost;
                        step.representations[idx] = upgraded;
                    }
                }
            }
            continue;
        }
        let Some(representation) =
            select_representation_for_allowance(graph, hub, bodies, remaining, tokenizer)
        else {
            continue;
        };
        let cost = representation_node_cost(graph, hub, bodies, &representation, tokenizer);
        if cost > remaining {
            continue;
        }
        remaining -= cost;
        let idx = step.node_ids.len();
        step.hub_node_ids.push(hub.id.clone());
        step.node_ids.push(hub.id.clone());
        step.representations.push(representation);
        selected_index.insert(hub.id.clone(), idx);
    }

    if focus.active {
        let mut focus_edges: BTreeSet<PlanEdge> = reserved_edges.clone();
        for id in &step.node_ids {
            for edge in focus.preserved_sink_edges_from(graph, &nodes_by_id, id) {
                focus_edges.insert(PlanEdge::from_graph(&edge));
            }
        }
        step.edges = focus_edges.into_iter().collect();
    }
    refresh_sink_section_lines(&mut step, focus);

    let mut estimate = estimate_plan_step_with_bodies(graph, bodies, &step, tokenizer);
    while estimate > budget {
        let mut changed = false;
        if let Some(last) = step.representations.last() {
            if last.representation == "digest" && last.excerpt_lines.unwrap_or(0) > 0 {
                let last_idx = step.representations.len() - 1;
                let current = last.excerpt_lines.unwrap_or(0);
                let mut low = 0usize;
                let mut high = current;
                while low < high {
                    let mid = low + (high - low).div_ceil(2);
                    let mut trial = step.clone();
                    trial.representations[last_idx].excerpt_lines = Some(mid);
                    if estimate_plan_step_with_bodies(graph, bodies, &trial, tokenizer) <= budget {
                        low = mid;
                    } else {
                        high = mid - 1;
                    }
                }
                step.representations[last_idx].excerpt_lines = Some(low);
                changed = true;
            }
        }
        if !changed {
            if let Some(popped_id) = step.hub_node_ids.pop() {
                step.node_ids.pop();
                step.representations.pop();
                step.edges
                    .retain(|edge| edge.from_id != popped_id || reserved_edges.contains(edge));
                changed = true;
            }
        }
        if !changed && (step.top_edges.pop().is_some() || step.key_string_ids.pop().is_some()) {
            changed = true;
        }
        if !changed && pop_last_import(&mut step, Some(&focus.matched_sinks)) {
            changed = true;
        }
        if !changed {
            if let Some(position) = step
                .edges
                .iter()
                .rposition(|edge| !reserved_edges.contains(edge))
            {
                step.edges.remove(position);
                changed = true;
            }
        }
        if !changed && pop_last_import(&mut step, None) {
            changed = true;
        }
        if !changed && !step.edges.is_empty() {
            step.edges.pop();
            changed = true;
        }
        if !changed {
            break;
        }
        refresh_sink_section_lines(&mut step, focus);
        estimate = estimate_plan_step_with_bodies(graph, bodies, &step, tokenizer);
    }
    step
}

fn pop_last_import(step: &mut PlanStep, protected: Option<&BTreeSet<String>>) -> bool {
    for group_idx in (0..step.import_groups.len()).rev() {
        let position = step.import_groups[group_idx]
            .ids
            .iter()
            .rposition(|id| protected.is_none_or(|set| !set.contains(id)));
        if let Some(position) = position {
            step.import_groups[group_idx].ids.remove(position);
            step.import_groups[group_idx].count = step.import_groups[group_idx].ids.len();
            if step.import_groups[group_idx].ids.is_empty() {
                step.import_groups.remove(group_idx);
            }
            return true;
        }
    }
    false
}

fn trim_fixed_sections(
    graph: &Graph,
    bodies: &BTreeMap<String, BodyRecord>,
    step: &mut PlanStep,
    tokenizer: &dyn Tokenizer,
    limit: usize,
    protected_imports: &BTreeSet<String>,
) {
    while estimate_plan_step_with_bodies(graph, bodies, step, tokenizer) > limit {
        if step.top_edges.pop().is_some() {
            continue;
        }
        if step.key_string_ids.pop().is_some() {
            continue;
        }
        if !pop_last_import(step, Some(protected_imports)) {
            break;
        }
    }
}

struct AppSccGroup {
    scc_id: String,
    function_ids: Vec<String>,
}

fn ordered_app_scc_groups(graph: &Graph) -> Result<Vec<AppSccGroup>> {
    let mut by_scc: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in &graph.nodes {
        if node.kind != "function" || node.noise != "app" {
            continue;
        }
        let scc_id = node
            .scc_id
            .clone()
            .unwrap_or_else(|| format!("node:{}", node.id));
        by_scc.entry(scc_id).or_default().push(node.id.clone());
    }
    for ids in by_scc.values_mut() {
        ids.sort();
        ids.dedup();
    }
    let app_scc_ids: BTreeSet<String> = by_scc.keys().cloned().collect();
    if app_scc_ids.is_empty() {
        return Ok(Vec::new());
    }

    let mut outdegree: BTreeMap<String, usize> =
        app_scc_ids.iter().map(|id| (id.clone(), 0)).collect();
    let mut predecessors: BTreeMap<String, BTreeSet<String>> = app_scc_ids
        .iter()
        .map(|id| (id.clone(), BTreeSet::new()))
        .collect();
    for edge in &graph.condensation_edges {
        if edge.from_id == edge.to_id
            || !app_scc_ids.contains(&edge.from_id)
            || !app_scc_ids.contains(&edge.to_id)
        {
            continue;
        }
        if predecessors
            .get_mut(&edge.to_id)
            .expect("app SCC predecessor set")
            .insert(edge.from_id.clone())
        {
            *outdegree.get_mut(&edge.from_id).expect("app SCC outdegree") += 1;
        }
    }

    // Reverse topological order: process sink SCCs (callees) first. Ties are
    // broken by the lexicographically smallest canonical member ID so the
    // packing order is deterministic and independent of SCC numbering.
    let canonical_key = |scc_id: &str| -> String {
        by_scc
            .get(scc_id)
            .and_then(|ids| ids.first())
            .cloned()
            .unwrap_or_else(|| scc_id.to_string())
    };
    let mut ready: BTreeSet<(String, String)> = outdegree
        .iter()
        .filter(|(_, &degree)| degree == 0)
        .map(|(id, _)| (canonical_key(id), id.clone()))
        .collect();
    let mut ordered_ids = Vec::with_capacity(app_scc_ids.len());
    while let Some((_, id)) = ready.iter().next().cloned() {
        ready.remove(&(canonical_key(&id), id.clone()));
        ordered_ids.push(id.clone());
        if let Some(preds) = predecessors.get(&id) {
            for pred in preds {
                let degree = outdegree.get_mut(pred).expect("app SCC outdegree");
                *degree -= 1;
                if *degree == 0 {
                    ready.insert((canonical_key(pred), pred.clone()));
                }
            }
        }
    }
    if ordered_ids.len() != app_scc_ids.len() {
        bail!("map-reduce condensation graph is not acyclic");
    }
    Ok(ordered_ids
        .into_iter()
        .map(|scc_id| AppSccGroup {
            function_ids: by_scc.get(&scc_id).cloned().unwrap_or_default(),
            scc_id,
        })
        .collect())
}

fn ordered_ids_for_selection(graph: &Graph, selected: &BTreeSet<String>) -> Vec<String> {
    let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let mut nodes: Vec<&GraphNode> = selected
        .iter()
        .filter_map(|id| nodes_by_id.get(id.as_str()).copied())
        .collect();
    nodes.sort_by_key(|node| body_sort_key(node));
    nodes.into_iter().map(|node| node.id.clone()).collect()
}

fn assemble_selected_step(
    graph: &Graph,
    selected: &BTreeMap<String, PlanRepresentation>,
) -> PlanStep {
    assemble_slice_step(graph, selected)
}

fn build_map_leaf_step(
    graph: &Graph,
    bodies: &BTreeMap<String, BodyRecord>,
    selected_ids: &BTreeSet<String>,
    effective_budget: usize,
    tokenizer: &dyn Tokenizer,
) -> (Option<PlanStep>, usize) {
    let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let ordered_ids = ordered_ids_for_selection(graph, selected_ids);

    let all_full: BTreeMap<String, PlanRepresentation> = ordered_ids
        .iter()
        .map(|id| (id.clone(), full_representation(id)))
        .collect();
    let full_step = assemble_selected_step(graph, &all_full);
    let full_estimate = estimate_map_step(graph, bodies, &full_step, tokenizer);
    if full_estimate <= effective_budget {
        return (Some(full_step), full_estimate);
    }

    // Baseline minimal representation per function: full when cheaper,
    // otherwise a zero-line digest (expanded later to use remaining budget).
    let mut minimal: BTreeMap<String, PlanRepresentation> = BTreeMap::new();
    for id in &ordered_ids {
        let Some(node) = nodes_by_id.get(id.as_str()) else {
            continue;
        };
        let full_cost = full_node_cost_exact(node, bodies, tokenizer);
        let digest_zero = digest_node_cost(graph, node, bodies, 0, tokenizer);
        let rep = if full_cost <= digest_zero {
            full_representation(id)
        } else {
            PlanRepresentation {
                id: id.clone(),
                representation: "digest".to_string(),
                excerpt_lines: Some(0),
                estimated_tokens: None,
                digest_sha256: None,
                digest_callee_count: None,
                digest_string_count: None,
            }
        };
        minimal.insert(id.clone(), rep);
    }
    let minimal_step = assemble_selected_step(graph, &minimal);
    let minimal_estimate = estimate_map_step(graph, bodies, &minimal_step, tokenizer);
    if minimal_estimate > effective_budget {
        return (None, minimal_estimate);
    }

    let mut chosen = minimal;
    for id in &ordered_ids {
        let Some(rep) = chosen.get(id).cloned() else {
            continue;
        };
        if rep.representation != "digest" {
            continue;
        }
        let total = bodies
            .get(id)
            .map(|record| decompiled_body_line_count(&record.text))
            .unwrap_or(0);
        let current = rep.excerpt_lines.unwrap_or(0);
        if current >= total {
            continue;
        }
        let mut low = current;
        let mut high = total;
        while low < high {
            let mid = low + (high - low).div_ceil(2);
            let mut trial = rep.clone();
            trial.excerpt_lines = Some(mid);
            chosen.insert(id.clone(), trial);
            let trial_step = assemble_selected_step(graph, &chosen);
            if estimate_map_step(graph, bodies, &trial_step, tokenizer) <= effective_budget {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        let mut final_rep = rep;
        final_rep.excerpt_lines = Some(low);
        chosen.insert(id.clone(), final_rep);
    }

    let step = assemble_selected_step(graph, &chosen);
    let estimate = estimate_map_step(graph, bodies, &step, tokenizer);
    if estimate <= effective_budget {
        (Some(step), estimate)
    } else {
        (None, estimate)
    }
}

fn trim_reduce_step_to_budget(
    graph: &Graph,
    bodies: &BTreeMap<String, BodyRecord>,
    step: &mut PlanStep,
    effective_budget: usize,
    original_budget: usize,
    tokenizer: &dyn Tokenizer,
) -> Result<()> {
    loop {
        let estimate = estimate_plan_step_with_bodies(graph, bodies, step, tokenizer);
        if estimate <= effective_budget {
            return Ok(());
        }
        let mut changed = false;
        if step.export_ids.pop().is_some() {
            changed = true;
        } else if step.key_string_ids.len() > 1 {
            step.key_string_ids.pop();
            changed = true;
        } else if step.edges.len() > 1 {
            step.edges.pop();
            changed = true;
        } else {
            let total_imports: usize = step.import_groups.iter().map(|g| g.ids.len()).sum();
            if total_imports > 1 {
                let group_count = step.import_groups.len();
                if let Some(group) = step.import_groups.last_mut() {
                    if group.ids.len() > 1 {
                        group.ids.pop();
                        group.count = group.ids.len();
                    } else if group_count > 1 {
                        step.import_groups.pop();
                    } else {
                        group.ids.pop();
                        group.count = 0;
                        step.import_groups.pop();
                    }
                }
                changed = true;
            }
        }
        if !changed {
            if step.key_string_ids.pop().is_some() || step.edges.pop().is_some() {
                changed = true;
            } else if let Some(group) = step.import_groups.last_mut() {
                if group.ids.pop().is_some() {
                    group.count = group.ids.len();
                    if group.ids.is_empty() {
                        step.import_groups.pop();
                    }
                    changed = true;
                }
            }
        }
        if !changed {
            let estimate = estimate_plan_step_with_bodies(graph, bodies, step, tokenizer);
            let min_budget = estimate.saturating_add(MAP_REDUCE_REDUCE_SAFETY_TOKENS);
            bail!(
                "map-reduce reduce budget {original_budget} is too small for the reduce prompt: minimum budget is {min_budget} tokens"
            );
        }
    }
}

fn enrich_representation_metadata(
    graph: &Graph,
    bodies: &BTreeMap<String, BodyRecord>,
    tokenizer: &dyn Tokenizer,
    plan: &mut Plan,
) {
    let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    for step in &mut plan.steps {
        for rep in &mut step.representations {
            let Some(node) = nodes_by_id.get(rep.id.as_str()) else {
                continue;
            };
            rep.estimated_tokens = Some(representation_node_cost(
                graph, node, bodies, rep, tokenizer,
            ));
            if rep.representation == "digest" {
                let body_text = body_text_for_digest(bodies.get(&rep.id));
                let digest =
                    build_digest_body(graph, node, &body_text, rep.excerpt_lines.unwrap_or(0));
                rep.digest_sha256 = Some(sha256_hex(digest.as_bytes()));
                let (callee_count, string_count) = digest_counts(graph, node);
                rep.digest_callee_count = Some(callee_count);
                rep.digest_string_count = Some(string_count);
            }
        }
    }
}

fn finalize_pruning_accounting(plan: &mut Plan, graph: &Graph, focus: &FocusAnalysis) {
    let app_ids: BTreeSet<String> = graph
        .nodes
        .iter()
        .filter(|node| node.kind == "function" && node.noise == "app")
        .map(|node| node.id.clone())
        .collect();
    let reputation_rank = |representation: &str| -> u8 {
        match representation {
            "full" => 3,
            "digest" => 2,
            "stub" => 1,
            _ => 0,
        }
    };
    let mut representations: BTreeMap<String, String> = BTreeMap::new();
    for step in &plan.steps {
        let rep_by_id: BTreeMap<&str, &str> = step
            .representations
            .iter()
            .map(|entry| (entry.id.as_str(), entry.representation.as_str()))
            .collect();
        for id in &step.node_ids {
            if !app_ids.contains(id) {
                continue;
            }
            let representation = rep_by_id.get(id.as_str()).copied().unwrap_or("full");
            representations
                .entry(id.clone())
                .and_modify(|existing| {
                    if reputation_rank(representation) > reputation_rank(existing) {
                        *existing = representation.to_string();
                    }
                })
                .or_insert_with(|| representation.to_string());
        }
    }
    let mut full = 0usize;
    let mut digest = 0usize;
    let mut stub = 0usize;
    for representation in representations.values() {
        match representation.as_str() {
            "full" => full += 1,
            "digest" => digest += 1,
            "stub" => stub += 1,
            _ => {}
        }
    }
    let total_app_functions = app_ids.len();
    let omitted = total_app_functions.saturating_sub(representations.len());
    let mut library_functions = 0usize;
    let mut library_inferred = 0usize;
    let mut library_libsig = 0usize;
    for node in &graph.nodes {
        if node.kind == "function" && node.noise == "library" {
            library_functions += 1;
            match node.library_provenance.as_str() {
                "libsig" => library_libsig += 1,
                _ => library_inferred += 1,
            }
        }
    }

    let mut included_edges: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut included_nodes: BTreeSet<String> = BTreeSet::new();
    let mut stubbed_edges: BTreeSet<(String, String, String)> = BTreeSet::new();
    for step in &plan.steps {
        for id in &step.node_ids {
            included_nodes.insert(id.clone());
        }
        for edge in step.edges.iter().chain(step.top_edges.iter()) {
            included_edges.insert((edge.from_id.clone(), edge.to_id.clone(), edge.kind.clone()));
        }
        for edge in &step.edge_stubs {
            stubbed_edges.insert((edge.from_id.clone(), edge.to_id.clone(), edge.kind.clone()));
        }
    }
    for edge in &included_edges {
        stubbed_edges.remove(edge);
    }
    let total_edges = graph.edges.len();
    let edges_included = included_edges.len();
    let edges_stubbed = stubbed_edges.len();
    let edges_omitted = total_edges.saturating_sub(edges_included + edges_stubbed);

    let matching_sink_xrefs_total = focus.sink_xrefs.len();
    let matching_sink_xrefs_included = focus
        .sink_xrefs
        .iter()
        .filter(|xref| match &xref.via_thunk {
            Some(thunk_id) => included_edges.contains(&(
                xref.from_app_id.clone(),
                thunk_id.clone(),
                xref.kind.clone(),
            )),
            None => included_edges.contains(&(
                xref.from_app_id.clone(),
                xref.sink_id.clone(),
                xref.kind.clone(),
            )),
        })
        .count();
    let matching_sink_xrefs_omitted =
        matching_sink_xrefs_total.saturating_sub(matching_sink_xrefs_included);
    let sink_records = if focus.active {
        focus.sink_records(&included_edges, &included_nodes)
    } else {
        Vec::new()
    };
    let sink_paths_included = sink_records
        .iter()
        .filter(|record| record.path_status == SinkPathStatus::Included)
        .count();
    let sink_paths_budget_starved = sink_records
        .iter()
        .filter(|record| record.path_status == SinkPathStatus::BudgetStarved)
        .count();
    let sink_paths_unreachable_from_entry = sink_records
        .iter()
        .filter(|record| record.path_status == SinkPathStatus::UnreachableFromEntry)
        .count();

    plan.pruning = PruningAccounting {
        total_app_functions,
        full,
        digest,
        stub,
        omitted,
        total_edges,
        edges_included,
        edges_stubbed,
        edges_omitted,
        focus_category_matches: focus.category_matches.clone(),
        matched_sinks: focus.matched_sinks.iter().cloned().collect(),
        matching_sink_xrefs_total,
        matching_sink_xrefs_included,
        matching_sink_xrefs_omitted,
        sink_records,
        sink_paths_included,
        sink_paths_budget_starved,
        sink_paths_unreachable_from_entry,
        library_functions,
        library_inferred,
        library_libsig,
    };
    if plan.steps.len() == 1 {
        plan.steps[0].sink_section_lines = if focus.active {
            focus
                .sink_records(&included_edges, &included_nodes)
                .iter()
                .map(sink_record_line)
                .collect()
        } else {
            Vec::new()
        };
    }
}

fn build_map_reduce_plan(
    graph: &Graph,
    bodies: &BTreeMap<String, BodyRecord>,
    (budget, requested_reduce_budget): (usize, Option<usize>),
    full_cost: usize,
    direction: PlanDirection,
    (requested_seeds, resolved_seeds): (Vec<String>, Vec<String>),
    tokenizer: &dyn Tokenizer,
) -> Result<Plan> {
    let effective_reduce_budget = requested_reduce_budget.unwrap_or(budget);
    let leaf_budget = budget.saturating_sub(MAP_REDUCE_LEAF_SAFETY_TOKENS);
    let reduce_planning_budget =
        effective_reduce_budget.saturating_sub(MAP_REDUCE_REDUCE_SAFETY_TOKENS);
    let scc_groups = ordered_app_scc_groups(graph)?;
    let mut pending: VecDeque<AppSccGroup> = scc_groups.into_iter().collect();

    let mut current_ids: BTreeSet<String> = BTreeSet::new();
    let mut current_sccs: BTreeSet<String> = BTreeSet::new();
    let mut current_step: Option<PlanStep> = None;
    let mut leaves: Vec<(PlanStep, BTreeSet<String>)> = Vec::new();

    while let Some(group) = pending.pop_front() {
        let mut candidate_ids = current_ids.clone();
        candidate_ids.extend(group.function_ids.iter().cloned());
        let (candidate_step, min_estimate) =
            build_map_leaf_step(graph, bodies, &candidate_ids, leaf_budget, tokenizer);
        if let Some(step) = candidate_step {
            current_ids = candidate_ids;
            current_sccs.insert(group.scc_id.clone());
            current_step = Some(step);
            continue;
        }
        if !current_ids.is_empty() {
            let mut step = current_step.take().expect("current step");
            let number = leaves.len() + 1;
            step.step_id = format!("{number:03}");
            step.title = format!("Map leaf {number:03}");
            leaves.push((step, std::mem::take(&mut current_sccs)));
            current_ids.clear();
            pending.push_front(group);
            continue;
        }
        if group.function_ids.len() > 1 {
            for function_id in group.function_ids.into_iter().rev() {
                pending.push_front(AppSccGroup {
                    scc_id: group.scc_id.clone(),
                    function_ids: vec![function_id],
                });
            }
            continue;
        }
        let function_id = group.function_ids.first().cloned().unwrap_or_default();
        let minimum_budget = min_estimate.saturating_add(MAP_REDUCE_LEAF_SAFETY_TOKENS);
        bail!(
            "map-reduce budget {budget} is too small for function '{function_id}': even a digest requires at least {minimum_budget} tokens (minimum budget {minimum_budget})"
        );
    }
    if !current_ids.is_empty() {
        let mut step = current_step.take().expect("current step");
        let number = leaves.len() + 1;
        step.step_id = format!("{number:03}");
        step.title = format!("Map leaf {number:03}");
        leaves.push((step, current_sccs));
    }

    let leaf_step_ids: Vec<String> = leaves
        .iter()
        .map(|(step, _)| step.step_id.clone())
        .collect();
    let step_index: BTreeMap<String, usize> = leaf_step_ids
        .iter()
        .enumerate()
        .map(|(idx, id)| (id.clone(), idx))
        .collect();

    let mut function_leaf: BTreeMap<String, String> = BTreeMap::new();
    let mut scc_leaves: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (step, sccs) in &leaves {
        for id in &step.node_ids {
            function_leaf.insert(id.clone(), step.step_id.clone());
        }
        for scc_id in sccs {
            scc_leaves
                .entry(scc_id.clone())
                .or_default()
                .insert(step.step_id.clone());
        }
    }

    let mut dependencies: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    // If a large cyclic SCC had to be split across several leaves, keep a
    // deterministic dependency chain from later split leaves to earlier ones.
    for leaf_ids in scc_leaves.values() {
        if leaf_ids.len() <= 1 {
            continue;
        }
        let mut ordered: Vec<&String> = leaf_ids.iter().collect();
        ordered.sort_by_key(|leaf_id| step_index.get(*leaf_id).copied().unwrap_or(usize::MAX));
        for pair in ordered.windows(2) {
            dependencies
                .entry(pair[1].clone())
                .or_default()
                .insert(pair[0].clone());
        }
    }
    for edge in &graph.condensation_edges {
        let (Some(from_leaves), Some(to_leaves)) =
            (scc_leaves.get(&edge.from_id), scc_leaves.get(&edge.to_id))
        else {
            continue;
        };
        for from_leaf in from_leaves {
            for to_leaf in to_leaves {
                if from_leaf == to_leaf {
                    continue;
                }
                let from_idx = step_index.get(from_leaf).copied().unwrap_or(usize::MAX);
                let to_idx = step_index.get(to_leaf).copied().unwrap_or(usize::MAX);
                if to_idx < from_idx {
                    dependencies
                        .entry(from_leaf.clone())
                        .or_default()
                        .insert(to_leaf.clone());
                }
            }
        }
    }

    let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let mut inter_batch_edges = BTreeSet::new();
    for edge in &graph.edges {
        if !is_call_like_kind(&edge.kind) {
            continue;
        }
        let (Some(from), Some(to)) = (
            nodes_by_id.get(edge.from_id.as_str()),
            nodes_by_id.get(edge.to_id.as_str()),
        ) else {
            continue;
        };
        if from.kind != "function"
            || from.noise != "app"
            || to.kind != "function"
            || to.noise != "app"
        {
            continue;
        }
        let (Some(from_leaf), Some(to_leaf)) = (
            function_leaf.get(&edge.from_id),
            function_leaf.get(&edge.to_id),
        ) else {
            continue;
        };
        if from_leaf != to_leaf {
            inter_batch_edges.insert(PlanEdge::from_graph(edge));
        }
    }

    let mut leaf_steps: Vec<PlanStep> = Vec::with_capacity(leaves.len());
    for (mut step, _) in leaves {
        step.depends_on = dependencies
            .get(&step.step_id)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default();
        step.estimated_tokens = estimate_plan_step_with_bodies(graph, bodies, &step, tokenizer);
        leaf_steps.push(step);
    }

    let mut entrypoint_ids = all_entries(graph);
    entrypoint_ids.extend(resolve_entrypoint_seeds(graph));
    entrypoint_ids.sort();
    entrypoint_ids.dedup();

    let mut reduce_step = PlanStep {
        step_id: "reduce".to_string(),
        title: "Reduce synthesis".to_string(),
        node_ids: Vec::new(),
        representations: Vec::new(),
        estimated_tokens: 0,
        depends_on: leaf_step_ids.clone(),
        leaf_step_ids: leaf_step_ids.clone(),
        entrypoint_ids,
        export_ids: all_exports(graph),
        import_groups: import_groups(graph, None),
        key_string_ids: skeleton_key_strings(graph),
        edges: inter_batch_edges.into_iter().collect(),
        edge_stubs: Vec::new(),
        top_edges: Vec::new(),
        hub_node_ids: Vec::new(),
        sink_section_lines: Vec::new(),
    };
    trim_reduce_step_to_budget(
        graph,
        bodies,
        &mut reduce_step,
        reduce_planning_budget,
        effective_reduce_budget,
        tokenizer,
    )?;
    reduce_step.estimated_tokens =
        estimate_plan_step_with_bodies(graph, bodies, &reduce_step, tokenizer);

    let mut steps = leaf_steps;
    steps.push(reduce_step);
    let estimated_tokens = steps
        .iter()
        .map(|step| step.estimated_tokens)
        .sum::<usize>();

    Ok(Plan {
        schema_version: 1,
        mode: "map-reduce".to_string(),
        style: PromptStyle::Code.as_str().to_string(),
        binary: graph.binary.clone(),
        tool: graph.tool.clone(),
        budget,
        reduce_budget: Some(effective_reduce_budget),
        estimated_tokens,
        full_app_tokens: full_cost,
        direction: direction.as_str().to_string(),
        focus_categories: Vec::new(),
        sinks: Vec::new(),
        pruning: PruningAccounting::default(),
        mini: None,
        requested_seeds,
        resolved_seeds,
        steps,
    })
}

pub fn estimate_plan_step(graph: &Graph, step: &PlanStep, tokenizer: &dyn Tokenizer) -> usize {
    estimate_plan_step_with_bodies(graph, &BTreeMap::new(), step, tokenizer)
}

fn estimate_map_step(
    graph: &Graph,
    bodies: &BTreeMap<String, BodyRecord>,
    step: &PlanStep,
    tokenizer: &dyn Tokenizer,
) -> usize {
    estimate_plan_step_internal(graph, bodies, step, tokenizer, true)
}

fn estimate_plan_step_with_bodies(
    graph: &Graph,
    bodies: &BTreeMap<String, BodyRecord>,
    step: &PlanStep,
    tokenizer: &dyn Tokenizer,
) -> usize {
    estimate_plan_step_internal(graph, bodies, step, tokenizer, false)
}

fn estimate_plan_step_internal(
    graph: &Graph,
    bodies: &BTreeMap<String, BodyRecord>,
    step: &PlanStep,
    tokenizer: &dyn Tokenizer,
    exact_full: bool,
) -> usize {
    let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let representations: BTreeMap<&str, &PlanRepresentation> = step
        .representations
        .iter()
        .map(|entry| (entry.id.as_str(), entry))
        .collect();
    let mut cost = BASE_PROMPT_OVERHEAD_TOKENS;
    for id in &step.node_ids {
        if let Some(node) = nodes_by_id.get(id.as_str()) {
            match representations.get(id.as_str()) {
                Some(representation) => {
                    cost += representation_node_cost_with_model(
                        graph,
                        node,
                        bodies,
                        representation,
                        tokenizer,
                        exact_full,
                    );
                }
                None if exact_full => {
                    cost += full_node_cost_exact(node, bodies, tokenizer);
                }
                None => {
                    cost += node.token_count + NODE_RENDER_OVERHEAD_TOKENS;
                }
            }
        }
    }
    for id in &step.entrypoint_ids {
        if let Some(node) = nodes_by_id.get(id.as_str()) {
            let mut line = format!(
                "- `{}` {} [status: {}]",
                node.id,
                quote_untrusted_inline(&node.name),
                node.status
            );
            if !node.library_provenance.is_empty() {
                line.push_str(&format!(
                    " [library_provenance: {}]",
                    node.library_provenance
                ));
            }
            cost += tokenizer.count_tokens(&line);
        }
    }
    for id in &step.export_ids {
        if let Some(node) = nodes_by_id.get(id.as_str()) {
            let mut line = format!(
                "- `{}` {} [status: {}]",
                node.id,
                quote_untrusted_inline(&node.name),
                node.status
            );
            if !node.library_provenance.is_empty() {
                line.push_str(&format!(
                    " [library_provenance: {}]",
                    node.library_provenance
                ));
            }
            cost += tokenizer.count_tokens(&line);
        }
    }
    for group in &step.import_groups {
        cost += tokenizer.count_tokens(&format!("### {}", group.category));
        for id in &group.ids {
            if let Some(node) = nodes_by_id.get(id.as_str()) {
                cost += tokenizer.count_tokens(&format!(
                    "- `{}` {}",
                    node.id,
                    quote_untrusted_inline(&node.name)
                ));
            }
        }
    }
    for id in &step.key_string_ids {
        if let Some(node) = nodes_by_id.get(id.as_str()) {
            let value = render_untrusted_value("string", &node.id, &node.name);
            cost += tokenizer.count_tokens(&format!("- `{}` {}", node.id, value));
        }
    }
    for line in render_edge_lines(graph, &step.edges, false) {
        cost += tokenizer.count_tokens(&line);
    }
    for line in render_edge_lines(graph, &step.edge_stubs, true) {
        cost += tokenizer.count_tokens(&line);
    }
    for line in render_edge_lines(graph, &step.top_edges, false) {
        cost += tokenizer.count_tokens(&line);
    }
    for line in &step.sink_section_lines {
        cost += tokenizer.count_tokens(line);
    }
    if !step.leaf_step_ids.is_empty() {
        cost += tokenizer.count_tokens(&reduce_leaf_extra_text(&step.leaf_step_ids));
    }
    cost
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{BodyRecord, EdgeRow, NodeRow};
    use crate::graph;
    use crate::tokenizer::DeterministicTokenizer;

    fn node(id: &str, kind: &str, name: &str, entry: bool) -> NodeRow {
        NodeRow {
            id: id.to_string(),
            kind: kind.to_string(),
            name: name.to_string(),
            category: String::new(),
            address: None,
            is_entry: entry,
            is_export: false,
            is_import: kind == "import",
            is_library: false,
            library_provenance: String::new(),
            noise: "app".to_string(),
            relevance: 0,
            token_count: 0,
            scc_id: None,
            topo_order: None,
            distance: None,
            status: "complete".to_string(),
            untrusted: true,
            string_provenance: String::new(),
            truncated: false,
        }
    }

    fn edge(from: &str, to: &str, kind: &str) -> EdgeRow {
        EdgeRow {
            from_id: from.to_string(),
            to_id: to.to_string(),
            kind: kind.to_string(),
        }
    }

    fn synthetic_graph() -> Graph {
        let meta = BTreeMap::from([
            ("binary_sha256".to_string(), "abc123".to_string()),
            ("binary_name".to_string(), "synthetic".to_string()),
            ("zword_version".to_string(), "0.2.6".to_string()),
        ]);
        let rows = vec![
            node("fn:0x1000", "function", "main", true),
            node("fn:0x1100", "function", "caller", false),
            node("fn:0x1200", "function", "child", false),
            node("fn:0x1300", "function", "grandchild", false),
            node("fn:0x2000", "function", "puts@plt", false),
            node("imp:puts", "import", "puts", false),
            node("str:0x3000", "string", "info", false),
        ];
        let edges = vec![
            edge("fn:0x1100", "fn:0x1000", "call"),
            edge("fn:0x1000", "fn:0x1200", "call"),
            edge("fn:0x1200", "fn:0x1300", "call"),
            edge("fn:0x1000", "fn:0x2000", "call"),
            edge("fn:0x2000", "imp:puts", "call"),
            edge("fn:0x1100", "str:0x3000", "string"),
        ];
        let bodies: BTreeMap<String, BodyRecord> = rows
            .iter()
            .filter(|row| row.kind == "function")
            .map(|row| {
                (
                    row.id.clone(),
                    BodyRecord {
                        text: format!("void {}() {{}}\n", row.name),
                        status: "complete".to_string(),
                        assumes: Vec::new(),
                        untrusted: true,
                    },
                )
            })
            .collect();
        graph::analyze(&meta, &rows, &edges, &bodies, &DeterministicTokenizer)
            .expect("synthetic graph analysis")
    }

    #[test]
    fn non_app_seeds_resolve_through_thunk_and_direct_edges() {
        let graph = synthetic_graph();
        let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
            .nodes
            .iter()
            .map(|node| (node.id.as_str(), node))
            .collect();

        let (requested, resolved) = resolve_requested_seeds(
            &graph,
            &nodes_by_id,
            &[
                "imp:puts".to_string(),
                "str:0x3000".to_string(),
                "str:0x3000".to_string(),
            ],
        )
        .unwrap();
        assert_eq!(
            requested,
            vec!["imp:puts".to_string(), "str:0x3000".to_string()]
        );
        assert_eq!(
            resolved,
            vec!["fn:0x1000".to_string(), "fn:0x1100".to_string()]
        );

        let err =
            resolve_requested_seeds(&graph, &nodes_by_id, &["glb:0xdead".to_string()]).unwrap_err();
        assert!(err.to_string().contains("unknown seed node"));
    }

    fn focus_graph() -> Graph {
        let meta = BTreeMap::from([
            ("binary_sha256".to_string(), "focus123".to_string()),
            ("binary_name".to_string(), "focus".to_string()),
            ("zword_version".to_string(), "0.2.6".to_string()),
        ]);
        let mut rows = vec![
            node("fn:0x1000", "function", "_start", true),
            node("fn:0x1100", "function", "main", false),
            node("fn:0x1200", "function", "mid", false),
            node("fn:0x1300", "function", "leaf", false),
            node("fn:0x1400", "function", "hub", false),
            node("imp:execve", "import", "execve", false),
            node("imp:printf", "import", "printf", false),
        ];
        let mut edges = vec![
            edge("fn:0x1000", "fn:0x1100", "entry_callback"),
            edge("fn:0x1100", "fn:0x1200", "call"),
            edge("fn:0x1200", "fn:0x1300", "call"),
            edge("fn:0x1300", "imp:execve", "call"),
            edge("fn:0x1400", "imp:printf", "call"),
        ];
        for i in 0..8u32 {
            let id = format!("fn:0x{:x}", 0x2000 + i);
            rows.push(node(&id, "function", &format!("caller_{i}"), false));
            edges.push(edge(&id, "fn:0x1400", "call"));
        }
        let bodies: BTreeMap<String, BodyRecord> = rows
            .iter()
            .filter(|row| row.kind == "function")
            .map(|row| {
                (
                    row.id.clone(),
                    BodyRecord {
                        text: format!("void {}() {{}}\n", row.name),
                        status: "complete".to_string(),
                        assumes: Vec::new(),
                        untrusted: true,
                    },
                )
            })
            .collect();
        graph::analyze(&meta, &rows, &edges, &bodies, &DeterministicTokenizer)
            .expect("focus graph analysis")
    }

    fn focus_bodies(graph: &Graph) -> BTreeMap<String, BodyRecord> {
        graph
            .nodes
            .iter()
            .filter(|node| node.kind == "function")
            .map(|node| {
                (
                    node.id.clone(),
                    BodyRecord {
                        text: format!("void {}() {{}}\n", node.name),
                        status: "complete".to_string(),
                        assumes: Vec::new(),
                        untrusted: true,
                    },
                )
            })
            .collect()
    }

    #[test]
    fn focus_prioritizes_sink_paths_over_higher_degree_hub() {
        let graph = focus_graph();
        let bodies = focus_bodies(&graph);
        let tokenizer = DeterministicTokenizer;
        let budget = 560;

        let unfocused = build_plan_with_options(
            &graph,
            &bodies,
            budget,
            &[],
            &tokenizer,
            &PlanOptions {
                mode: PlanMode::Skeleton,
                ..PlanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            unfocused.steps[0].hub_node_ids.first(),
            Some(&"fn:0x1400".to_string())
        );

        let focused = build_plan_with_options(
            &graph,
            &bodies,
            budget,
            &[],
            &tokenizer,
            &PlanOptions {
                mode: PlanMode::Skeleton,
                focus_categories: vec!["process".to_string()],
                ..PlanOptions::default()
            },
        )
        .unwrap();
        let hubs = &focused.steps[0].hub_node_ids;
        assert!(
            hubs.iter().any(|id| id == "fn:0x1300"),
            "sink-path leaf must be selected, got {hubs:?}"
        );
        assert!(
            !hubs.contains(&"fn:0x1400".to_string()),
            "unrelated higher-degree hub must not beat sink-path functions under tight budget, got {hubs:?}"
        );
        assert_eq!(focused.steps[0].edges.len(), 4);
        assert!(focused.steps[0]
            .edges
            .iter()
            .any(|edge| edge.from_id == "fn:0x1300" && edge.to_id == "imp:execve"));
        assert_eq!(focused.pruning.matched_sinks, vec!["imp:execve"]);
        assert_eq!(focused.pruning.matching_sink_xrefs_total, 1);
        assert_eq!(focused.pruning.matching_sink_xrefs_included, 1);
        assert_eq!(focused.pruning.matching_sink_xrefs_omitted, 0);
    }

    #[test]
    fn focus_pruning_accounting_reconciles_exactly() {
        let graph = focus_graph();
        let bodies = focus_bodies(&graph);
        let tokenizer = DeterministicTokenizer;
        for (mode, focus_categories) in [
            (PlanMode::Skeleton, Vec::new()),
            (PlanMode::Skeleton, vec!["process".to_string()]),
            (PlanMode::Full, vec!["process".to_string()]),
        ] {
            let plan = build_plan_with_options(
                &graph,
                &bodies,
                if mode == PlanMode::Full { 100_000 } else { 600 },
                &[],
                &tokenizer,
                &PlanOptions {
                    mode,
                    focus_categories,
                    ..PlanOptions::default()
                },
            )
            .unwrap();
            let pruning = &plan.pruning;
            assert_eq!(
                pruning.full + pruning.digest + pruning.stub + pruning.omitted,
                pruning.total_app_functions
            );
            assert_eq!(
                pruning.edges_included + pruning.edges_stubbed + pruning.edges_omitted,
                pruning.total_edges
            );
            assert_eq!(
                pruning.matching_sink_xrefs_included + pruning.matching_sink_xrefs_omitted,
                pruning.matching_sink_xrefs_total
            );
            assert_eq!(
                pruning
                    .sink_records
                    .iter()
                    .map(|record| record.total_xrefs)
                    .sum::<usize>(),
                pruning.matching_sink_xrefs_total
            );
            assert_eq!(
                pruning
                    .sink_records
                    .iter()
                    .map(|record| record.included_xrefs)
                    .sum::<usize>(),
                pruning.matching_sink_xrefs_included
            );
            assert_eq!(
                pruning
                    .sink_records
                    .iter()
                    .map(|record| record.omitted_xrefs)
                    .sum::<usize>(),
                pruning.matching_sink_xrefs_omitted
            );
            for record in &pruning.sink_records {
                assert_eq!(
                    record.included_xrefs + record.omitted_xrefs,
                    record.total_xrefs
                );
                assert_eq!(record.alternate_dag_paths_kind, "condensation_dag");
                assert!(record.alternate_dag_paths <= record.alternate_dag_paths_cap);
            }
        }
    }

    #[test]
    fn sink_budget_reservation_beats_huge_digest_body() {
        let meta = BTreeMap::from([
            ("binary_sha256".to_string(), "reserve123".to_string()),
            ("binary_name".to_string(), "reserve".to_string()),
            ("zword_version".to_string(), "0.2.6".to_string()),
        ]);
        let rows = vec![
            node("fn:0x1000", "function", "_start", true),
            node("fn:0x1100", "function", "main", false),
            node("fn:0x1200", "function", "caller", false),
            node("fn:0x1300", "function", "huge", false),
            node("imp:open", "import", "open", false),
            node("imp:printf", "import", "printf", false),
        ];
        let edges = vec![
            edge("fn:0x1000", "fn:0x1100", "entry_callback"),
            edge("fn:0x1100", "fn:0x1200", "call"),
            edge("fn:0x1200", "imp:open", "call"),
            edge("fn:0x1300", "imp:printf", "call"),
        ];
        let bodies: BTreeMap<String, BodyRecord> = rows
            .iter()
            .filter(|row| row.kind == "function")
            .map(|row| {
                let text = if row.id == "fn:0x1100" || row.id == "fn:0x1300" {
                    let mut huge = format!("void {}() {{\n", row.name);
                    for i in 0..4000 {
                        huge.push_str(&format!("  x += {i};\n"));
                    }
                    huge.push_str("}\n");
                    huge
                } else {
                    format!("void {}() {{}}\n", row.name)
                };
                (
                    row.id.clone(),
                    BodyRecord {
                        text,
                        status: "complete".to_string(),
                        assumes: Vec::new(),
                        untrusted: true,
                    },
                )
            })
            .collect();
        let graph = graph::analyze(&meta, &rows, &edges, &bodies, &DeterministicTokenizer)
            .expect("reserve graph analysis");
        let tokenizer = DeterministicTokenizer;
        let plan = build_plan_with_options(
            &graph,
            &bodies,
            900,
            &[],
            &tokenizer,
            &PlanOptions {
                mode: PlanMode::Skeleton,
                focus_categories: vec!["filesystem".to_string()],
                ..PlanOptions::default()
            },
        )
        .unwrap();
        assert!(plan.estimated_tokens <= plan.budget);
        let open_record = plan
            .pruning
            .sink_records
            .iter()
            .find(|record| record.sink_id == "imp:open")
            .expect("open sink record");
        assert!(open_record.reachable_from_entry);
        assert_eq!(open_record.included_xrefs, 1);
        assert_eq!(open_record.omitted_xrefs, 0);
        assert_eq!(
            open_record.shortest_path.as_deref(),
            Some(
                &[
                    "fn:0x1000".to_string(),
                    "fn:0x1100".to_string(),
                    "fn:0x1200".to_string(),
                    "imp:open".to_string()
                ][..]
            )
        );
        assert!(plan.steps[0]
            .edges
            .iter()
            .any(|edge| edge.from_id == "fn:0x1200" && edge.to_id == "imp:open"));
        assert!(plan.steps[0].node_ids.contains(&"fn:0x1200".to_string()));
        // The huge body must not crowd out the reserved sink path with a full body.
        let huge_rep = plan.steps[0]
            .representations
            .iter()
            .find(|rep| rep.id == "fn:0x1300");
        assert!(huge_rep.is_none_or(|rep| rep.representation != "full"));
    }

    #[test]
    fn alternate_dag_paths_handle_cycles_and_saturate_at_cap() {
        let meta = BTreeMap::from([
            ("binary_sha256".to_string(), "dag123".to_string()),
            ("binary_name".to_string(), "dag".to_string()),
            ("zword_version".to_string(), "0.2.6".to_string()),
        ]);
        let mut rows = vec![
            node("fn:0x1", "function", "entry", true),
            node("fn:0x3", "function", "cycle_a", false),
            node("fn:0x4", "function", "cycle_b", false),
            node("imp:open", "import", "open", false),
        ];
        let mut edges = vec![
            edge("fn:0x3", "fn:0x4", "call"),
            edge("fn:0x4", "fn:0x3", "call"),
            edge("fn:0x4", "imp:open", "call"),
        ];
        // 11 binary layers before the cyclic SCC: 2^11 = 2048 condensation paths.
        let mut previous = vec!["fn:0x1".to_string()];
        for layer in 0..11u64 {
            let left = format!("fn:0x{:x}", 0x100 + layer * 2);
            let right = format!("fn:0x{:x}", 0x101 + layer * 2);
            rows.push(node(&left, "function", &format!("l{layer}a"), false));
            rows.push(node(&right, "function", &format!("l{layer}b"), false));
            for prev in &previous {
                edges.push(edge(prev, &left, "call"));
                edges.push(edge(prev, &right, "call"));
            }
            previous = vec![left, right];
        }
        for prev in &previous {
            edges.push(edge(prev, "fn:0x3", "call"));
        }
        let bodies: BTreeMap<String, BodyRecord> = rows
            .iter()
            .filter(|row| row.kind == "function")
            .map(|row| {
                (
                    row.id.clone(),
                    BodyRecord {
                        text: format!("void {}() {{}}\n", row.name),
                        status: "complete".to_string(),
                        assumes: Vec::new(),
                        untrusted: true,
                    },
                )
            })
            .collect();
        let graph = graph::analyze(&meta, &rows, &edges, &bodies, &DeterministicTokenizer)
            .expect("dag graph analysis");
        let cycle_scc = graph
            .sccs
            .iter()
            .find(|scc| scc.members.contains(&"fn:0x3".to_string()))
            .expect("cycle scc");
        assert!(cycle_scc.cyclic);
        assert_eq!(cycle_scc.members.len(), 2);
        let plan = build_plan_with_options(
            &graph,
            &bodies,
            1200,
            &[],
            &DeterministicTokenizer,
            &PlanOptions {
                mode: PlanMode::Skeleton,
                focus_categories: vec!["filesystem".to_string()],
                ..PlanOptions::default()
            },
        )
        .unwrap();
        let record = plan
            .pruning
            .sink_records
            .iter()
            .find(|record| record.sink_id == "imp:open")
            .expect("open sink record");
        assert_eq!(record.alternate_dag_paths_kind, "condensation_dag");
        assert_eq!(record.alternate_dag_paths, 1000);
        assert!(record.alternate_dag_paths_saturated);
        assert!(record.reachable_from_entry);
    }

    #[test]
    fn unreachable_sink_is_reported_with_xref_count() {
        let meta = BTreeMap::from([
            ("binary_sha256".to_string(), "unreach123".to_string()),
            ("binary_name".to_string(), "unreach".to_string()),
            ("zword_version".to_string(), "0.2.6".to_string()),
        ]);
        let rows = vec![
            node("fn:0x1000", "function", "entry", true),
            node("fn:0x2000", "function", "orphan", false),
            node("imp:open", "import", "open", false),
        ];
        let edges = vec![edge("fn:0x2000", "imp:open", "call")];
        let bodies: BTreeMap<String, BodyRecord> = rows
            .iter()
            .filter(|row| row.kind == "function")
            .map(|row| {
                (
                    row.id.clone(),
                    BodyRecord {
                        text: format!("void {}() {{}}\n", row.name),
                        status: "complete".to_string(),
                        assumes: Vec::new(),
                        untrusted: true,
                    },
                )
            })
            .collect();
        let graph = graph::analyze(&meta, &rows, &edges, &bodies, &DeterministicTokenizer)
            .expect("unreachable graph analysis");
        let plan = build_plan_with_options(
            &graph,
            &bodies,
            600,
            &[],
            &DeterministicTokenizer,
            &PlanOptions {
                mode: PlanMode::Skeleton,
                focus_categories: vec!["filesystem".to_string()],
                ..PlanOptions::default()
            },
        )
        .unwrap();
        let record = plan
            .pruning
            .sink_records
            .iter()
            .find(|record| record.sink_id == "imp:open")
            .expect("open sink record");
        assert!(!record.reachable_from_entry);
        assert!(record.shortest_path.is_none());
        assert_eq!(record.total_xrefs, 1);
        assert!(plan.steps[0]
            .sink_section_lines
            .iter()
            .any(|line| line.contains("unreachable_from_entry (xrefs: 1)")));
        assert_eq!(plan.pruning.matching_sink_xrefs_total, 1);
    }

    #[test]
    fn slice_direction_controls_expansion_and_is_recorded() {
        let graph = synthetic_graph();
        let bodies: BTreeMap<String, BodyRecord> = graph
            .nodes
            .iter()
            .filter(|node| node.kind == "function" && node.noise == "app")
            .map(|node| {
                (
                    node.id.clone(),
                    BodyRecord {
                        text: format!("void {}() {{}}\n", node.name),
                        status: "complete".to_string(),
                        assumes: Vec::new(),
                        untrusted: true,
                    },
                )
            })
            .collect();
        let seeds = vec!["fn:0x1200".to_string()];
        let tokenizer = DeterministicTokenizer;

        let forward = build_plan_with_options(
            &graph,
            &bodies,
            50_000,
            &seeds,
            &tokenizer,
            &PlanOptions {
                mode: PlanMode::Slice,
                direction: PlanDirection::Forward,
                ..PlanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(forward.direction, "forward");
        let forward_ids: BTreeSet<&str> = forward.steps[0]
            .node_ids
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(
            forward_ids,
            BTreeSet::from(["fn:0x1200", "fn:0x1300"]),
            "forward slice must not pull in callers"
        );

        let backward = build_plan_with_options(
            &graph,
            &bodies,
            50_000,
            &seeds,
            &tokenizer,
            &PlanOptions {
                mode: PlanMode::Slice,
                direction: PlanDirection::Backward,
                ..PlanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(backward.direction, "backward");
        let backward_ids: BTreeSet<&str> = backward.steps[0]
            .node_ids
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(
            backward_ids,
            BTreeSet::from(["fn:0x1000", "fn:0x1100", "fn:0x1200"])
        );

        let both = build_plan_with_options(
            &graph,
            &bodies,
            50_000,
            &seeds,
            &tokenizer,
            &PlanOptions {
                mode: PlanMode::Slice,
                direction: PlanDirection::Both,
                ..PlanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(both.direction, "both");
        assert_eq!(both.steps[0].node_ids.len(), 4);
    }
}
