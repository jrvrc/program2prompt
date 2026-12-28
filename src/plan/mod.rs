use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

use crate::graph::imports::classify_import;
use crate::graph::{is_call_like_kind, BinaryInfo, Graph, GraphEdge, GraphNode, ToolInfo};
use crate::tokenizer::Tokenizer;

const BASE_PROMPT_OVERHEAD_TOKENS: usize = 256;
const NODE_RENDER_OVERHEAD_TOKENS: usize = 24;
const SKELETON_KEY_STRING_LIMIT: usize = 12;
const SKELETON_TOP_EDGE_LIMIT: usize = 64;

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
pub struct PlanStep {
    pub step_id: String,
    pub title: String,
    pub node_ids: Vec<String>,
    pub entrypoint_ids: Vec<String>,
    pub export_ids: Vec<String>,
    pub import_groups: Vec<ImportGroup>,
    pub key_string_ids: Vec<String>,
    pub edges: Vec<PlanEdge>,
    pub edge_stubs: Vec<PlanEdge>,
    pub top_edges: Vec<PlanEdge>,
    pub hub_node_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Plan {
    pub schema_version: u32,
    pub mode: String,
    pub binary: BinaryInfo,
    pub tool: ToolInfo,
    pub budget: usize,
    pub estimated_tokens: usize,
    pub full_app_tokens: usize,
    pub requested_seeds: Vec<String>,
    pub resolved_seeds: Vec<String>,
    pub steps: Vec<PlanStep>,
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
        if node.kind != "function" {
            bail!(
                "seed '{seed}' is not a function (kind={}, noise={})",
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

pub fn build_plan(
    graph: &Graph,
    budget: usize,
    seeds: &[String],
    tokenizer: &dyn Tokenizer,
) -> Result<Plan> {
    let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();

    let (requested_seeds, resolved_seeds) = resolve_requested_seeds(graph, &nodes_by_id, seeds)?;

    let full_step = make_full_step(graph);
    let full_cost = estimate_plan_step(graph, &full_step, tokenizer);

    let (mode, step, estimated_tokens) = if full_cost <= budget {
        ("full", full_step, full_cost)
    } else if !resolved_seeds.is_empty() {
        let step = make_slice_step(graph, &resolved_seeds, budget, tokenizer);
        let estimate = estimate_plan_step(graph, &step, tokenizer);
        ("slice", step, estimate)
    } else {
        let step = make_skeleton_step(graph, budget, tokenizer);
        let estimate = estimate_plan_step(graph, &step, tokenizer);
        ("skeleton", step, estimate)
    };

    Ok(Plan {
        schema_version: 1,
        mode: mode.to_string(),
        binary: graph.binary.clone(),
        tool: graph.tool.clone(),
        budget,
        estimated_tokens,
        full_app_tokens: full_cost,
        requested_seeds,
        resolved_seeds,
        steps: vec![step],
    })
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
    let node_ids = sorted_app_functions_by_render(graph)
        .into_iter()
        .map(|node| node.id.clone())
        .collect();
    let edges: Vec<PlanEdge> = graph.edges.iter().map(PlanEdge::from_graph).collect();
    PlanStep {
        step_id: "001".to_string(),
        title: "Full app graph".to_string(),
        node_ids,
        entrypoint_ids: all_entries(graph),
        export_ids: all_exports(graph),
        import_groups: import_groups(graph, None),
        key_string_ids: all_string_ids(graph),
        edges,
        edge_stubs: Vec::new(),
        top_edges: Vec::new(),
        hub_node_ids: Vec::new(),
    }
}

fn call_neighbors(graph: &Graph) -> BTreeMap<String, BTreeSet<String>> {
    let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let mut neighbors: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for node in &graph.nodes {
        if node.kind == "function" && node.noise == "app" {
            neighbors.entry(node.id.clone()).or_default();
        }
    }
    for edge in &graph.edges {
        if !is_call_like_kind(&edge.kind) {
            continue;
        }
        let Some(from) = nodes_by_id.get(edge.from_id.as_str()) else {
            continue;
        };
        let Some(to) = nodes_by_id.get(edge.to_id.as_str()) else {
            continue;
        };
        if from.kind == "function"
            && from.noise == "app"
            && to.kind == "function"
            && to.noise == "app"
        {
            neighbors
                .entry(from.id.clone())
                .or_default()
                .insert(to.id.clone());
            neighbors
                .entry(to.id.clone())
                .or_default()
                .insert(from.id.clone());
        }
    }
    neighbors
}

fn make_slice_step(
    graph: &Graph,
    seeds: &[String],
    budget: usize,
    tokenizer: &dyn Tokenizer,
) -> PlanStep {
    let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let neighbors = call_neighbors(graph);
    let mut heap: BinaryHeap<Reverse<(u32, i64, String)>> = BinaryHeap::new();
    let mut queued: BTreeSet<String> = BTreeSet::new();
    for seed in seeds {
        if let Some(node) = nodes_by_id.get(seed.as_str()) {
            queued.insert(seed.clone());
            heap.push(Reverse((0, -node.relevance, seed.clone())));
        }
    }

    let mut remaining = budget.saturating_sub(BASE_PROMPT_OVERHEAD_TOKENS);
    let mut selected: BTreeSet<String> = BTreeSet::new();
    let mut included_order: Vec<String> = Vec::new();

    while let Some(Reverse((depth, _, id))) = heap.pop() {
        let Some(node) = nodes_by_id.get(id.as_str()) else {
            continue;
        };
        let cost = node.token_count + NODE_RENDER_OVERHEAD_TOKENS;
        if cost > remaining {
            continue;
        }
        remaining -= cost;
        selected.insert(id.clone());
        included_order.push(id.clone());
        if let Some(next) = neighbors.get(&id) {
            for neighbor in next {
                if queued.insert(neighbor.clone()) {
                    if let Some(next_node) = nodes_by_id.get(neighbor.as_str()) {
                        heap.push(Reverse((depth + 1, -next_node.relevance, neighbor.clone())));
                    }
                }
            }
        }
    }

    let mut step = assemble_slice_step(graph, &selected);
    let mut estimate = estimate_plan_step(graph, &step, tokenizer);
    while estimate > budget && !included_order.is_empty() {
        let removed = included_order.pop().expect("non-empty");
        selected.remove(&removed);
        step = assemble_slice_step(graph, &selected);
        estimate = estimate_plan_step(graph, &step, tokenizer);
    }
    step
}

fn assemble_slice_step(graph: &Graph, selected: &BTreeSet<String>) -> PlanStep {
    let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();

    let mut selected_nodes: Vec<&GraphNode> = selected
        .iter()
        .filter_map(|id| nodes_by_id.get(id.as_str()).copied())
        .collect();
    selected_nodes.sort_by_key(|node| body_sort_key(node));
    let node_ids: Vec<String> = selected_nodes.iter().map(|n| n.id.clone()).collect();

    let mut included_edges = BTreeSet::new();
    let mut stub_edges = BTreeSet::new();
    let mut referenced_imports = BTreeSet::new();
    let mut referenced_strings = BTreeSet::new();

    for edge in &graph.edges {
        let from_selected = selected.contains(&edge.from_id);
        let to_selected = selected.contains(&edge.to_id);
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
                stub_edges.insert(PlanEdge::from_graph(edge));
            }
        }
    }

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

    PlanStep {
        step_id: "001".to_string(),
        title: "Seed slice".to_string(),
        node_ids,
        entrypoint_ids,
        export_ids,
        import_groups: import_groups(graph, Some(&referenced_imports)),
        key_string_ids,
        edges: included_edges.into_iter().collect(),
        edge_stubs: stub_edges.into_iter().collect(),
        top_edges: Vec::new(),
        hub_node_ids: Vec::new(),
    }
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

fn make_skeleton_step(graph: &Graph, budget: usize, tokenizer: &dyn Tokenizer) -> PlanStep {
    let mut hubs: Vec<&GraphNode> = graph
        .nodes
        .iter()
        .filter(|node| node.kind == "function" && node.noise == "app")
        .collect();
    hubs.sort_by(|a, b| b.relevance.cmp(&a.relevance).then_with(|| a.id.cmp(&b.id)));

    let mut step = PlanStep {
        step_id: "001".to_string(),
        title: "Skeleton".to_string(),
        node_ids: Vec::new(),
        entrypoint_ids: app_entries(graph),
        export_ids: app_exports(graph),
        import_groups: import_groups(graph, None),
        key_string_ids: skeleton_key_strings(graph),
        edges: Vec::new(),
        edge_stubs: Vec::new(),
        top_edges: skeleton_top_edges(graph),
        hub_node_ids: Vec::new(),
    };

    let reserve_for_hubs = budget / 4;
    let fixed_limit = budget.saturating_sub(reserve_for_hubs);
    trim_fixed_sections(graph, &mut step, tokenizer, fixed_limit);

    let fixed_estimate = estimate_plan_step(graph, &step, tokenizer);
    let mut remaining = budget.saturating_sub(fixed_estimate);
    for hub in hubs {
        let cost = hub.token_count + NODE_RENDER_OVERHEAD_TOKENS;
        if cost <= remaining {
            remaining -= cost;
            step.hub_node_ids.push(hub.id.clone());
            step.node_ids.push(hub.id.clone());
        }
    }

    let mut estimate = estimate_plan_step(graph, &step, tokenizer);
    while estimate > budget {
        let mut changed = false;
        if step.hub_node_ids.pop().is_some() {
            step.node_ids.pop();
            changed = true;
        } else if step.top_edges.pop().is_some() || step.key_string_ids.pop().is_some() {
            changed = true;
        } else if let Some(group) = step.import_groups.last_mut() {
            if group.ids.pop().is_some() {
                changed = true;
            }
            if group.ids.is_empty() {
                step.import_groups.pop();
                changed = true;
            }
        }
        if !changed {
            break;
        }
        estimate = estimate_plan_step(graph, &step, tokenizer);
    }
    step
}

fn trim_fixed_sections(
    graph: &Graph,
    step: &mut PlanStep,
    tokenizer: &dyn Tokenizer,
    limit: usize,
) {
    while estimate_plan_step(graph, step, tokenizer) > limit {
        if step.top_edges.pop().is_some() {
            continue;
        }
        if step.key_string_ids.pop().is_some() {
            continue;
        }
        let mut trimmed_import = false;
        if let Some(group) = step.import_groups.last_mut() {
            if group.ids.pop().is_some() {
                trimmed_import = true;
            }
            if group.ids.is_empty() {
                step.import_groups.pop();
                trimmed_import = true;
            }
        }
        if !trimmed_import {
            break;
        }
    }
}

fn edge_line(edge: &PlanEdge) -> String {
    format!("- `{}` -> `{}` ({})", edge.from_id, edge.to_id, edge.kind)
}

fn edge_stub_line(edge: &PlanEdge) -> String {
    format!(
        "- STUB `{}` -> `{}` ({}) — target outside budget",
        edge.from_id, edge.to_id, edge.kind
    )
}

pub fn estimate_plan_step(graph: &Graph, step: &PlanStep, tokenizer: &dyn Tokenizer) -> usize {
    let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let mut cost = BASE_PROMPT_OVERHEAD_TOKENS;
    for id in &step.node_ids {
        if let Some(node) = nodes_by_id.get(id.as_str()) {
            cost += node.token_count + NODE_RENDER_OVERHEAD_TOKENS;
        }
    }
    for id in &step.entrypoint_ids {
        if let Some(node) = nodes_by_id.get(id.as_str()) {
            cost += tokenizer.count_tokens(&format!(
                "- `{}` {} [status: {}]",
                node.id, node.name, node.status
            ));
        }
    }
    for id in &step.export_ids {
        if let Some(node) = nodes_by_id.get(id.as_str()) {
            cost += tokenizer.count_tokens(&format!(
                "- `{}` {} [status: {}]",
                node.id, node.name, node.status
            ));
        }
    }
    for group in &step.import_groups {
        cost += tokenizer.count_tokens(&format!("### {}", group.category));
        for id in &group.ids {
            if let Some(node) = nodes_by_id.get(id.as_str()) {
                cost += tokenizer.count_tokens(&format!("- `{}` {}", node.id, node.name));
            }
        }
    }
    for id in &step.key_string_ids {
        if let Some(node) = nodes_by_id.get(id.as_str()) {
            cost += tokenizer.count_tokens(&format!("- `{}` {}", node.id, node.name));
        }
    }
    for edge in &step.edges {
        cost += tokenizer.count_tokens(&edge_line(edge));
    }
    for edge in &step.edge_stubs {
        cost += tokenizer.count_tokens(&edge_stub_line(edge));
    }
    for edge in &step.top_edges {
        cost += tokenizer.count_tokens(&edge_line(edge));
    }
    cost
}
