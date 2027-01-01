use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::Value;

use crate::arch::Arch;
use crate::graph::{BinaryInfo, Graph, GraphNode};
use crate::plan::Plan;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffKind {
    Graph,
    Plan,
    Arch,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct NodeSummary {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub noise: String,
    pub category: String,
    pub status: String,
}

impl From<&GraphNode> for NodeSummary {
    fn from(node: &GraphNode) -> Self {
        Self {
            id: node.id.clone(),
            kind: node.kind.clone(),
            name: node.name.clone(),
            noise: node.noise.clone(),
            category: node.category.clone(),
            status: node.status.clone(),
        }
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct EdgeSummary {
    #[serde(rename = "from")]
    pub from_id: String,
    #[serde(rename = "to")]
    pub to_id: String,
    pub kind: String,
}

impl EdgeSummary {
    fn new(from_id: &str, to_id: &str, kind: &str) -> Self {
        Self {
            from_id: from_id.to_string(),
            to_id: to_id.to_string(),
            kind: kind.to_string(),
        }
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct FieldChange {
    pub id: String,
    pub from: String,
    pub to: String,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct NodeFieldChange {
    pub id: String,
    pub field: String,
    pub left: Value,
    pub right: Value,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct MetadataChange {
    pub field: String,
    pub left: Value,
    pub right: Value,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct GraphDiff {
    pub kind: String,
    pub identical: bool,
    pub added_nodes: Vec<NodeSummary>,
    pub removed_nodes: Vec<NodeSummary>,
    pub added_edges: Vec<EdgeSummary>,
    pub removed_edges: Vec<EdgeSummary>,
    pub status_changes: Vec<FieldChange>,
    pub category_changes: Vec<FieldChange>,
    pub classification_changes: Vec<FieldChange>,
    pub node_field_changes: Vec<NodeFieldChange>,
    pub metadata_changes: Vec<MetadataChange>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ListChange {
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct SeedChanges {
    pub requested: ListChange,
    pub resolved: ListChange,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RepresentationEntry {
    pub id: String,
    pub representation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excerpt_lines: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_tokens: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest_callee_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest_string_count: Option<usize>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RepresentationChange {
    pub id: String,
    pub from: String,
    pub to: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_excerpt_lines: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_excerpt_lines: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excerpt_lines_delta: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_estimated_tokens: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_estimated_tokens: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_tokens_delta: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_digest_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_digest_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest_sha256_changed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_digest_callee_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_digest_callee_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest_callee_count_delta: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_digest_string_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_digest_string_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest_string_count_delta: Option<i64>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct SinkPathStatusChange {
    pub sink_id: String,
    pub from: String,
    pub to: String,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct PlanDiff {
    pub kind: String,
    pub identical: bool,
    pub metadata_changes: Vec<MetadataChange>,
    pub estimated_tokens_delta: i64,
    pub seed_changes: SeedChanges,
    pub added_representations: Vec<RepresentationEntry>,
    pub removed_representations: Vec<RepresentationEntry>,
    pub changed_representations: Vec<RepresentationChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sink_path_status_changes: Vec<SinkPathStatusChange>,
    pub added_edges: Vec<EdgeSummary>,
    pub removed_edges: Vec<EdgeSummary>,
    pub added_edge_stubs: Vec<EdgeSummary>,
    pub removed_edge_stubs: Vec<EdgeSummary>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ArchTagDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub common: Vec<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ArchCapabilityDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
    pub common: Vec<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ArchTrustBoundaryDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
    pub before: BTreeMap<String, String>,
    pub after: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ArchSubsystemEdgeChange {
    #[serde(rename = "from")]
    pub from: String,
    pub to: String,
    pub count: usize,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ArchSubsystemDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub counts_before: BTreeMap<String, usize>,
    pub counts_after: BTreeMap<String, usize>,
    pub edges_added: Vec<ArchSubsystemEdgeChange>,
    pub edges_removed: Vec<ArchSubsystemEdgeChange>,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct ArchDiff {
    pub kind: String,
    pub identical: bool,
    pub left: BinaryInfo,
    pub right: BinaryInfo,
    pub metadata_changes: Vec<MetadataChange>,
    pub archetypes: ArchTagDiff,
    pub capabilities: ArchCapabilityDiff,
    pub trust_boundaries: ArchTrustBoundaryDiff,
    pub subsystems: ArchSubsystemDiff,
}

#[derive(Clone, Debug, PartialEq)]
pub enum DiffOutput {
    Graph(GraphDiff),
    Plan(PlanDiff),
    Arch(Box<ArchDiff>),
}

impl DiffOutput {
    pub fn is_identical(&self) -> bool {
        match self {
            DiffOutput::Graph(diff) => diff.identical,
            DiffOutput::Plan(diff) => diff.identical,
            DiffOutput::Arch(diff) => diff.identical,
        }
    }

    pub fn to_json_string(&self) -> Result<String> {
        let mut json = match self {
            DiffOutput::Graph(diff) => {
                serde_json::to_string_pretty(diff).context("failed to serialize graph diff")?
            }
            DiffOutput::Plan(diff) => {
                serde_json::to_string_pretty(diff).context("failed to serialize plan diff")?
            }
            DiffOutput::Arch(diff) => {
                serde_json::to_string_pretty(diff).context("failed to serialize arch diff")?
            }
        };
        json.push('\n');
        Ok(json)
    }

    pub fn to_text(&self) -> String {
        match self {
            DiffOutput::Graph(diff) => graph_diff_text(diff),
            DiffOutput::Plan(diff) => plan_diff_text(diff),
            DiffOutput::Arch(diff) => arch_diff_text(diff),
        }
    }
}

fn value_text(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "<unserializable>".to_string())
}

fn kind_label(kind: DiffKind) -> &'static str {
    match kind {
        DiffKind::Graph => "graph",
        DiffKind::Plan => "plan",
        DiffKind::Arch => "arch",
    }
}

fn detect_kind(text: &str, path: &Path) -> Result<DiffKind> {
    let value: Value = serde_json::from_str(text)
        .with_context(|| format!("failed to parse JSON {}", path.display()))?;
    let Some(object) = value.as_object() else {
        bail!("{} is not a JSON object", path.display());
    };
    if object.get("layer").and_then(Value::as_str) == Some("arch")
        || (object.contains_key("archetype_tags") && object.contains_key("subsystems"))
    {
        return Ok(DiffKind::Arch);
    }
    if object.contains_key("steps") && object.contains_key("mode") {
        return Ok(DiffKind::Plan);
    }
    if object.contains_key("nodes") && object.contains_key("edges") {
        return Ok(DiffKind::Graph);
    }
    bail!(
        "could not auto-detect artifact kind for {}; pass --kind graph, --kind plan, or --kind arch",
        path.display()
    )
}

pub fn diff_paths(left: &Path, right: &Path, kind: Option<DiffKind>) -> Result<DiffOutput> {
    let left_text =
        fs::read_to_string(left).with_context(|| format!("failed to read {}", left.display()))?;
    let right_text =
        fs::read_to_string(right).with_context(|| format!("failed to read {}", right.display()))?;
    let resolved_kind = match kind {
        Some(kind) => kind,
        None => {
            let left_kind = detect_kind(&left_text, left)?;
            let right_kind = detect_kind(&right_text, right)?;
            if left_kind != right_kind {
                bail!(
                    "cannot auto-diff {} ({}) against {} ({}); pass matching files or --kind",
                    left.display(),
                    kind_label(left_kind),
                    right.display(),
                    kind_label(right_kind)
                );
            }
            left_kind
        }
    };
    match resolved_kind {
        DiffKind::Graph => {
            let left_graph: Graph = serde_json::from_str(&left_text)
                .with_context(|| format!("failed to parse graph {}", left.display()))?;
            let right_graph: Graph = serde_json::from_str(&right_text)
                .with_context(|| format!("failed to parse graph {}", right.display()))?;
            Ok(DiffOutput::Graph(diff_graphs(&left_graph, &right_graph)?))
        }
        DiffKind::Plan => {
            let left_plan: Plan = serde_json::from_str(&left_text)
                .with_context(|| format!("failed to parse plan {}", left.display()))?;
            let right_plan: Plan = serde_json::from_str(&right_text)
                .with_context(|| format!("failed to parse plan {}", right.display()))?;
            Ok(DiffOutput::Plan(diff_plans(&left_plan, &right_plan)))
        }
        DiffKind::Arch => {
            let left_arch: Arch = serde_json::from_str(&left_text)
                .with_context(|| format!("failed to parse arch {}", left.display()))?;
            let right_arch: Arch = serde_json::from_str(&right_text)
                .with_context(|| format!("failed to parse arch {}", right.display()))?;
            Ok(DiffOutput::Arch(Box::new(diff_archs(
                &left_arch,
                &right_arch,
            ))))
        }
    }
}

fn node_value_map(node: &GraphNode) -> Result<BTreeMap<String, Value>> {
    let value = serde_json::to_value(node).context("failed to serialize node for diff")?;
    let Some(object) = value.as_object() else {
        bail!("serialized node {} is not an object", node.id);
    };
    Ok(object
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect())
}

pub fn diff_graphs(left: &Graph, right: &Graph) -> Result<GraphDiff> {
    let left_nodes: BTreeMap<&str, &GraphNode> = left
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let right_nodes: BTreeMap<&str, &GraphNode> = right
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();

    let mut added_nodes: Vec<NodeSummary> = right_nodes
        .iter()
        .filter(|(id, _)| !left_nodes.contains_key(*id))
        .map(|(_, node)| NodeSummary::from(*node))
        .collect();
    added_nodes.sort_by(|a, b| a.id.cmp(&b.id));

    let mut removed_nodes: Vec<NodeSummary> = left_nodes
        .iter()
        .filter(|(id, _)| !right_nodes.contains_key(*id))
        .map(|(_, node)| NodeSummary::from(*node))
        .collect();
    removed_nodes.sort_by(|a, b| a.id.cmp(&b.id));

    let left_edges: BTreeSet<EdgeSummary> = left
        .edges
        .iter()
        .map(|edge| EdgeSummary::new(&edge.from_id, &edge.to_id, &edge.kind))
        .collect();
    let right_edges: BTreeSet<EdgeSummary> = right
        .edges
        .iter()
        .map(|edge| EdgeSummary::new(&edge.from_id, &edge.to_id, &edge.kind))
        .collect();
    let added_edges: Vec<EdgeSummary> = right_edges.difference(&left_edges).cloned().collect();
    let removed_edges: Vec<EdgeSummary> = left_edges.difference(&right_edges).cloned().collect();

    let mut status_changes = Vec::new();
    let mut category_changes = Vec::new();
    let mut classification_changes = Vec::new();
    let mut node_field_changes = Vec::new();
    let common_ids: BTreeSet<&str> = left_nodes
        .keys()
        .filter(|id| right_nodes.contains_key(**id))
        .copied()
        .collect();
    for id in common_ids {
        let left_fields = node_value_map(left_nodes[id])?;
        let right_fields = node_value_map(right_nodes[id])?;
        let fields: BTreeSet<String> = left_fields
            .keys()
            .chain(right_fields.keys())
            .cloned()
            .collect();
        for field in fields {
            let left_value = left_fields.get(&field).cloned().unwrap_or(Value::Null);
            let right_value = right_fields.get(&field).cloned().unwrap_or(Value::Null);
            if left_value == right_value {
                continue;
            }
            if field == "status" {
                status_changes.push(FieldChange {
                    id: id.to_string(),
                    from: left_value.as_str().unwrap_or_default().to_string(),
                    to: right_value.as_str().unwrap_or_default().to_string(),
                });
            }
            if field == "category" {
                category_changes.push(FieldChange {
                    id: id.to_string(),
                    from: left_value.as_str().unwrap_or_default().to_string(),
                    to: right_value.as_str().unwrap_or_default().to_string(),
                });
            }
            if field == "noise" {
                classification_changes.push(FieldChange {
                    id: id.to_string(),
                    from: left_value.as_str().unwrap_or_default().to_string(),
                    to: right_value.as_str().unwrap_or_default().to_string(),
                });
            }
            node_field_changes.push(NodeFieldChange {
                id: id.to_string(),
                field,
                left: left_value,
                right: right_value,
            });
        }
    }

    let left_value = serde_json::to_value(left).context("failed to serialize left graph")?;
    let right_value = serde_json::to_value(right).context("failed to serialize right graph")?;
    let left_object = left_value
        .as_object()
        .context("serialized graph is not an object")?;
    let right_object = right_value
        .as_object()
        .context("serialized graph is not an object")?;
    let mut metadata_changes = Vec::new();
    let top_fields: BTreeSet<String> = left_object
        .keys()
        .chain(right_object.keys())
        .filter(|key| !matches!(key.as_str(), "nodes" | "edges"))
        .cloned()
        .collect();
    for field in top_fields {
        let left_field = left_object.get(&field).cloned().unwrap_or(Value::Null);
        let right_field = right_object.get(&field).cloned().unwrap_or(Value::Null);
        if left_field != right_field {
            metadata_changes.push(MetadataChange {
                field,
                left: left_field,
                right: right_field,
            });
        }
    }

    let identical = added_nodes.is_empty()
        && removed_nodes.is_empty()
        && added_edges.is_empty()
        && removed_edges.is_empty()
        && status_changes.is_empty()
        && category_changes.is_empty()
        && classification_changes.is_empty()
        && node_field_changes.is_empty()
        && metadata_changes.is_empty();

    Ok(GraphDiff {
        kind: "graph".to_string(),
        identical,
        added_nodes,
        removed_nodes,
        added_edges,
        removed_edges,
        status_changes,
        category_changes,
        classification_changes,
        node_field_changes,
        metadata_changes,
    })
}

fn list_change(left: &[String], right: &[String]) -> ListChange {
    let left_set: BTreeSet<&str> = left.iter().map(String::as_str).collect();
    let right_set: BTreeSet<&str> = right.iter().map(String::as_str).collect();
    ListChange {
        added: right_set
            .difference(&left_set)
            .map(|value| value.to_string())
            .collect(),
        removed: left_set
            .difference(&right_set)
            .map(|value| value.to_string())
            .collect(),
    }
}

fn plan_representations(plan: &Plan) -> BTreeMap<String, RepresentationEntry> {
    let rank = |representation: &str| match representation {
        "full" => 3,
        "digest" => 2,
        "stub" => 1,
        _ => 0,
    };
    let mut representations: BTreeMap<String, RepresentationEntry> = BTreeMap::new();
    for step in &plan.steps {
        let by_id: BTreeMap<&str, &crate::plan::PlanRepresentation> = step
            .representations
            .iter()
            .map(|entry| (entry.id.as_str(), entry))
            .collect();
        for id in &step.node_ids {
            let entry = by_id
                .get(id.as_str())
                .map(|entry| RepresentationEntry {
                    id: id.clone(),
                    representation: entry.representation.clone(),
                    excerpt_lines: entry.excerpt_lines,
                    estimated_tokens: entry.estimated_tokens,
                    digest_sha256: entry.digest_sha256.clone(),
                    digest_callee_count: entry.digest_callee_count,
                    digest_string_count: entry.digest_string_count,
                })
                .unwrap_or_else(|| RepresentationEntry {
                    id: id.clone(),
                    representation: "full".to_string(),
                    excerpt_lines: None,
                    estimated_tokens: None,
                    digest_sha256: None,
                    digest_callee_count: None,
                    digest_string_count: None,
                });
            representations
                .entry(id.clone())
                .and_modify(|existing| {
                    if rank(&entry.representation) > rank(&existing.representation) {
                        *existing = entry.clone();
                    }
                })
                .or_insert(entry);
        }
    }
    representations
}

fn plan_edges(plan: &Plan) -> (BTreeSet<EdgeSummary>, BTreeSet<EdgeSummary>) {
    let mut included = BTreeSet::new();
    let mut stubs = BTreeSet::new();
    for step in &plan.steps {
        for edge in step.edges.iter().chain(step.top_edges.iter()) {
            included.insert(EdgeSummary::new(&edge.from_id, &edge.to_id, &edge.kind));
        }
        for edge in &step.edge_stubs {
            stubs.insert(EdgeSummary::new(&edge.from_id, &edge.to_id, &edge.kind));
        }
    }
    for edge in &included {
        stubs.remove(edge);
    }
    (included, stubs)
}

fn plan_metadata_fields(plan: &Plan) -> Result<BTreeMap<String, Value>> {
    let mut fields = BTreeMap::new();
    fields.insert(
        "schema_version".to_string(),
        Value::from(plan.schema_version),
    );
    fields.insert("mode".to_string(), Value::String(plan.mode.clone()));
    fields.insert("style".to_string(), Value::String(plan.style.clone()));
    fields.insert(
        "binary".to_string(),
        serde_json::to_value(&plan.binary).context("failed to serialize binary metadata")?,
    );
    fields.insert("budget".to_string(), Value::from(plan.budget));
    fields.insert(
        "reduce_budget".to_string(),
        plan.reduce_budget.map(Value::from).unwrap_or(Value::Null),
    );
    fields.insert(
        "full_app_tokens".to_string(),
        Value::from(plan.full_app_tokens),
    );
    fields.insert(
        "direction".to_string(),
        Value::String(plan.direction.clone()),
    );
    fields.insert(
        "focus_categories".to_string(),
        serde_json::to_value(&plan.focus_categories)
            .context("failed to serialize focus categories")?,
    );
    fields.insert(
        "sinks".to_string(),
        serde_json::to_value(&plan.sinks).context("failed to serialize sinks")?,
    );
    fields.insert(
        "pruning".to_string(),
        serde_json::to_value(&plan.pruning).context("failed to serialize pruning accounting")?,
    );
    fields.insert(
        "mini".to_string(),
        plan.mini
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .context("failed to serialize mini accounting")?
            .unwrap_or(Value::Null),
    );
    fields.insert(
        "tool.zword_version".to_string(),
        Value::String(plan.tool.zword_version.clone()),
    );
    fields.insert(
        "tool.sig_db_sha256".to_string(),
        Value::String(plan.tool.sig_db_sha256.clone()),
    );
    fields.insert(
        "tool.sig_db_provenance".to_string(),
        Value::String(plan.tool.sig_db_provenance.clone()),
    );
    fields.insert(
        "tool.tokenizer".to_string(),
        Value::String(plan.tool.tokenizer.clone()),
    );
    fields.insert(
        "tool.tokenizer_version".to_string(),
        Value::String(plan.tool.tokenizer_version.clone()),
    );
    fields.insert(
        "tool.prompt_template_version".to_string(),
        Value::String(plan.tool.prompt_template_version.clone()),
    );
    fields.insert(
        "tool.prompt_template_sha256".to_string(),
        Value::String(plan.tool.prompt_template_sha256.clone()),
    );
    Ok(fields)
}

fn delta_i64(from: Option<usize>, to: Option<usize>) -> Option<i64> {
    Some(to? as i64 - from? as i64)
}

pub fn diff_plans(left: &Plan, right: &Plan) -> PlanDiff {
    let left_fields = plan_metadata_fields(left).unwrap_or_default();
    let right_fields = plan_metadata_fields(right).unwrap_or_default();
    let field_names: BTreeSet<String> = left_fields
        .keys()
        .chain(right_fields.keys())
        .cloned()
        .collect();
    let mut metadata_changes = Vec::new();
    for field in field_names {
        let left_value = left_fields.get(&field).cloned().unwrap_or(Value::Null);
        let right_value = right_fields.get(&field).cloned().unwrap_or(Value::Null);
        if left_value != right_value {
            metadata_changes.push(MetadataChange {
                field,
                left: left_value,
                right: right_value,
            });
        }
    }

    let estimated_tokens_delta = right.estimated_tokens as i64 - left.estimated_tokens as i64;
    let seed_changes = SeedChanges {
        requested: list_change(&left.requested_seeds, &right.requested_seeds),
        resolved: list_change(&left.resolved_seeds, &right.resolved_seeds),
    };

    let left_reps = plan_representations(left);
    let right_reps = plan_representations(right);
    let mut added_representations = Vec::new();
    let mut removed_representations = Vec::new();
    let mut changed_representations = Vec::new();
    for (id, right_entry) in &right_reps {
        match left_reps.get(id) {
            None => added_representations.push(right_entry.clone()),
            Some(left_entry) => {
                if left_entry != right_entry {
                    let excerpt_lines_delta =
                        delta_i64(left_entry.excerpt_lines, right_entry.excerpt_lines);
                    let estimated_tokens_delta =
                        delta_i64(left_entry.estimated_tokens, right_entry.estimated_tokens);
                    let digest_sha256_changed =
                        match (&left_entry.digest_sha256, &right_entry.digest_sha256) {
                            (Some(left_hash), Some(right_hash)) => Some(left_hash != right_hash),
                            _ => None,
                        };
                    let digest_callee_count_delta = delta_i64(
                        left_entry.digest_callee_count,
                        right_entry.digest_callee_count,
                    );
                    let digest_string_count_delta = delta_i64(
                        left_entry.digest_string_count,
                        right_entry.digest_string_count,
                    );
                    changed_representations.push(RepresentationChange {
                        id: id.clone(),
                        from: left_entry.representation.clone(),
                        to: right_entry.representation.clone(),
                        from_excerpt_lines: left_entry.excerpt_lines,
                        to_excerpt_lines: right_entry.excerpt_lines,
                        excerpt_lines_delta,
                        from_estimated_tokens: left_entry.estimated_tokens,
                        to_estimated_tokens: right_entry.estimated_tokens,
                        estimated_tokens_delta,
                        from_digest_sha256: left_entry.digest_sha256.clone(),
                        to_digest_sha256: right_entry.digest_sha256.clone(),
                        digest_sha256_changed,
                        from_digest_callee_count: left_entry.digest_callee_count,
                        to_digest_callee_count: right_entry.digest_callee_count,
                        digest_callee_count_delta,
                        from_digest_string_count: left_entry.digest_string_count,
                        to_digest_string_count: right_entry.digest_string_count,
                        digest_string_count_delta,
                    });
                }
            }
        }
    }
    for (id, left_entry) in &left_reps {
        if !right_reps.contains_key(id) {
            removed_representations.push(left_entry.clone());
        }
    }
    added_representations.sort_by(|a, b| a.id.cmp(&b.id));
    removed_representations.sort_by(|a, b| a.id.cmp(&b.id));
    changed_representations.sort_by(|a, b| a.id.cmp(&b.id));

    let left_sink_status: BTreeMap<&str, &str> = left
        .pruning
        .sink_records
        .iter()
        .map(|record| (record.sink_id.as_str(), record.path_status.as_str()))
        .collect();
    let right_sink_status: BTreeMap<&str, &str> = right
        .pruning
        .sink_records
        .iter()
        .map(|record| (record.sink_id.as_str(), record.path_status.as_str()))
        .collect();
    let sink_ids: BTreeSet<&str> = left_sink_status
        .keys()
        .chain(right_sink_status.keys())
        .copied()
        .collect();
    let mut sink_path_status_changes = Vec::new();
    for sink_id in sink_ids {
        let from = left_sink_status.get(sink_id).copied().unwrap_or("absent");
        let to = right_sink_status.get(sink_id).copied().unwrap_or("absent");
        if from != to {
            sink_path_status_changes.push(SinkPathStatusChange {
                sink_id: sink_id.to_string(),
                from: from.to_string(),
                to: to.to_string(),
            });
        }
    }

    let (left_edges, left_stubs) = plan_edges(left);
    let (right_edges, right_stubs) = plan_edges(right);
    let added_edges: Vec<EdgeSummary> = right_edges.difference(&left_edges).cloned().collect();
    let removed_edges: Vec<EdgeSummary> = left_edges.difference(&right_edges).cloned().collect();
    let added_edge_stubs: Vec<EdgeSummary> = right_stubs.difference(&left_stubs).cloned().collect();
    let removed_edge_stubs: Vec<EdgeSummary> =
        left_stubs.difference(&right_stubs).cloned().collect();

    let identical = metadata_changes.is_empty()
        && estimated_tokens_delta == 0
        && seed_changes.requested.added.is_empty()
        && seed_changes.requested.removed.is_empty()
        && seed_changes.resolved.added.is_empty()
        && seed_changes.resolved.removed.is_empty()
        && added_representations.is_empty()
        && removed_representations.is_empty()
        && changed_representations.is_empty()
        && sink_path_status_changes.is_empty()
        && added_edges.is_empty()
        && removed_edges.is_empty()
        && added_edge_stubs.is_empty()
        && removed_edge_stubs.is_empty();

    PlanDiff {
        kind: "plan".to_string(),
        identical,
        metadata_changes,
        estimated_tokens_delta,
        seed_changes,
        added_representations,
        removed_representations,
        changed_representations,
        sink_path_status_changes,
        added_edges,
        removed_edges,
        added_edge_stubs,
        removed_edge_stubs,
    }
}

fn push_field_changes(lines: &mut Vec<String>, title: &str, changes: &[FieldChange]) {
    if changes.is_empty() {
        return;
    }
    lines.push(format!("{title} ({}):", changes.len()));
    for change in changes {
        lines.push(format!(
            "  ~ `{}`: `{}` -> `{}`",
            change.id, change.from, change.to
        ));
    }
}

fn push_metadata_changes(lines: &mut Vec<String>, changes: &[MetadataChange]) {
    if changes.is_empty() {
        return;
    }
    lines.push(format!("metadata_changes ({}):", changes.len()));
    for change in changes {
        lines.push(format!(
            "  ~ {}: {} -> {}",
            change.field,
            value_text(&change.left),
            value_text(&change.right)
        ));
    }
}

fn push_edges(lines: &mut Vec<String>, title: &str, edges: &[EdgeSummary], prefix: char) {
    if edges.is_empty() {
        return;
    }
    lines.push(format!("{title} ({}):", edges.len()));
    for edge in edges {
        lines.push(format!(
            "  {prefix} `{}` -> `{}` ({})",
            edge.from_id, edge.to_id, edge.kind
        ));
    }
}

fn graph_diff_text(diff: &GraphDiff) -> String {
    let mut lines = vec![format!(
        "graph diff: {}",
        if diff.identical {
            "identical"
        } else {
            "changed"
        }
    )];
    if !diff.added_nodes.is_empty() {
        lines.push(format!("added_nodes ({}):", diff.added_nodes.len()));
        for node in &diff.added_nodes {
            lines.push(format!(
                "  + `{}` [{} {} {} {}] {}",
                node.id, node.kind, node.noise, node.category, node.status, node.name
            ));
        }
    }
    if !diff.removed_nodes.is_empty() {
        lines.push(format!("removed_nodes ({}):", diff.removed_nodes.len()));
        for node in &diff.removed_nodes {
            lines.push(format!(
                "  - `{}` [{} {} {} {}] {}",
                node.id, node.kind, node.noise, node.category, node.status, node.name
            ));
        }
    }
    push_edges(&mut lines, "added_edges", &diff.added_edges, '+');
    push_edges(&mut lines, "removed_edges", &diff.removed_edges, '-');
    push_field_changes(&mut lines, "status_changes", &diff.status_changes);
    push_field_changes(&mut lines, "category_changes", &diff.category_changes);
    push_field_changes(
        &mut lines,
        "classification_changes",
        &diff.classification_changes,
    );
    if !diff.node_field_changes.is_empty() {
        lines.push(format!(
            "node_field_changes ({}):",
            diff.node_field_changes.len()
        ));
        for change in &diff.node_field_changes {
            lines.push(format!(
                "  ~ `{}`.{}: {} -> {}",
                change.id,
                change.field,
                value_text(&change.left),
                value_text(&change.right)
            ));
        }
    }
    push_metadata_changes(&mut lines, &diff.metadata_changes);
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn plan_diff_text(diff: &PlanDiff) -> String {
    let mut lines = vec![format!(
        "plan diff: {}",
        if diff.identical {
            "identical"
        } else {
            "changed"
        }
    )];
    push_metadata_changes(&mut lines, &diff.metadata_changes);
    if diff.estimated_tokens_delta != 0 {
        lines.push(format!(
            "estimated_tokens_delta: {}",
            diff.estimated_tokens_delta
        ));
    }
    if !diff.seed_changes.requested.added.is_empty()
        || !diff.seed_changes.requested.removed.is_empty()
        || !diff.seed_changes.resolved.added.is_empty()
        || !diff.seed_changes.resolved.removed.is_empty()
    {
        lines.push("seed_changes:".to_string());
        for (label, change) in [
            ("requested", &diff.seed_changes.requested),
            ("resolved", &diff.seed_changes.resolved),
        ] {
            if !change.added.is_empty() {
                lines.push(format!("  {label} added: {}", change.added.join(", ")));
            }
            if !change.removed.is_empty() {
                lines.push(format!("  {label} removed: {}", change.removed.join(", ")));
            }
        }
    }
    if !diff.added_representations.is_empty() {
        lines.push(format!(
            "added_representations ({}):",
            diff.added_representations.len()
        ));
        for entry in &diff.added_representations {
            lines.push(format!("  + `{}`: {}", entry.id, entry.representation));
        }
    }
    if !diff.removed_representations.is_empty() {
        lines.push(format!(
            "removed_representations ({}):",
            diff.removed_representations.len()
        ));
        for entry in &diff.removed_representations {
            lines.push(format!("  - `{}`: {}", entry.id, entry.representation));
        }
    }
    if !diff.changed_representations.is_empty() {
        lines.push(format!(
            "changed_representations ({}):",
            diff.changed_representations.len()
        ));
        for change in &diff.changed_representations {
            let mut details = Vec::new();
            if let (Some(from), Some(to)) = (change.from_excerpt_lines, change.to_excerpt_lines) {
                if change.from == "digest" || change.to == "digest" {
                    let delta = change
                        .excerpt_lines_delta
                        .unwrap_or(to as i64 - from as i64);
                    details.push(format!("excerpt_lines {from} -> {to} (delta {delta:+})"));
                }
            }
            if let (Some(from), Some(to)) =
                (change.from_estimated_tokens, change.to_estimated_tokens)
            {
                let delta = change
                    .estimated_tokens_delta
                    .unwrap_or(to as i64 - from as i64);
                details.push(format!("est_tokens {from} -> {to} (delta {delta:+})"));
            }
            if let (Some(from), Some(to)) = (
                change.from_digest_callee_count,
                change.to_digest_callee_count,
            ) {
                let delta = change
                    .digest_callee_count_delta
                    .unwrap_or(to as i64 - from as i64);
                details.push(format!("callees {from} -> {to} (delta {delta:+})"));
            }
            if let (Some(from), Some(to)) = (
                change.from_digest_string_count,
                change.to_digest_string_count,
            ) {
                let delta = change
                    .digest_string_count_delta
                    .unwrap_or(to as i64 - from as i64);
                details.push(format!("strings {from} -> {to} (delta {delta:+})"));
            }
            if change.digest_sha256_changed == Some(true) {
                if let (Some(from), Some(to)) = (
                    change.from_digest_sha256.as_deref(),
                    change.to_digest_sha256.as_deref(),
                ) {
                    details.push(format!(
                        "digest_sha256 {} -> {}",
                        &from[..from.len().min(12)],
                        &to[..to.len().min(12)]
                    ));
                }
            }
            if details.is_empty() {
                lines.push(format!(
                    "  ~ `{}`: {} -> {}",
                    change.id, change.from, change.to
                ));
            } else {
                lines.push(format!(
                    "  ~ `{}`: {} -> {} [{}]",
                    change.id,
                    change.from,
                    change.to,
                    details.join(", ")
                ));
            }
        }
    }
    if !diff.sink_path_status_changes.is_empty() {
        lines.push(format!(
            "sink_path_status_changes ({}):",
            diff.sink_path_status_changes.len()
        ));
        for change in &diff.sink_path_status_changes {
            lines.push(format!(
                "  ~ `{}`: {} -> {}",
                change.sink_id, change.from, change.to
            ));
        }
    }
    push_edges(&mut lines, "added_edges", &diff.added_edges, '+');
    push_edges(&mut lines, "removed_edges", &diff.removed_edges, '-');
    push_edges(&mut lines, "added_edge_stubs", &diff.added_edge_stubs, '+');
    push_edges(
        &mut lines,
        "removed_edge_stubs",
        &diff.removed_edge_stubs,
        '-',
    );
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn arch_metadata_fields(arch: &Arch) -> BTreeMap<String, Value> {
    let mut fields = BTreeMap::new();
    fields.insert(
        "binary.sha256".to_string(),
        Value::String(arch.binary.sha256.clone()),
    );
    fields.insert(
        "binary.name".to_string(),
        Value::String(arch.binary.name.clone()),
    );
    fields.insert(
        "tool.zword_version".to_string(),
        Value::String(arch.tool.zword_version.clone()),
    );
    fields.insert(
        "tool.tokenizer".to_string(),
        Value::String(arch.tool.tokenizer.clone()),
    );
    fields.insert(
        "tool.tokenizer_version".to_string(),
        Value::String(arch.tool.tokenizer_version.clone()),
    );
    fields.insert(
        "tool.prompt_template_version".to_string(),
        Value::String(arch.tool.prompt_template_version.clone()),
    );
    fields.insert(
        "tool.prompt_template_sha256".to_string(),
        Value::String(arch.tool.prompt_template_sha256.clone()),
    );
    fields
}

fn flat_trust_boundaries(arch: &Arch) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (section, facts) in [
        ("untrusted_inputs", &arch.trust_boundaries.untrusted_inputs),
        ("side_effects", &arch.trust_boundaries.side_effects),
    ] {
        for (key, fact) in facts {
            out.insert(format!("{section}.{key}"), fact.status.clone());
        }
    }
    out
}

pub fn diff_archs(left: &Arch, right: &Arch) -> ArchDiff {
    let left_fields = arch_metadata_fields(left);
    let right_fields = arch_metadata_fields(right);
    let field_names: BTreeSet<String> = left_fields
        .keys()
        .chain(right_fields.keys())
        .cloned()
        .collect();
    let mut metadata_changes = Vec::new();
    for field in field_names {
        let left_value = left_fields.get(&field).cloned().unwrap_or(Value::Null);
        let right_value = right_fields.get(&field).cloned().unwrap_or(Value::Null);
        if left_value != right_value {
            metadata_changes.push(MetadataChange {
                field,
                left: left_value,
                right: right_value,
            });
        }
    }

    let left_tags: BTreeSet<String> = left
        .archetype_tags
        .iter()
        .map(|tag| tag.tag.clone())
        .collect();
    let right_tags: BTreeSet<String> = right
        .archetype_tags
        .iter()
        .map(|tag| tag.tag.clone())
        .collect();
    let archetypes = ArchTagDiff {
        added: right_tags.difference(&left_tags).cloned().collect(),
        removed: left_tags.difference(&right_tags).cloned().collect(),
        common: left_tags.intersection(&right_tags).cloned().collect(),
    };

    let left_caps: BTreeSet<String> = left.capabilities.keys().cloned().collect();
    let right_caps: BTreeSet<String> = right.capabilities.keys().cloned().collect();
    let capability_signature = |arch: &Arch, key: &str| -> Option<(String, String)> {
        arch.capabilities.get(key).map(|capability| {
            (
                capability.provenance.clone(),
                capability.reachability.clone(),
            )
        })
    };
    let changed_caps: Vec<String> = left_caps
        .intersection(&right_caps)
        .filter(|key| capability_signature(left, key) != capability_signature(right, key))
        .cloned()
        .collect();
    let capabilities = ArchCapabilityDiff {
        added: right_caps.difference(&left_caps).cloned().collect(),
        removed: left_caps.difference(&right_caps).cloned().collect(),
        changed: changed_caps,
        common: left_caps.intersection(&right_caps).cloned().collect(),
    };

    let left_boundaries = flat_trust_boundaries(left);
    let right_boundaries = flat_trust_boundaries(right);
    let boundary_keys: BTreeSet<String> = left_boundaries
        .keys()
        .chain(right_boundaries.keys())
        .cloned()
        .collect();
    let mut boundary_added = Vec::new();
    let mut boundary_removed = Vec::new();
    let mut boundary_changed = Vec::new();
    for key in &boundary_keys {
        match (left_boundaries.get(key), right_boundaries.get(key)) {
            (None, Some(_)) => boundary_added.push(key.clone()),
            (Some(_), None) => boundary_removed.push(key.clone()),
            (Some(before), Some(after)) if before != after => boundary_changed.push(key.clone()),
            _ => {}
        }
    }
    let trust_boundaries = ArchTrustBoundaryDiff {
        added: boundary_added,
        removed: boundary_removed,
        changed: boundary_changed,
        before: left_boundaries,
        after: right_boundaries,
    };

    let subsystem_counts = |arch: &Arch| -> BTreeMap<String, usize> {
        arch.subsystems
            .subsystems
            .iter()
            .map(|item| (item.name.clone(), item.function_count))
            .collect()
    };
    let subsystem_edges = |arch: &Arch| -> BTreeMap<(String, String), usize> {
        arch.subsystems
            .inter_subsystem_edges
            .iter()
            .map(|edge| ((edge.from.clone(), edge.to.clone()), edge.count))
            .collect()
    };
    let left_counts = subsystem_counts(left);
    let right_counts = subsystem_counts(right);
    let left_edges = subsystem_edges(left);
    let right_edges = subsystem_edges(right);
    let left_subs: BTreeSet<String> = left_counts.keys().cloned().collect();
    let right_subs: BTreeSet<String> = right_counts.keys().cloned().collect();
    let edges_added: Vec<ArchSubsystemEdgeChange> = right_edges
        .iter()
        .filter(|(key, _)| !left_edges.contains_key(*key))
        .map(|((from, to), count)| ArchSubsystemEdgeChange {
            from: from.clone(),
            to: to.clone(),
            count: *count,
        })
        .collect();
    let edges_removed: Vec<ArchSubsystemEdgeChange> = left_edges
        .iter()
        .filter(|(key, _)| !right_edges.contains_key(*key))
        .map(|((from, to), count)| ArchSubsystemEdgeChange {
            from: from.clone(),
            to: to.clone(),
            count: *count,
        })
        .collect();
    let subsystems = ArchSubsystemDiff {
        added: right_subs.difference(&left_subs).cloned().collect(),
        removed: left_subs.difference(&right_subs).cloned().collect(),
        counts_before: left_counts,
        counts_after: right_counts,
        edges_added,
        edges_removed,
    };

    let identical = metadata_changes.is_empty()
        && archetypes.added.is_empty()
        && archetypes.removed.is_empty()
        && capabilities.added.is_empty()
        && capabilities.removed.is_empty()
        && capabilities.changed.is_empty()
        && trust_boundaries.added.is_empty()
        && trust_boundaries.removed.is_empty()
        && trust_boundaries.changed.is_empty()
        && subsystems.added.is_empty()
        && subsystems.removed.is_empty()
        && subsystems.edges_added.is_empty()
        && subsystems.edges_removed.is_empty()
        && subsystems.counts_before == subsystems.counts_after;

    ArchDiff {
        kind: "arch".to_string(),
        identical,
        left: left.binary.clone(),
        right: right.binary.clone(),
        metadata_changes,
        archetypes,
        capabilities,
        trust_boundaries,
        subsystems,
    }
}

fn arch_diff_text(diff: &ArchDiff) -> String {
    let mut lines = vec![format!(
        "arch diff: {}",
        if diff.identical {
            "identical"
        } else {
            "changed"
        }
    )];
    push_metadata_changes(&mut lines, &diff.metadata_changes);
    if !diff.archetypes.added.is_empty() || !diff.archetypes.removed.is_empty() {
        lines.push(format!(
            "role_tags ({} added, {} removed):",
            diff.archetypes.added.len(),
            diff.archetypes.removed.len()
        ));
        for tag in &diff.archetypes.added {
            lines.push(format!("  + {tag}"));
        }
        for tag in &diff.archetypes.removed {
            lines.push(format!("  - {tag}"));
        }
    }
    if !diff.capabilities.added.is_empty()
        || !diff.capabilities.removed.is_empty()
        || !diff.capabilities.changed.is_empty()
    {
        lines.push(format!(
            "capabilities ({} added, {} removed, {} changed):",
            diff.capabilities.added.len(),
            diff.capabilities.removed.len(),
            diff.capabilities.changed.len()
        ));
        for name in &diff.capabilities.added {
            lines.push(format!("  + {name}"));
        }
        for name in &diff.capabilities.removed {
            lines.push(format!("  - {name}"));
        }
        for name in &diff.capabilities.changed {
            lines.push(format!("  ~ {name}"));
        }
    }
    if !diff.trust_boundaries.added.is_empty()
        || !diff.trust_boundaries.removed.is_empty()
        || !diff.trust_boundaries.changed.is_empty()
    {
        lines.push(format!(
            "trust_boundaries ({} added, {} removed, {} changed):",
            diff.trust_boundaries.added.len(),
            diff.trust_boundaries.removed.len(),
            diff.trust_boundaries.changed.len()
        ));
        for key in &diff.trust_boundaries.added {
            lines.push(format!(
                "  + {key}: {}",
                diff.trust_boundaries
                    .after
                    .get(key)
                    .cloned()
                    .unwrap_or_default()
            ));
        }
        for key in &diff.trust_boundaries.removed {
            lines.push(format!(
                "  - {key}: {}",
                diff.trust_boundaries
                    .before
                    .get(key)
                    .cloned()
                    .unwrap_or_default()
            ));
        }
        for key in &diff.trust_boundaries.changed {
            lines.push(format!(
                "  ~ {key}: {} -> {}",
                diff.trust_boundaries
                    .before
                    .get(key)
                    .cloned()
                    .unwrap_or_default(),
                diff.trust_boundaries
                    .after
                    .get(key)
                    .cloned()
                    .unwrap_or_default()
            ));
        }
    }
    if !diff.subsystems.added.is_empty()
        || !diff.subsystems.removed.is_empty()
        || diff.subsystems.counts_before != diff.subsystems.counts_after
        || !diff.subsystems.edges_added.is_empty()
        || !diff.subsystems.edges_removed.is_empty()
    {
        lines.push(format!(
            "subsystems ({} added, {} removed):",
            diff.subsystems.added.len(),
            diff.subsystems.removed.len()
        ));
        for name in &diff.subsystems.added {
            lines.push(format!("  + {name}"));
        }
        for name in &diff.subsystems.removed {
            lines.push(format!("  - {name}"));
        }
        let names: BTreeSet<&String> = diff
            .subsystems
            .counts_before
            .keys()
            .chain(diff.subsystems.counts_after.keys())
            .collect();
        for name in names {
            let before = diff.subsystems.counts_before.get(name);
            let after = diff.subsystems.counts_after.get(name);
            if before != after {
                lines.push(format!(
                    "  ~ {name}: {} -> {}",
                    before
                        .map(usize::to_string)
                        .unwrap_or_else(|| "absent".to_string()),
                    after
                        .map(usize::to_string)
                        .unwrap_or_else(|| "absent".to_string())
                ));
            }
        }
        for edge in &diff.subsystems.edges_added {
            lines.push(format!(
                "  + edge {} -> {} ({})",
                edge.from, edge.to, edge.count
            ));
        }
        for edge in &diff.subsystems.edges_removed {
            lines.push(format!(
                "  - edge {} -> {} ({})",
                edge.from, edge.to, edge.count
            ));
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::{BinaryInfo, GraphStats, Scc, ToolInfo};
    use crate::plan::{PlanEdge, PlanRepresentation, PlanStep};

    fn graph_fixture() -> Graph {
        let node = |id: &str, noise: &str, category: &str, status: &str| GraphNode {
            id: id.to_string(),
            kind: "function".to_string(),
            name: id.to_string(),
            category: category.to_string(),
            address: None,
            is_entry: false,
            is_export: false,
            is_import: false,
            library_provenance: String::new(),
            noise: noise.to_string(),
            status: status.to_string(),
            untrusted: true,
            scc_id: None,
            topo_order: 0,
            distance: None,
            in_degree: 0,
            out_degree: 0,
            string_refs: 0,
            import_refs: 0,
            relevance: 0,
            token_count: 0,
            string_provenance: String::new(),
            truncated: false,
        };
        Graph {
            schema_version: 1,
            binary: BinaryInfo {
                sha256: "abc".to_string(),
                name: "fixture".to_string(),
            },
            tool: ToolInfo {
                zword_version: "0.2.6".to_string(),
                sig_db_sha256: String::new(),
                sig_db_provenance: "none".to_string(),
                tokenizer: "p2p-heuristic".to_string(),
                tokenizer_version: "1".to_string(),
                prompt_template_version: "5".to_string(),
                prompt_template_sha256: "tpl".to_string(),
            },
            nodes: vec![
                node("fn:0x1", "app", "process", "complete"),
                node("fn:0x2", "thunk", "env", "partial"),
            ],
            edges: vec![
                crate::graph::GraphEdge {
                    from_id: "fn:0x1".to_string(),
                    to_id: "fn:0x2".to_string(),
                    kind: "call".to_string(),
                },
                crate::graph::GraphEdge {
                    from_id: "fn:0x2".to_string(),
                    to_id: "imp:puts".to_string(),
                    kind: "call".to_string(),
                },
            ],
            sccs: vec![Scc {
                id: "scc:0".to_string(),
                members: vec!["fn:0x1".to_string()],
                cyclic: false,
            }],
            condensation_edges: Vec::new(),
            constant_matches: Vec::new(),
            stats: GraphStats::default(),
        }
    }

    fn plan_fixture() -> Plan {
        Plan {
            schema_version: 1,
            mode: "slice".to_string(),
            style: "code".to_string(),
            binary: BinaryInfo {
                sha256: "abc".to_string(),
                name: "fixture".to_string(),
            },
            tool: ToolInfo {
                zword_version: "0.2.6".to_string(),
                sig_db_sha256: String::new(),
                sig_db_provenance: "none".to_string(),
                tokenizer: "p2p-heuristic".to_string(),
                tokenizer_version: "1".to_string(),
                prompt_template_version: "5".to_string(),
                prompt_template_sha256: "tpl".to_string(),
            },
            budget: 1000,
            reduce_budget: None,
            estimated_tokens: 900,
            full_app_tokens: 2000,
            direction: "forward".to_string(),
            focus_categories: Vec::new(),
            sinks: Vec::new(),
            pruning: crate::plan::PruningAccounting::default(),
            mini: None,
            requested_seeds: vec!["fn:0x1".to_string()],
            resolved_seeds: vec!["fn:0x1".to_string()],
            steps: vec![PlanStep {
                step_id: "001".to_string(),
                title: "Seed slice".to_string(),
                node_ids: vec!["fn:0x1".to_string()],
                representations: vec![PlanRepresentation {
                    id: "fn:0x1".to_string(),
                    representation: "full".to_string(),
                    excerpt_lines: None,
                    estimated_tokens: None,
                    digest_sha256: None,
                    digest_callee_count: None,
                    digest_string_count: None,
                }],
                estimated_tokens: 900,
                depends_on: Vec::new(),
                leaf_step_ids: Vec::new(),
                entrypoint_ids: Vec::new(),
                export_ids: Vec::new(),
                import_groups: Vec::new(),
                key_string_ids: Vec::new(),
                edges: vec![PlanEdge {
                    from_id: "fn:0x1".to_string(),
                    to_id: "fn:0x2".to_string(),
                    kind: "call".to_string(),
                }],
                edge_stubs: Vec::new(),
                top_edges: Vec::new(),
                hub_node_ids: Vec::new(),
                sink_section_lines: Vec::new(),
            }],
        }
    }

    #[test]
    fn identical_graphs_and_plans_report_identical() {
        let graph = graph_fixture();
        let graph_diff = diff_graphs(&graph, &graph).unwrap();
        assert!(graph_diff.identical);
        let plan = plan_fixture();
        let plan_diff = diff_plans(&plan, &plan);
        assert!(plan_diff.identical);
    }

    #[test]
    fn graph_diff_reports_all_canonical_changes() {
        let left = graph_fixture();
        let mut right = graph_fixture();
        right.nodes[0].status = "partial".to_string();
        right.nodes[0].category = "network".to_string();
        right.nodes[1].noise = "app".to_string();
        right.nodes.push(GraphNode {
            id: "fn:0x3".to_string(),
            ..right.nodes[1].clone()
        });
        right.nodes[1].id = "fn:0x2".to_string();
        right.edges.remove(0);
        right.edges.push(crate::graph::GraphEdge {
            from_id: "fn:0x1".to_string(),
            to_id: "fn:0x3".to_string(),
            kind: "call".to_string(),
        });
        let diff = diff_graphs(&left, &right).unwrap();
        assert!(!diff.identical);
        assert_eq!(diff.added_nodes[0].id, "fn:0x3");
        assert!(diff.removed_nodes.is_empty());
        assert_eq!(diff.status_changes[0].from, "complete");
        assert_eq!(diff.status_changes[0].to, "partial");
        assert_eq!(diff.category_changes[0].to, "network");
        assert_eq!(diff.classification_changes[0].to, "app");
        assert_eq!(diff.added_edges[0].to_id, "fn:0x3");
        assert_eq!(diff.removed_edges[0].to_id, "fn:0x2");
        assert!(diff
            .node_field_changes
            .iter()
            .any(|change| change.id == "fn:0x1" && change.field == "status"));
    }

    #[test]
    fn plan_diff_reports_budget_rep_seed_and_edge_changes() {
        let left = plan_fixture();
        let mut right = plan_fixture();
        right.budget = 2000;
        right.estimated_tokens = 1500;
        right.resolved_seeds.push("fn:0x2".to_string());
        right.steps[0].representations[0].representation = "digest".to_string();
        right.steps[0].representations[0].excerpt_lines = Some(12);
        right.steps[0].edges.clear();
        right.steps[0].edge_stubs.push(PlanEdge {
            from_id: "fn:0x1".to_string(),
            to_id: "fn:0x2".to_string(),
            kind: "call".to_string(),
        });
        let diff = diff_plans(&left, &right);
        assert!(!diff.identical);
        assert_eq!(diff.estimated_tokens_delta, 600);
        assert!(diff
            .metadata_changes
            .iter()
            .any(|change| change.field == "budget"));
        assert_eq!(diff.seed_changes.resolved.added, vec!["fn:0x2".to_string()]);
        assert_eq!(diff.changed_representations[0].from, "full");
        assert_eq!(diff.changed_representations[0].to, "digest");
        assert_eq!(diff.removed_edges.len(), 1);
        assert_eq!(diff.added_edge_stubs.len(), 1);
    }

    #[test]
    fn changed_digests_report_meaningful_deltas_in_text_and_json() {
        let left = plan_fixture();
        let mut right = plan_fixture();
        right.steps[0].representations[0] = PlanRepresentation {
            id: "fn:0x1".to_string(),
            representation: "digest".to_string(),
            excerpt_lines: Some(80),
            estimated_tokens: Some(900),
            digest_sha256: Some(
                "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
            ),
            digest_callee_count: Some(4),
            digest_string_count: Some(2),
        };
        let mut left = left;
        left.steps[0].representations[0] = PlanRepresentation {
            id: "fn:0x1".to_string(),
            representation: "digest".to_string(),
            excerpt_lines: Some(120),
            estimated_tokens: Some(1250),
            digest_sha256: Some(
                "2222222222222222222222222222222222222222222222222222222222222222".to_string(),
            ),
            digest_callee_count: Some(3),
            digest_string_count: Some(1),
        };
        let diff = diff_plans(&left, &right);
        let change = &diff.changed_representations[0];
        assert_eq!(change.excerpt_lines_delta, Some(-40));
        assert_eq!(change.estimated_tokens_delta, Some(-350));
        assert_eq!(change.digest_callee_count_delta, Some(1));
        assert_eq!(change.digest_string_count_delta, Some(1));
        assert_eq!(change.digest_sha256_changed, Some(true));
        let text = DiffOutput::Plan(diff.clone()).to_text();
        assert!(text.contains("excerpt_lines 120 -> 80 (delta -40)"));
        assert!(text.contains("est_tokens 1250 -> 900 (delta -350)"));
        assert!(text.contains("callees 3 -> 4 (delta +1)"));
        assert!(text.contains("strings 1 -> 2 (delta +1)"));
        assert!(text.contains("digest_sha256 222222222222 -> 111111111111"));
        let json = DiffOutput::Plan(diff).to_json_string().unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        let changed = &value["changed_representations"][0];
        assert_eq!(changed["excerpt_lines_delta"], -40);
        assert_eq!(changed["estimated_tokens_delta"], -350);
        assert_eq!(changed["digest_callee_count_delta"], 1);
        assert_eq!(changed["digest_string_count_delta"], 1);
        assert_eq!(changed["digest_sha256_changed"], true);
        assert_eq!(changed["from_digest_sha256"], "2".repeat(64));
        assert_eq!(changed["to_digest_sha256"], "1".repeat(64));
    }

    #[test]
    fn arch_diff_reports_tags_capabilities_boundaries_and_subsystems() {
        use crate::arch::{
            build_arch, ArchCapability, ArchTag, BoundaryFact, ReachabilityDetail, SubsystemEdge,
        };
        let graph = graph_fixture();
        let plan = plan_fixture();
        let left = build_arch(&graph, &BTreeMap::new(), &plan);
        let mut right = left.clone();
        right.binary.sha256 = "def".to_string();
        right.archetype_tags.push(ArchTag {
            tag: "cli_tool".to_string(),
            rule_id: "TAG-ROLE-001".to_string(),
            description: "CLI".to_string(),
            evidence: vec!["imp:getopt_long".to_string()],
            constant_matches: Vec::new(),
        });
        right.capabilities.insert(
            "cli_option_parsing".to_string(),
            ArchCapability {
                predicate_rule: "CAP-cli_option_parsing".to_string(),
                description: "CLI".to_string(),
                provenance: "observed".to_string(),
                reachability: "included".to_string(),
                reachability_detail: ReachabilityDetail {
                    matched: 1,
                    reachable: 1,
                    included: 1,
                    budget_starved: 0,
                    unreachable_from_entry: 0,
                },
                evidence: vec!["imp:getopt_long".to_string()],
                matched_imports: vec!["imp:getopt_long".to_string()],
                matched_strings: Vec::new(),
                constant_matches: Vec::new(),
            },
        );
        right.trust_boundaries.side_effects.insert(
            "network".to_string(),
            BoundaryFact {
                status: "observed".to_string(),
                provenance: "observed".to_string(),
                ..BoundaryFact::default()
            },
        );
        right.subsystems.subsystems[0].function_count += 1;
        right.subsystems.inter_subsystem_edges.push(SubsystemEdge {
            from: "core_or_misc".to_string(),
            to: "unreachable_or_indirect".to_string(),
            count: 2,
        });
        let diff = diff_archs(&left, &right);
        assert!(!diff.identical);
        assert_eq!(diff.archetypes.added, vec!["cli_tool".to_string()]);
        assert_eq!(
            diff.capabilities.added,
            vec!["cli_option_parsing".to_string()]
        );
        assert_eq!(
            diff.trust_boundaries.changed,
            vec!["side_effects.network".to_string()]
        );
        assert_eq!(diff.metadata_changes.len(), 1);
        assert_eq!(diff.subsystems.edges_added.len(), 1);
        let text = DiffOutput::Arch(Box::new(diff.clone())).to_text();
        assert!(text.contains("arch diff: changed"));
        assert!(text.contains("+ cli_tool"));
        assert!(text.contains("+ cli_option_parsing"));
        assert!(text.contains("~ side_effects.network: absent_verified -> observed"));
        assert!(text.contains("+ edge core_or_misc -> unreachable_or_indirect (2)"));
        let json = DiffOutput::Arch(Box::new(diff)).to_json_string().unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["kind"], "arch");
        assert_eq!(value["identical"], false);
        assert_eq!(value["archetypes"]["added"][0], "cli_tool");
        assert_eq!(value["subsystems"]["edges_added"][0]["count"], 2);
        let identical = diff_archs(&left, &left);
        assert!(identical.identical);
        assert_eq!(
            DiffOutput::Arch(Box::new(identical)).to_text(),
            "arch diff: identical\n"
        );
    }
}
