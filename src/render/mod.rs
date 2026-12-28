use std::collections::{BTreeMap, BTreeSet};

use anyhow::{bail, Context, Result};
use handlebars::Handlebars;
use serde::Serialize;

use crate::db::BodyRecord;
use crate::graph::{Graph, GraphNode};
use crate::plan::{Plan, PlanEdge, PlanStep};
use crate::tokenizer::Tokenizer;
use crate::util::sha256_hex;

pub const PROMPT_TEMPLATE_VERSION: &str = "1";
pub const PROMPT_TEMPLATE: &str = include_str!("prompt.hbs");

pub fn prompt_template_sha256() -> String {
    sha256_hex(PROMPT_TEMPLATE.as_bytes())
}

/// Escape untrusted binary-derived text so it cannot terminate or inject the
/// surrounding `<untrusted_text>` fence or any markup.
pub fn escape_untrusted(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_attribute(value: &str) -> String {
    escape_untrusted(value)
}

/// Wrap an untrusted value in an explicit, escaped fence.
pub fn fence_untrusted(kind: &str, id: &str, text: &str) -> String {
    format!(
        "<untrusted_text kind=\"{}\" id=\"{}\">\n{}\n</untrusted_text>",
        escape_attribute(kind),
        escape_attribute(id),
        escape_untrusted(text)
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedPrompt {
    pub step_id: String,
    pub file_name: String,
    pub markdown: String,
    pub token_count: usize,
    pub sha256: String,
}

#[derive(Serialize)]
struct NodeRefCtx {
    id: String,
    name_fenced: String,
    status: String,
}

#[derive(Serialize)]
struct ImportGroupCtx {
    category: String,
    imports: Vec<NodeRefCtx>,
}

#[derive(Serialize)]
struct StringRefCtx {
    id: String,
    value_fenced: String,
}

#[derive(Serialize)]
struct BodyCtx {
    id: String,
    name_fenced: String,
    status: String,
    is_partial: bool,
    scc_id: String,
    relevance: i64,
    token_count: usize,
    topo_order: u32,
    assumes: Vec<String>,
    body_fenced: String,
}

#[derive(Serialize)]
struct PromptCtx {
    binary_sha256: String,
    binary_name_fenced: String,
    zword_version: String,
    sig_db_sha256: String,
    tokenizer: String,
    tokenizer_version: String,
    prompt_template_version: String,
    prompt_template_sha256: String,
    mode: String,
    budget: usize,
    estimated_tokens: usize,
    step_id: String,
    title: String,
    has_deduped_headers: bool,
    deduped_headers: Vec<String>,
    has_entrypoints: bool,
    entrypoints: Vec<NodeRefCtx>,
    has_exports: bool,
    exports: Vec<NodeRefCtx>,
    has_import_groups: bool,
    import_groups: Vec<ImportGroupCtx>,
    has_key_strings: bool,
    key_strings: Vec<StringRefCtx>,
    has_edges: bool,
    edges: Vec<String>,
    has_top_edges: bool,
    top_edges: Vec<String>,
    has_edge_stubs: bool,
    edge_stubs: Vec<String>,
    has_bodies: bool,
    bodies: Vec<BodyCtx>,
}

fn split_zword_headers(body: &str) -> (Vec<String>, String) {
    let mut headers = Vec::new();
    let mut rest = String::with_capacity(body.len());
    let mut leading = true;
    for line in body.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if leading && trimmed.trim_start().starts_with("// zword:") {
            headers.push(trimmed.trim().to_string());
        } else {
            leading = false;
            rest.push_str(line);
        }
    }
    (headers, rest)
}

fn format_edge(edge: &PlanEdge) -> String {
    format!("- `{}` -> `{}` ({})", edge.from_id, edge.to_id, edge.kind)
}

fn format_edge_stub(edge: &PlanEdge) -> String {
    format!(
        "- STUB `{}` -> `{}` ({}) — target outside budget",
        edge.from_id, edge.to_id, edge.kind
    )
}

fn node_ref(node: &GraphNode, kind: &str) -> NodeRefCtx {
    NodeRefCtx {
        id: node.id.clone(),
        name_fenced: fence_untrusted(kind, &node.id, &node.name),
        status: node.status.clone(),
    }
}

fn build_step_context(
    graph: &Graph,
    plan: &Plan,
    step: &PlanStep,
    bodies: &BTreeMap<String, BodyRecord>,
) -> Result<PromptCtx> {
    let nodes_by_id: BTreeMap<&str, &GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();

    let mut entrypoints = Vec::new();
    for id in &step.entrypoint_ids {
        let Some(node) = nodes_by_id.get(id.as_str()) else {
            bail!("plan references unknown entrypoint '{id}'");
        };
        entrypoints.push(node_ref(node, "symbol"));
    }

    let mut exports = Vec::new();
    for id in &step.export_ids {
        let Some(node) = nodes_by_id.get(id.as_str()) else {
            bail!("plan references unknown export '{id}'");
        };
        exports.push(node_ref(node, "symbol"));
    }

    let mut import_groups = Vec::new();
    for group in &step.import_groups {
        let mut imports = Vec::new();
        for id in &group.ids {
            let Some(node) = nodes_by_id.get(id.as_str()) else {
                bail!("plan references unknown import '{id}'");
            };
            imports.push(node_ref(node, "import"));
        }
        import_groups.push(ImportGroupCtx {
            category: group.category.clone(),
            imports,
        });
    }

    let mut key_strings = Vec::new();
    for id in &step.key_string_ids {
        let Some(node) = nodes_by_id.get(id.as_str()) else {
            bail!("plan references unknown string '{id}'");
        };
        key_strings.push(StringRefCtx {
            id: node.id.clone(),
            value_fenced: fence_untrusted("string", &node.id, &node.name),
        });
    }

    let edges: Vec<String> = step.edges.iter().map(format_edge).collect();
    let top_edges: Vec<String> = step.top_edges.iter().map(format_edge).collect();
    let edge_stubs: Vec<String> = step.edge_stubs.iter().map(format_edge_stub).collect();

    let mut deduped_headers = Vec::new();
    let mut seen_headers: BTreeSet<String> = BTreeSet::new();
    let mut body_contexts = Vec::new();
    for id in &step.node_ids {
        let Some(node) = nodes_by_id.get(id.as_str()) else {
            bail!("plan references unknown body node '{id}'");
        };
        let body = bodies.get(id);
        let (headers, body_text) = body
            .map(|record| split_zword_headers(&record.text))
            .unwrap_or_else(|| (Vec::new(), String::new()));
        for header in headers {
            if seen_headers.insert(header.clone()) {
                let header_id = format!("header:{}", deduped_headers.len());
                deduped_headers.push(fence_untrusted("header", &header_id, &header));
            }
        }
        let body_status = body
            .map(|record| record.status.clone())
            .filter(|status| !status.is_empty())
            .unwrap_or_else(|| node.status.clone());
        let assumes: Vec<String> = body
            .map(|record| {
                record
                    .assumes
                    .iter()
                    .enumerate()
                    .map(|(idx, assume)| {
                        fence_untrusted("assume", &format!("{}#assume:{idx}", node.id), assume)
                    })
                    .collect()
            })
            .unwrap_or_default();
        body_contexts.push(BodyCtx {
            id: node.id.clone(),
            name_fenced: fence_untrusted("symbol", &node.id, &node.name),
            is_partial: body_status == "partial",
            status: body_status,
            scc_id: node.scc_id.clone().unwrap_or_else(|| "-".to_string()),
            relevance: node.relevance,
            token_count: node.token_count,
            topo_order: node.topo_order,
            assumes,
            body_fenced: fence_untrusted("body", &node.id, &body_text),
        });
    }

    Ok(PromptCtx {
        binary_sha256: plan.binary.sha256.clone(),
        binary_name_fenced: fence_untrusted("symbol", "binary:name", &plan.binary.name),
        zword_version: plan.tool.zword_version.clone(),
        sig_db_sha256: plan.tool.sig_db_sha256.clone(),
        tokenizer: plan.tool.tokenizer.clone(),
        tokenizer_version: plan.tool.tokenizer_version.clone(),
        prompt_template_version: plan.tool.prompt_template_version.clone(),
        prompt_template_sha256: plan.tool.prompt_template_sha256.clone(),
        mode: plan.mode.clone(),
        budget: plan.budget,
        estimated_tokens: plan.estimated_tokens,
        step_id: step.step_id.clone(),
        title: step.title.clone(),
        has_deduped_headers: !deduped_headers.is_empty(),
        deduped_headers,
        has_entrypoints: !entrypoints.is_empty(),
        entrypoints,
        has_exports: !exports.is_empty(),
        exports,
        has_import_groups: !import_groups.is_empty(),
        import_groups,
        has_key_strings: !key_strings.is_empty(),
        key_strings,
        has_edges: !edges.is_empty(),
        edges,
        has_top_edges: !top_edges.is_empty(),
        top_edges,
        has_edge_stubs: !edge_stubs.is_empty(),
        edge_stubs,
        has_bodies: !body_contexts.is_empty(),
        bodies: body_contexts,
    })
}

pub fn render_plan(
    graph: &Graph,
    plan: &Plan,
    bodies: &BTreeMap<String, BodyRecord>,
    tokenizer: &dyn Tokenizer,
) -> Result<Vec<RenderedPrompt>> {
    let mut handlebars = Handlebars::new();
    handlebars.register_escape_fn(handlebars::no_escape);
    handlebars
        .register_template_string("prompt", PROMPT_TEMPLATE)
        .context("failed to compile prompt template")?;

    let mut prompts = Vec::with_capacity(plan.steps.len());
    for step in &plan.steps {
        let context = build_step_context(graph, plan, step, bodies)?;
        let mut markdown = handlebars
            .render("prompt", &context)
            .context("failed to render prompt template")?;
        if !markdown.ends_with('\n') {
            markdown.push('\n');
        }
        let token_count = tokenizer.count_tokens(&markdown);
        let sha256 = sha256_hex(markdown.as_bytes());
        prompts.push(RenderedPrompt {
            step_id: step.step_id.clone(),
            file_name: format!("prompt-{}.md", step.step_id),
            markdown,
            token_count,
            sha256,
        });
    }
    Ok(prompts)
}
