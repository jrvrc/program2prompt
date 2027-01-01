use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use rusqlite::Connection;

use crate::citations;
use crate::db;
use crate::diff;
use crate::elf::ElfImage;
use crate::extract::zword_cli::default_jobs;
use crate::extract::{
    finalize_sig_db_metadata, recover_strings_from_binary, scan_constants_from_binary,
    validate_and_hash_sig_db, Extractor, FixtureExtractor, ValidatedSigDb, ZwordCliExtractor,
};
use crate::graph;
use crate::pack_reduce;
use crate::plan;
use crate::render;
use crate::tokenizer::TokenizerKind;

#[derive(Debug, Parser)]
#[command(name = "program2prompt", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum BuildMode {
    Auto,
    Full,
    Slice,
    Skeleton,
    #[value(name = "map-reduce")]
    MapReduce,
}

impl From<BuildMode> for plan::PlanMode {
    fn from(mode: BuildMode) -> Self {
        match mode {
            BuildMode::Auto => plan::PlanMode::Auto,
            BuildMode::Full => plan::PlanMode::Full,
            BuildMode::Slice => plan::PlanMode::Slice,
            BuildMode::Skeleton => plan::PlanMode::Skeleton,
            BuildMode::MapReduce => plan::PlanMode::MapReduce,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum BuildStyleArg {
    Code,
    Spec,
    Hybrid,
    Mini,
    Arch,
}

impl From<BuildStyleArg> for plan::PromptStyle {
    fn from(style: BuildStyleArg) -> Self {
        match style {
            BuildStyleArg::Code => plan::PromptStyle::Code,
            BuildStyleArg::Spec => plan::PromptStyle::Spec,
            BuildStyleArg::Hybrid => plan::PromptStyle::Hybrid,
            BuildStyleArg::Mini => plan::PromptStyle::Mini,
            BuildStyleArg::Arch => plan::PromptStyle::Arch,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum DirectionArg {
    Forward,
    Backward,
    Both,
}

impl From<DirectionArg> for plan::PlanDirection {
    fn from(direction: DirectionArg) -> Self {
        match direction {
            DirectionArg::Forward => plan::PlanDirection::Forward,
            DirectionArg::Backward => plan::PlanDirection::Backward,
            DirectionArg::Both => plan::PlanDirection::Both,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum DiffKindArg {
    Auto,
    Graph,
    Plan,
    Arch,
}

impl DiffKindArg {
    fn into_kind(self) -> Option<diff::DiffKind> {
        match self {
            DiffKindArg::Auto => None,
            DiffKindArg::Graph => Some(diff::DiffKind::Graph),
            DiffKindArg::Plan => Some(diff::DiffKind::Plan),
            DiffKindArg::Arch => Some(diff::DiffKind::Arch),
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum DiffFormatArg {
    Json,
    Text,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum TokenizerArg {
    Heuristic,
    Cl100k,
    O200k,
}

impl From<TokenizerArg> for TokenizerKind {
    fn from(tokenizer: TokenizerArg) -> Self {
        match tokenizer {
            TokenizerArg::Heuristic => TokenizerKind::Heuristic,
            TokenizerArg::Cl100k => TokenizerKind::Cl100k,
            TokenizerArg::O200k => TokenizerKind::O200k,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Extract a binary (or normalized fixture) into the canonical SQLite store.
    Extract {
        binary: PathBuf,
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        fixture: Option<PathBuf>,
        /// Directory for the pinned zword store (ignored with --fixture).
        #[arg(long, default_value = ".zword")]
        store: PathBuf,
        /// Optional user-supplied zword library-signature set file.
        #[arg(long = "sig-db")]
        sig_db: Option<PathBuf>,
        /// zword executable verified against the pinned version (0.2.6).
        #[arg(long, default_value = "zword")]
        zword: PathBuf,
        /// Concurrent zword callees workers (output is identical for any value).
        #[arg(long, default_value_t = default_jobs())]
        jobs: usize,
        /// Tokenizer for node token counts and metadata: heuristic, cl100k, or o200k.
        #[arg(long, value_enum, default_value_t = TokenizerArg::Heuristic)]
        tokenizer: TokenizerArg,
    },
    /// Run extract -> graph -> plan -> render and write deterministic artifacts.
    Build {
        binary: PathBuf,
        #[arg(long)]
        budget: usize,
        /// Separate token budget for the map-reduce reduce step (default: --budget).
        #[arg(long = "reduce-budget")]
        reduce_budget: Option<usize>,
        #[arg(long = "seed")]
        seeds: Vec<String>,
        /// Planning mode: auto, full, slice, skeleton, or map-reduce.
        #[arg(long, value_enum, default_value_t = BuildMode::Auto)]
        mode: BuildMode,
        /// Prompt style: code (default), compact spec, hybrid spec header + code, mini, or arch.
        #[arg(long, value_enum, default_value_t = BuildStyleArg::Code)]
        style: BuildStyleArg,
        /// With --style mini: keep all app functions instead of omitting statically unreachable ones.
        #[arg(long = "keep-unreachable")]
        keep_unreachable: bool,
        /// Slice expansion direction: forward, backward, or both.
        #[arg(long, value_enum, default_value_t = DirectionArg::Forward)]
        direction: DirectionArg,
        /// Prioritize functions on paths to imports in this category (repeatable).
        #[arg(long = "focus-category")]
        focus_categories: Vec<String>,
        /// Prioritize functions on paths to this sink node ID (repeatable).
        #[arg(long = "sink")]
        sinks: Vec<String>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        fixture: Option<PathBuf>,
        /// Directory for the pinned zword store (ignored with --fixture).
        #[arg(long, default_value = ".zword")]
        store: PathBuf,
        /// Optional user-supplied zword library-signature set file.
        #[arg(long = "sig-db")]
        sig_db: Option<PathBuf>,
        /// zword executable verified against the pinned version (0.2.6).
        #[arg(long, default_value = "zword")]
        zword: PathBuf,
        /// Concurrent zword callees workers (output is identical for any value).
        #[arg(long, default_value_t = default_jobs())]
        jobs: usize,
        /// Tokenizer for budgets and metadata: heuristic, cl100k, or o200k.
        #[arg(long, value_enum, default_value_t = TokenizerArg::Heuristic)]
        tokenizer: TokenizerArg,
    },
    /// Print summary counts for an extraction DB.
    Inspect {
        #[arg(long)]
        db: PathBuf,
        /// Tokenizer for node token counts: heuristic, cl100k, or o200k.
        #[arg(long, value_enum, default_value_t = TokenizerArg::Heuristic)]
        tokenizer: TokenizerArg,
    },
    /// Check canonical node IDs cited in text against an extraction DB.
    CheckCitations {
        #[arg(long)]
        db: PathBuf,
        /// Text file to scan, or `-` to read stdin.
        #[arg(long)]
        input: String,
    },
    /// Validate and pack leaf summaries into a map-reduce reduce prompt.
    PackReduce {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        summaries: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Record unknown citations in the output instead of failing.
        #[arg(long = "allow-missing-citations")]
        allow_missing_citations: bool,
        /// Fail if the packed prompt exceeds the effective reduce budget.
        #[arg(long = "strict-budget")]
        strict_budget: bool,
        /// Override the reduce token budget recorded in plan.json (default: plan reduce_budget/budget).
        #[arg(long = "reduce-budget")]
        reduce_budget: Option<usize>,
    },
    /// Compare two graph.json, plan.json, or arch.json artifacts deterministically.
    Diff {
        left: PathBuf,
        right: PathBuf,
        /// Artifact kind: auto, graph, plan, or arch.
        #[arg(long, value_enum, default_value_t = DiffKindArg::Auto)]
        kind: DiffKindArg,
        /// Output format: json or text.
        #[arg(long, value_enum, default_value_t = DiffFormatArg::Json)]
        format: DiffFormatArg,
        /// Exit 1 when differences are present and 0 when identical.
        #[arg(long = "exit-code")]
        exit_code: bool,
    },
}

#[derive(Clone, Copy)]
struct ExtractionOptions<'a> {
    fixture: Option<&'a Path>,
    zword: &'a Path,
    store: &'a Path,
    jobs: usize,
    sig_db: Option<&'a Path>,
}

fn extractor_for(
    options: ExtractionOptions<'_>,
    sig_db: Option<ValidatedSigDb>,
) -> Box<dyn Extractor> {
    match options.fixture {
        Some(path) => Box::new(FixtureExtractor::new(path)),
        None => Box::new(
            ZwordCliExtractor::new(options.zword, options.store)
                .with_jobs(options.jobs)
                .with_sig_db(sig_db),
        ),
    }
}

fn write_file(path: &Path, contents: &[u8]) -> Result<()> {
    fs::write(path, contents)
        .with_context(|| format!("failed to write output file {}", path.display()))
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<()> {
    let mut json = serde_json::to_string_pretty(value).context("failed to serialize JSON")?;
    json.push('\n');
    write_file(path, json.as_bytes())
}

fn run_extract(
    binary: &Path,
    db_path: &Path,
    tokenizer: TokenizerKind,
    options: ExtractionOptions<'_>,
) -> Result<()> {
    if options.jobs == 0 {
        bail!("--jobs must be at least 1");
    }
    let sig_db = options.sig_db.map(validate_and_hash_sig_db).transpose()?;
    let extractor = extractor_for(options, sig_db.clone());
    let mut extraction = extractor.extract(binary)?;
    finalize_sig_db_metadata(&mut extraction, sig_db.as_ref(), options.fixture.is_some());
    recover_strings_from_binary(&mut extraction, binary)?;
    scan_constants_from_binary(&mut extraction, binary)?;
    if db_path.exists() {
        fs::remove_file(db_path)
            .with_context(|| format!("failed to replace existing DB {}", db_path.display()))?;
    }
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory {}", parent.display()))?;
        }
    }
    let mut conn = Connection::open(db_path)
        .with_context(|| format!("failed to open SQLite DB {}", db_path.display()))?;
    db::write_extraction(&mut conn, &extraction)?;
    let graph = graph::analyze_db(&conn, &tokenizer)?;
    db::persist_analysis(&mut conn, &graph)?;
    let node_count = extraction.functions.len()
        + extraction.imports.len()
        + extraction.strings.len()
        + extraction.globals.len();
    println!(
        "extracted {} nodes and {} edges using {} extractor",
        node_count,
        extraction.edges.len(),
        extractor.kind()
    );
    Ok(())
}

fn run_build(
    binary: &Path,
    budget: usize,
    seeds: &[String],
    tokenizer: TokenizerKind,
    out_dir: &Path,
    options: ExtractionOptions<'_>,
    plan_options: &plan::PlanOptions,
) -> Result<()> {
    if options.jobs == 0 {
        bail!("--jobs must be at least 1");
    }
    let sig_db = options.sig_db.map(validate_and_hash_sig_db).transpose()?;
    let extractor = extractor_for(options, sig_db.clone());
    let mut extraction = extractor.extract(binary)?;
    finalize_sig_db_metadata(&mut extraction, sig_db.as_ref(), options.fixture.is_some());
    recover_strings_from_binary(&mut extraction, binary)?;
    scan_constants_from_binary(&mut extraction, binary)?;
    let elf_image = fs::read(binary)
        .ok()
        .and_then(|bytes| ElfImage::parse(bytes).ok());
    let mut conn = Connection::open_in_memory().context("failed to open in-memory SQLite")?;
    db::write_extraction(&mut conn, &extraction)?;

    let graph = graph::analyze_db(&conn, &tokenizer)?;
    db::persist_analysis(&mut conn, &graph)?;
    let bodies = db::load_bodies(&conn)?;
    let plan = plan::build_plan_with_options_and_elf(
        &graph,
        &bodies,
        budget,
        seeds,
        &tokenizer,
        plan_options,
        elf_image.as_ref(),
    )?;
    let prompts =
        render::render_plan_with_elf(&graph, &plan, &bodies, &tokenizer, elf_image.as_ref())?;

    fs::create_dir_all(out_dir)
        .with_context(|| format!("failed to create output directory {}", out_dir.display()))?;
    write_json(&out_dir.join("graph.json"), &graph)?;
    write_json(&out_dir.join("plan.json"), &plan)?;
    if plan.style == "arch" {
        let arch = crate::arch::build_arch(&graph, &bodies, &plan);
        write_json(&out_dir.join("arch.json"), &arch)?;
    }
    for prompt in &prompts {
        write_file(&out_dir.join(&prompt.file_name), prompt.markdown.as_bytes())?;
    }
    println!(
        "built mode={} estimated_tokens={} budget={} prompts={}",
        plan.mode,
        plan.estimated_tokens,
        plan.budget,
        prompts.len()
    );
    Ok(())
}

fn run_inspect(db_path: &Path, tokenizer: TokenizerKind) -> Result<()> {
    if !db_path.exists() {
        bail!("database {} does not exist", db_path.display());
    }
    let conn = Connection::open(db_path)
        .with_context(|| format!("failed to open SQLite DB {}", db_path.display()))?;
    let graph = graph::analyze_db(&conn, &tokenizer)?;
    let stats = &graph.stats;
    println!("total_nodes: {}", stats.total_nodes);
    println!("functions: {}", stats.functions);
    println!("app: {}", stats.app);
    println!("library: {}", stats.library);
    println!("thunk: {}", stats.thunk);
    println!("stub: {}", stats.stub);
    println!("crt: {}", stats.crt);
    println!("data: {}", stats.data);
    println!("edges: {}", stats.edges);
    println!("sccs: {}", stats.sccs);
    println!("cyclic_sccs: {}", stats.cyclic_sccs);
    println!("app_node_tokens: {}", stats.app_node_tokens);
    Ok(())
}

fn run_check_citations(db_path: &Path, input_path: &str) -> Result<()> {
    if !db_path.exists() {
        bail!("database {} does not exist", db_path.display());
    }
    let input = if input_path == "-" {
        let mut stdin_text = String::new();
        std::io::stdin()
            .read_to_string(&mut stdin_text)
            .context("failed to read citation input from stdin")?;
        stdin_text
    } else {
        fs::read_to_string(input_path)
            .with_context(|| format!("failed to read citation input {input_path}"))?
    };
    let conn = Connection::open(db_path)
        .with_context(|| format!("failed to open SQLite DB {}", db_path.display()))?;
    let known_ids = db::load_node_ids(&conn)?;
    let report = citations::build_citation_report(&input, &known_ids);
    let mut json = serde_json::to_string_pretty(&report).context("failed to serialize report")?;
    json.push('\n');
    print!("{json}");
    if !report.missing.is_empty() {
        bail!(
            "{} cited node ID(s) are missing from database",
            report.missing.len()
        );
    }
    Ok(())
}

fn run_pack_reduce(
    db_path: &Path,
    plan_path: &Path,
    summaries_dir: &Path,
    out_path: &Path,
    allow_missing_citations: bool,
    strict_budget: bool,
    reduce_budget: Option<usize>,
) -> Result<()> {
    let options = pack_reduce::PackOptions {
        allow_missing_citations,
        strict_budget,
        reduce_budget,
    };
    let packed = pack_reduce::pack_reduce_prompt(db_path, plan_path, summaries_dir, &options)?;
    if packed.exceeds_budget {
        eprintln!(
            "warning: packed reduce prompt uses {} tokens with {} ({}), exceeding reduce budget {}",
            packed.token_count, packed.tokenizer_name, packed.tokenizer_version, packed.budget
        );
    }
    if !packed.missing_citations.is_empty() {
        eprintln!(
            "warning: allowed missing citation(s): {}",
            packed.missing_citations.join(", ")
        );
    }
    pack_reduce::write_packed_prompt(out_path, &packed)?;
    println!(
        "packed reduce prompt tokens={} budget={} tokenizer={} ({}) leaves={} missing_citations={}",
        packed.token_count,
        packed.budget,
        packed.tokenizer_name,
        packed.tokenizer_version,
        packed.leaf_count,
        packed.missing_citations.len()
    );
    Ok(())
}

fn run_diff(
    left: &Path,
    right: &Path,
    kind: DiffKindArg,
    format: DiffFormatArg,
    exit_code: bool,
) -> Result<()> {
    let output = diff::diff_paths(left, right, kind.into_kind())?;
    let rendered = match format {
        DiffFormatArg::Json => output.to_json_string()?,
        DiffFormatArg::Text => output.to_text(),
    };
    print!("{rendered}");
    if exit_code && !output.is_identical() {
        std::process::exit(1);
    }
    Ok(())
}

pub fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Extract {
            binary,
            db,
            fixture,
            store,
            sig_db,
            zword,
            jobs,
            tokenizer,
        } => run_extract(
            &binary,
            &db,
            tokenizer.into(),
            ExtractionOptions {
                fixture: fixture.as_deref(),
                zword: &zword,
                store: &store,
                jobs,
                sig_db: sig_db.as_deref(),
            },
        ),
        Commands::Build {
            binary,
            budget,
            reduce_budget,
            seeds,
            mode,
            style,
            keep_unreachable,
            direction,
            focus_categories,
            sinks,
            out,
            fixture,
            store,
            sig_db,
            zword,
            jobs,
            tokenizer,
        } => run_build(
            &binary,
            budget,
            &seeds,
            tokenizer.into(),
            &out,
            ExtractionOptions {
                fixture: fixture.as_deref(),
                zword: &zword,
                store: &store,
                jobs,
                sig_db: sig_db.as_deref(),
            },
            &plan::PlanOptions {
                mode: mode.into(),
                direction: direction.into(),
                focus_categories,
                sinks,
                reduce_budget,
                style: style.into(),
                keep_unreachable,
            },
        ),
        Commands::Inspect { db, tokenizer } => run_inspect(&db, tokenizer.into()),
        Commands::CheckCitations { db, input } => run_check_citations(&db, &input),
        Commands::PackReduce {
            db,
            plan,
            summaries,
            out,
            allow_missing_citations,
            strict_budget,
            reduce_budget,
        } => run_pack_reduce(
            &db,
            &plan,
            &summaries,
            &out,
            allow_missing_citations,
            strict_budget,
            reduce_budget,
        ),
        Commands::Diff {
            left,
            right,
            kind,
            format,
            exit_code,
        } => run_diff(&left, &right, kind, format, exit_code),
    }
}
