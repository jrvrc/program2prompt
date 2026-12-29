use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;

use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::Deserialize;

use super::{
    binary_identity, split_assumes, validate_and_hash_sig_db, validate_id, validate_kind,
    EdgeRecord, Extraction, Extractor, FunctionRecord, GlobalRecord, ImportRecord, StringRecord,
    ValidatedSigDb, NORMALIZED_SCHEMA_VERSION, ZWORD_STRING_TRUNCATION_THRESHOLD,
};

/// The only `zword` release whose CLI and JSON output this adapter has been
/// verified against. See `docs/zword-cli.md` for the recorded interface.
pub const VERIFIED_ZWORD_VERSION: &str = "0.2.6";

const STORE_DEFAULT: &str = ".zword";
const PREPARE_BUDGET_MS: &str = "600000";
const SWEEP_PAGE_LIMIT: usize = 128;
const SYMBOL_PAGE_LIMIT: usize = 128;
const CALLEE_PAGE_LIMIT: usize = 128;
const STRINGS_XREFS_LIMIT: usize = 8;
const STRINGS_XREFS_MAX_REFERENCES: usize = 128;

/// Default bounded concurrency for per-function `callees` queries.
pub fn default_jobs() -> usize {
    thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(1)
        .clamp(1, 4)
}

/// Extractor backed by the verified `zword` 0.2.6 CLI.
///
/// Every invocation uses an explicit `--store` directory (except `inspect`,
/// which rejects `--store` in zword 0.2.6). Volatile CLI fields such as
/// absolute input paths, timings, artifact IDs, index IDs, and sweep IDs are
/// never persisted into the normalized extraction.
#[derive(Debug, Clone)]
pub struct ZwordCliExtractor {
    program: PathBuf,
    store: PathBuf,
    jobs: usize,
    sig_db: Option<ValidatedSigDb>,
}

impl Default for ZwordCliExtractor {
    fn default() -> Self {
        Self::new("zword", STORE_DEFAULT)
    }
}

impl ZwordCliExtractor {
    pub fn new(program: impl Into<PathBuf>, store: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            store: store.into(),
            jobs: default_jobs(),
            sig_db: None,
        }
    }

    pub fn with_jobs(mut self, jobs: usize) -> Self {
        self.jobs = jobs.max(1);
        self
    }

    pub fn with_sig_db(mut self, sig_db: Option<ValidatedSigDb>) -> Self {
        self.sig_db = sig_db;
        self
    }

    pub fn store(&self) -> &Path {
        &self.store
    }

    fn command(&self, subcommand: &str) -> Command {
        let mut cmd = Command::new(&self.program);
        cmd.arg(subcommand);
        cmd
    }

    fn run_output(&self, cmd: &mut Command, label: &str) -> Result<String> {
        let output = cmd.output().with_context(|| {
            format!(
                "failed to execute zword {label} from {}; zword {VERIFIED_ZWORD_VERSION} is required (see docs/zword-cli.md)",
                self.program.display()
            )
        })?;
        if !output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            };
            bail!(
                "zword {label} failed with status {}: {}",
                output.status,
                detail
            );
        }
        String::from_utf8(output.stdout)
            .with_context(|| format!("zword {label} produced non-UTF-8 stdout"))
    }

    fn run_json<T: DeserializeOwned>(&self, mut cmd: Command, label: &str) -> Result<T> {
        let stdout = self.run_output(&mut cmd, label)?;
        serde_json::from_str(&stdout)
            .with_context(|| format!("failed to parse zword {label} JSON output"))
    }

    fn verify_version(&self) -> Result<String> {
        let mut cmd = Command::new(&self.program);
        cmd.arg("--version");
        let stdout = self.run_output(&mut cmd, "--version")?;
        let trimmed = stdout.trim();
        let mut parts = trimmed.split_whitespace();
        if parts.next() != Some("zword") {
            bail!("unexpected `zword --version` output: {trimmed}");
        }
        let version = parts.next().unwrap_or_default();
        if version != VERIFIED_ZWORD_VERSION {
            bail!(
                "unsupported zword version '{version}'; program2prompt only supports verified zword {VERIFIED_ZWORD_VERSION} (see docs/zword-cli.md)"
            );
        }
        Ok(version.to_string())
    }

    fn import_binary(&self, binary: &Path) -> Result<String> {
        let mut cmd = self.command("import");
        cmd.arg(binary).arg("--store").arg(&self.store);
        let output: ImportOut = self.run_json(cmd, "import")?;
        if output.binary_id.len() != 64
            || !output
                .binary_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            bail!(
                "zword import returned a non-canonical binary_id '{}'",
                output.binary_id
            );
        }
        Ok(output.binary_id)
    }

    fn inspect_entry(&self, binary: &Path) -> Result<Option<u64>> {
        let mut cmd = self.command("inspect");
        // zword 0.2.6 `inspect` rejects `--store`; it only inspects the file.
        cmd.arg(binary);
        let output: InspectOut = self.run_json(cmd, "inspect")?;
        output
            .image
            .entry
            .map(parse_address)
            .transpose()
            .context("invalid inspect.image.entry")
    }

    fn prepare(&self, binary_id: &str) -> Result<()> {
        let mut cmd = self.command("prepare");
        cmd.arg(binary_id)
            .arg("--store")
            .arg(&self.store)
            .arg("--wait")
            .arg("--budget-ms")
            .arg(PREPARE_BUDGET_MS);
        let output: StatusOut = self.run_json(cmd, "prepare")?;
        if let Some(message) = output.message.as_deref() {
            ensure_status_ok(&output.status, Some(message), "prepare")?;
        }
        if !matches!(output.status.as_str(), "ready" | "complete" | "partial") {
            bail!(
                "zword prepare returned unexpected status '{}'",
                output.status
            );
        }
        Ok(())
    }

    fn sweep_prepare(&self, binary_id: &str) -> Result<String> {
        let mut cmd = self.command("sweep-prepare");
        cmd.arg(binary_id).arg("--store").arg(&self.store);
        let output: SweepPrepareOut = self.run_json(cmd, "sweep-prepare")?;
        ensure_status_ok(&output.status, output.message.as_deref(), "sweep-prepare")?;
        let sweep_id = output
            .sweep_id
            .filter(|id| !id.trim().is_empty())
            .context("zword sweep-prepare did not return a sweep_id")?;
        Ok(sweep_id)
    }

    fn sweep_run(&self, binary_id: &str, sweep_id: &str) -> Result<()> {
        for _attempt in 0..10 {
            let mut cmd = self.command("sweep-run");
            cmd.arg(binary_id)
                .arg(sweep_id)
                .arg("--store")
                .arg(&self.store)
                .arg("--all")
                .arg("--workers")
                .arg("1");
            let output: SweepRunOut = self.run_json(cmd, "sweep-run")?;
            ensure_status_ok(
                output.status.as_deref().unwrap_or("partial"),
                output.message.as_deref(),
                "sweep-run",
            )?;
            let pending = output.progress.as_ref().map(|p| p.pending).unwrap_or(0);
            if pending == 0 {
                return Ok(());
            }
        }
        bail!("zword sweep-run left pending candidates after repeated full runs")
    }

    fn sweep_page(&self, binary_id: &str, sweep_id: &str) -> Result<BTreeMap<u64, SweepFunction>> {
        let mut functions = BTreeMap::new();
        let mut offset = 0usize;
        loop {
            let mut cmd = self.command("sweep-page");
            cmd.arg(binary_id)
                .arg(sweep_id)
                .arg("--store")
                .arg(&self.store)
                .arg("--offset")
                .arg(offset.to_string())
                .arg("--limit")
                .arg(SWEEP_PAGE_LIMIT.to_string());
            let page: SweepPageOut = self.run_json(cmd, "sweep-page")?;
            ensure_status_ok(
                page.status.as_deref().unwrap_or("partial"),
                page.message.as_deref(),
                "sweep-page",
            )?;
            for entry in page.entries {
                let address = parse_address(entry.candidate.address)
                    .context("invalid sweep-page candidate address")?;
                let status = derive_analysis_status(&entry.result);
                let record = SweepFunction {
                    name: entry.candidate.name,
                    status,
                };
                if functions.insert(address, record).is_some() {
                    bail!("zword sweep-page returned duplicate function at 0x{address:x}");
                }
            }
            match page.next_offset {
                Some(next) if next > offset => offset = next,
                Some(_) => bail!("zword sweep-page made no forward paging progress"),
                None => break,
            }
        }
        Ok(functions)
    }

    fn sweep_export(&self, binary_id: &str) -> Result<BTreeMap<u64, String>> {
        let temp = tempfile::tempdir()
            .context("failed to create temporary directory for zword sweep export")?;
        let tsv_path = temp.path().join("sweep.tsv");
        let mut cmd = self.command("sweep-export");
        cmd.arg(binary_id)
            .arg("--store")
            .arg(&self.store)
            .arg("--output")
            .arg(&tsv_path)
            .arg("--workers")
            .arg("1");
        let output: StatusOut = self.run_json(cmd, "sweep-export")?;
        ensure_status_ok(&output.status, output.message.as_deref(), "sweep-export")?;
        let tsv = fs::read_to_string(&tsv_path)
            .with_context(|| format!("failed to read sweep export {}", tsv_path.display()))?;
        let mut bodies = BTreeMap::new();
        for (line_index, line) in tsv.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let mut columns = line.split('\t');
            let address_text = columns.next().with_context(|| {
                format!(
                    "sweep export line {} is missing its address column",
                    line_index + 1
                )
            })?;
            let _status = columns.next().with_context(|| {
                format!(
                    "sweep export line {} is missing its status column",
                    line_index + 1
                )
            })?;
            let body_b64 = columns.next().with_context(|| {
                format!(
                    "sweep export line {} is missing its pseudocode column",
                    line_index + 1
                )
            })?;
            let _pins = columns.next().with_context(|| {
                format!(
                    "sweep export line {} is missing its pins column",
                    line_index + 1
                )
            })?;
            let address = parse_hex_u64(address_text).with_context(|| {
                format!("invalid sweep export address on line {}", line_index + 1)
            })?;
            let body_bytes = decode_base64(body_b64).with_context(|| {
                format!(
                    "invalid base64 pseudocode on sweep export line {}",
                    line_index + 1
                )
            })?;
            let body = String::from_utf8(body_bytes).with_context(|| {
                format!(
                    "non-UTF-8 pseudocode on sweep export line {}",
                    line_index + 1
                )
            })?;
            if bodies.insert(address, body).is_some() {
                bail!("zword sweep-export returned duplicate address 0x{address:x}");
            }
        }
        Ok(bodies)
    }

    fn fetch_symbols(&self, binary_id: &str, view: &str) -> Result<Vec<SymbolRow>> {
        let mut symbols = Vec::new();
        let mut offset = 0usize;
        loop {
            let mut cmd = self.command("symbols");
            cmd.arg(binary_id)
                .arg("--store")
                .arg(&self.store)
                .arg("--view")
                .arg(view)
                .arg("--offset")
                .arg(offset.to_string())
                .arg("--limit")
                .arg(SYMBOL_PAGE_LIMIT.to_string());
            let page: SymbolsOut = self.run_json(cmd, "symbols")?;
            ensure_status_ok(
                page.status.as_deref().unwrap_or("complete"),
                page.message.as_deref(),
                "symbols",
            )?;
            symbols.extend(page.symbols);
            match page.next_offset {
                Some(next) if next > offset => offset = next,
                Some(_) => bail!("zword symbols made no forward paging progress"),
                None => break,
            }
        }
        Ok(symbols)
    }

    fn fetch_callees(&self, binary_id: &str, function_address: u64) -> Result<Vec<CalleeRow>> {
        let mut rows = Vec::new();
        let mut offset = 0usize;
        loop {
            let mut cmd = self.command("callees");
            cmd.arg(binary_id)
                .arg(format!("0x{function_address:x}"))
                .arg("--store")
                .arg(&self.store)
                .arg("--detail")
                .arg("full")
                .arg("--offset")
                .arg(offset.to_string())
                .arg("--limit")
                .arg(CALLEE_PAGE_LIMIT.to_string());
            let page: CalleesOut = self.run_json(cmd, "callees")?;
            if let Some(status) = page.status.as_deref() {
                ensure_status_ok(status, page.message.as_deref(), "callees")?;
            }
            rows.extend(page.callees);
            match page.next_offset {
                Some(next) if next > offset => offset = next,
                Some(_) => bail!("zword callees made no forward paging progress"),
                None => break,
            }
        }
        Ok(rows)
    }

    /// Fetch callees for a sorted list of function addresses using at most
    /// `self.jobs` concurrent zword processes. Results are keyed and returned
    /// by sorted address so output never depends on completion order.
    fn fetch_all_callees(
        &self,
        binary_id: &str,
        addresses: &[u64],
    ) -> Result<BTreeMap<u64, Vec<CalleeRow>>> {
        let mut results = BTreeMap::new();
        if addresses.is_empty() {
            return Ok(results);
        }
        let workers = self.jobs.max(1).min(addresses.len());
        if workers == 1 {
            for &address in addresses {
                results.insert(address, self.fetch_callees(binary_id, address)?);
            }
            return Ok(results);
        }

        let mut errors: BTreeMap<u64, anyhow::Error> = BTreeMap::new();
        thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for worker in 0..workers {
                let subset: Vec<u64> = addresses
                    .iter()
                    .copied()
                    .skip(worker)
                    .step_by(workers)
                    .collect();
                let extractor = self;
                handles.push(scope.spawn(move || {
                    subset
                        .into_iter()
                        .map(|address| (address, extractor.fetch_callees(binary_id, address)))
                        .collect::<Vec<_>>()
                }));
            }
            for handle in handles {
                let entries = handle.join().expect("zword callee worker panicked");
                for (address, result) in entries {
                    match result {
                        Ok(rows) => {
                            results.insert(address, rows);
                        }
                        Err(err) => {
                            errors.insert(address, err);
                        }
                    }
                }
            }
        });
        if let Some((_, err)) = errors.into_iter().next() {
            return Err(err);
        }
        Ok(results)
    }

    fn apply_libsig(&self, binary_id: &str, sig_db: &ValidatedSigDb) -> Result<()> {
        // Re-validate the supplied signature set even if callers constructed
        // the extractor directly.
        let validated = validate_and_hash_sig_db(&sig_db.path)?;
        if validated.sha256 != sig_db.sha256 {
            bail!("--sig-db file changed while extraction was running");
        }
        let mut cmd = self.command("libsig-apply");
        cmd.arg(binary_id)
            .arg("--store")
            .arg(&self.store)
            .arg("--set-file")
            .arg(&sig_db.path)
            .arg("--no-build-system")
            .arg("--detail")
            .arg("full");
        let output: LibsigApplyOut = self.run_json(cmd, "libsig-apply")?;
        ensure_status_ok(&output.status, output.message.as_deref(), "libsig-apply")?;
        if output.sets.is_empty() {
            bail!("zword libsig-apply loaded no signature sets from --sig-db");
        }
        Ok(())
    }

    fn fetch_libsig_matches(&self, binary_id: &str) -> Result<Vec<LibsigMatchRow>> {
        let mut cmd = self.command("libsig-matches");
        cmd.arg(binary_id)
            .arg("--store")
            .arg(&self.store)
            .arg("--all")
            .arg("--detail")
            .arg("full");
        let output: LibsigMatchesOut = self.run_json(cmd, "libsig-matches")?;
        ensure_status_ok(
            output.status.as_deref().unwrap_or("complete"),
            output.message.as_deref(),
            "libsig-matches",
        )?;
        if output.next_offset.is_some() {
            bail!("zword libsig-matches --all returned a non-null next_offset");
        }
        Ok(output.rows)
    }

    fn build_xref_index(&self, binary_id: &str, sweep_id: &str) -> Result<()> {
        let mut cmd = self.command("xref-build");
        cmd.arg(binary_id)
            .arg(sweep_id)
            .arg("--store")
            .arg(&self.store)
            .arg("--include-data");
        let output: StatusOut = self.run_json(cmd, "xref-build")?;
        ensure_status_ok(&output.status, output.message.as_deref(), "xref-build")?;
        Ok(())
    }

    fn fetch_strings_xrefs(
        &self,
        binary_id: &str,
    ) -> Result<(BTreeMap<String, StringRecord>, Vec<EdgeRecord>)> {
        let mut strings: BTreeMap<String, StringRecord> = BTreeMap::new();
        let mut reference_rows: Vec<(String, Option<u64>)> = Vec::new();
        let mut offset = 0usize;
        loop {
            let mut cmd = self.command("strings-xrefs");
            cmd.arg(binary_id)
                .arg("--store")
                .arg(&self.store)
                .arg("--offset")
                .arg(offset.to_string())
                .arg("--limit")
                .arg(STRINGS_XREFS_LIMIT.to_string())
                .arg("--max-references")
                .arg(STRINGS_XREFS_MAX_REFERENCES.to_string());
            let page: StringsXrefsOut = self.run_json(cmd, "strings-xrefs")?;
            ensure_status_ok(
                page.status.as_deref().unwrap_or("partial"),
                page.message.as_deref(),
                "strings-xrefs",
            )?;
            for entry in page.strings {
                let Some(address_value) = entry.string.address else {
                    continue;
                };
                let address = parse_address(address_value).context("invalid string address")?;
                let id = format!("str:0x{address:x}");
                validate_id(&id, "str:")?;
                let value = entry.string.text.unwrap_or_default();
                let value_len = value.len() as u64;
                let record = StringRecord {
                    id: id.clone(),
                    truncated: entry.string.text_truncated.unwrap_or(false)
                        || entry.string.byte_length.is_some_and(|len| len > value_len)
                        || value.len() >= ZWORD_STRING_TRUNCATION_THRESHOLD,
                    value,
                    string_provenance: "zword".to_string(),
                };
                match strings.get(&id) {
                    Some(existing) if existing.value != record.value => {
                        bail!("zword strings-xrefs returned conflicting text for {id}");
                    }
                    Some(_) => {}
                    None => {
                        strings.insert(id.clone(), record);
                    }
                }
                for reference in entry.references {
                    let function_address = reference
                        .function_address
                        .map(parse_address)
                        .transpose()
                        .context("invalid strings-xrefs function_address")?
                        .or_else(|| {
                            reference
                                .function
                                .and_then(|function| function.address)
                                .and_then(|value| parse_address(value).ok())
                        });
                    if let Some(function_address) = function_address {
                        reference_rows.push((id.clone(), Some(function_address)));
                    }
                }
            }
            match page.next_offset {
                Some(next) if next > offset => offset = next,
                Some(_) => bail!("zword strings-xrefs made no forward paging progress"),
                None => break,
            }
        }
        // The function map is checked by the caller; collect unique refs now.
        let mut edges = Vec::new();
        let mut seen = BTreeSet::new();
        for (string_id, function_address) in reference_rows {
            if let Some(function_address) = function_address {
                let key = (string_id.clone(), function_address);
                if seen.insert(key) {
                    edges.push((string_id, function_address));
                }
            }
        }
        let mut string_edges = Vec::with_capacity(edges.len());
        for (string_id, function_address) in edges {
            string_edges.push((format!("fn:0x{function_address:x}"), string_id));
        }
        let edge_records = string_edges
            .into_iter()
            .map(|(from_id, to_id)| EdgeRecord {
                from_id,
                to_id,
                kind: "string".to_string(),
            })
            .collect();
        Ok((strings, edge_records))
    }
}

impl Extractor for ZwordCliExtractor {
    fn kind(&self) -> &'static str {
        "zword-cli"
    }

    fn extract(&self, binary: &Path) -> Result<Extraction> {
        let zword_version = self.verify_version()?;
        let (binary_sha256, binary_name) = binary_identity(binary)?;
        fs::create_dir_all(&self.store).with_context(|| {
            format!(
                "failed to create zword store directory {}",
                self.store.display()
            )
        })?;

        let binary_id = self.import_binary(binary)?;
        let entry_address = self.inspect_entry(binary)?;
        self.prepare(&binary_id)?;
        let mut libsig_matches: BTreeMap<u64, String> = BTreeMap::new();
        if let Some(sig_db) = &self.sig_db {
            self.apply_libsig(&binary_id, sig_db)?;
            for row in self.fetch_libsig_matches(&binary_id)? {
                if row.status.as_deref() != Some("matched") || row.shown != Some(true) {
                    continue;
                }
                let Some(name) = row.name.filter(|name| !name.is_empty()) else {
                    continue;
                };
                let Some(address_value) = row.address else {
                    continue;
                };
                let address =
                    parse_address(address_value).context("invalid libsig-matches address")?;
                if let Some(existing) = libsig_matches.insert(address, name.clone()) {
                    if existing != name {
                        bail!("zword libsig-matches returned conflicting names for 0x{address:x}");
                    }
                }
            }
        }

        let sweep_id = self.sweep_prepare(&binary_id)?;
        self.sweep_run(&binary_id, &sweep_id)?;
        let sweep_functions = self.sweep_page(&binary_id, &sweep_id)?;
        let bodies = self.sweep_export(&binary_id)?;

        let import_symbols = self.fetch_symbols(&binary_id, "imports")?;
        let export_symbols = self.fetch_symbols(&binary_id, "exports")?;
        let all_symbols = self.fetch_symbols(&binary_id, "all")?;

        let mut imports = BTreeMap::<String, ImportRecord>::new();
        let mut import_ids_by_name = BTreeMap::<String, String>::new();
        for symbol in &import_symbols {
            let Some(name) = symbol.name.as_deref().filter(|name| !name.is_empty()) else {
                continue;
            };
            let id = canonical_import_id(name);
            import_ids_by_name.insert(name.to_string(), id.clone());
            imports.entry(id.clone()).or_insert_with(|| ImportRecord {
                id,
                name: name.to_string(),
                category: String::new(),
            });
        }

        let export_addresses: BTreeSet<u64> = export_symbols
            .iter()
            .filter_map(|symbol| symbol.address.clone())
            .filter_map(|address| parse_address(address).ok())
            .collect();

        let mut globals_by_address = BTreeMap::<u64, String>::new();
        for symbol in &all_symbols {
            let Some(name) = symbol.name.as_deref().filter(|name| !name.is_empty()) else {
                continue;
            };
            let is_object = symbol.kind.as_deref() == Some("object");
            let is_import = symbol.role.as_deref() == Some("import");
            if !is_object || is_import {
                continue;
            }
            let Some(address_value) = symbol.address.clone() else {
                continue;
            };
            let address = parse_address(address_value).context("invalid global symbol address")?;
            globals_by_address
                .entry(address)
                .and_modify(|existing| {
                    if name < existing.as_str() {
                        *existing = name.to_string();
                    }
                })
                .or_insert_with(|| name.to_string());
        }

        let mut functions = BTreeMap::<String, FunctionRecord>::new();
        let mut function_addresses = BTreeSet::<u64>::new();
        for (&address, info) in &sweep_functions {
            let body = bodies.get(&address).cloned().with_context(|| {
                format!("zword sweep-export omitted pseudocode for function 0x{address:x}")
            })?;
            let (body_without_assumes, assumes) = split_assumes(&body);
            let id = format!("fn:0x{address:x}");
            validate_id(&id, "fn:")?;
            let (name, library, library_provenance) =
                if let Some(signature_name) = libsig_matches.get(&address) {
                    (signature_name.clone(), true, "libsig".to_string())
                } else {
                    (
                        info.name
                            .clone()
                            .filter(|name| !name.is_empty())
                            .unwrap_or_else(|| format!("sub_{address:x}")),
                        false,
                        String::new(),
                    )
                };
            let record = FunctionRecord {
                id: id.clone(),
                name,
                address: Some(address),
                entry: entry_address == Some(address),
                export: export_addresses.contains(&address),
                library,
                library_provenance,
                status: info.status.clone(),
                body: body_without_assumes,
                assumes,
            };
            function_addresses.insert(address);
            functions.insert(id, record);
        }

        self.build_xref_index(&binary_id, &sweep_id)?;
        let (strings, mut edges) = self.fetch_strings_xrefs(&binary_id)?;
        let mut edge_set: BTreeSet<EdgeRecord> = edges.drain(..).collect();

        // Keep xref edges whose source function is part of the discovered inventory.
        edge_set.retain(|edge| {
            let source_ok = edge
                .from_id
                .strip_prefix("fn:0x")
                .and_then(|hex| u64::from_str_radix(hex, 16).ok())
                .is_some_and(|address| function_addresses.contains(&address));
            source_ok && strings.contains_key(&edge.to_id)
        });

        let function_addresses_order: Vec<u64> = sweep_functions.keys().copied().collect();
        let callees_by_address = self.fetch_all_callees(&binary_id, &function_addresses_order)?;
        for &source_address in &function_addresses_order {
            let source_id = format!("fn:0x{source_address:x}");
            let rows = callees_by_address
                .get(&source_address)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            for row in rows {
                if row.import == Some(true) {
                    if let Some(name) = row.name.as_deref().filter(|name| !name.is_empty()) {
                        let target_id = match import_ids_by_name.get(name) {
                            Some(id) => id.clone(),
                            None => {
                                let id = canonical_import_id(name);
                                import_ids_by_name.insert(name.to_string(), id.clone());
                                imports.entry(id.clone()).or_insert_with(|| ImportRecord {
                                    id: id.clone(),
                                    name: name.to_string(),
                                    category: String::new(),
                                });
                                id
                            }
                        };
                        edge_set.insert(EdgeRecord {
                            from_id: source_id.clone(),
                            to_id: target_id,
                            kind: "call".to_string(),
                        });
                    }
                    continue;
                }

                if let Some(address_value) = row.address.clone() {
                    let target_address =
                        parse_address(address_value).context("invalid callee target address")?;
                    let target_id = format!("fn:0x{target_address:x}");
                    if functions.contains_key(&target_id) {
                        edge_set.insert(EdgeRecord {
                            from_id: source_id.clone(),
                            to_id: target_id,
                            kind: "call".to_string(),
                        });
                    } else if let Some(name) = row.name.as_deref() {
                        if let Some(target_id) = resolve_import(&import_ids_by_name, name) {
                            edge_set.insert(EdgeRecord {
                                from_id: source_id.clone(),
                                to_id: target_id,
                                kind: "call".to_string(),
                            });
                        }
                    }
                } else if let Some(name) = row.name.as_deref() {
                    if let Some(target_id) = resolve_import(&import_ids_by_name, name) {
                        edge_set.insert(EdgeRecord {
                            from_id: source_id.clone(),
                            to_id: target_id,
                            kind: "call".to_string(),
                        });
                    }
                }
            }
        }

        for edge in super::infer_entry_callback_edges(functions.values()) {
            edge_set.insert(edge);
        }

        let mut globals = BTreeMap::<String, GlobalRecord>::new();
        for (address, name) in globals_by_address {
            let id = format!("glb:0x{address:x}");
            validate_id(&id, "glb:")?;
            globals.insert(id.clone(), GlobalRecord { id, name });
        }

        let mut known_ids = BTreeSet::new();
        for id in functions.keys() {
            known_ids.insert(id.clone());
        }
        for id in imports.keys() {
            known_ids.insert(id.clone());
        }
        for id in strings.keys() {
            known_ids.insert(id.clone());
        }
        for id in globals.keys() {
            known_ids.insert(id.clone());
        }
        for edge in &edge_set {
            validate_id(&edge.from_id, node_prefix(&edge.from_id))?;
            validate_id(&edge.to_id, node_prefix(&edge.to_id))?;
            validate_kind(&edge.kind)?;
            if !known_ids.contains(&edge.from_id) {
                bail!(
                    "extracted edge references unknown source '{}'",
                    edge.from_id
                );
            }
            if !known_ids.contains(&edge.to_id) {
                bail!("extracted edge references unknown target '{}'", edge.to_id);
            }
        }

        Ok(Extraction {
            schema_version: NORMALIZED_SCHEMA_VERSION,
            extractor: self.kind().to_string(),
            binary_sha256,
            binary_name,
            zword_version,
            sig_db_sha256: self
                .sig_db
                .as_ref()
                .map(|sig_db| sig_db.sha256.clone())
                .unwrap_or_default(),
            sig_db_provenance: if self.sig_db.is_some() {
                "libsig".to_string()
            } else {
                "none".to_string()
            },
            functions: functions.into_values().collect(),
            imports: imports.into_values().collect(),
            strings: strings.into_values().collect(),
            globals: globals.into_values().collect(),
            edges: edge_set.into_iter().collect(),
            constant_matches: Vec::new(),
        })
    }
}

fn node_prefix(id: &str) -> &'static str {
    if id.starts_with("fn:") {
        "fn:"
    } else if id.starts_with("imp:") {
        "imp:"
    } else if id.starts_with("str:") {
        "str:"
    } else if id.starts_with("glb:") {
        "glb:"
    } else {
        ""
    }
}

fn canonical_import_id(name: &str) -> String {
    let mut suffix = String::new();
    for byte in name.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'_' | b'.' | b'@' | b'$' | b'-' | b':')
        {
            suffix.push(*byte as char);
        } else {
            suffix.push_str(&format!("%{byte:02X}"));
        }
    }
    if suffix.is_empty() {
        "unnamed".to_string();
    }
    format!("imp:{suffix}")
}

fn resolve_import(imports_by_name: &BTreeMap<String, String>, name: &str) -> Option<String> {
    if let Some(id) = imports_by_name.get(name) {
        return Some(id.clone());
    }
    let base = name
        .strip_suffix("@plt")
        .or_else(|| name.split_once('@').map(|(base, _)| base))
        .unwrap_or(name);
    if base != name {
        if let Some(id) = imports_by_name.get(base) {
            return Some(id.clone());
        }
    }
    None
}

fn ensure_status_ok(status: &str, message: Option<&str>, label: &str) -> Result<()> {
    if matches!(
        status,
        "error"
            | "failed"
            | "not_found"
            | "ambiguous"
            | "unsupported"
            | "preparing"
            | "busy"
            | "stale"
            | "read_only"
            | "sweep_not_prepared"
            | "index_not_built"
            | "not_applied"
    ) {
        match message.filter(|message| !message.trim().is_empty()) {
            Some(message) => bail!("zword {label} returned status '{status}': {message}"),
            None => bail!("zword {label} returned status '{status}'"),
        }
    }
    Ok(())
}

fn derive_analysis_status(result: &SweepResult) -> String {
    let mut values = vec![result.status.as_str()];
    if let Some(value) = result.graph_status.as_deref() {
        values.push(value);
    }
    if let Some(value) = result.decompilation_status.as_deref() {
        values.push(value);
    }
    fn rank(status: &str) -> u8 {
        match status {
            "complete" => 0,
            "partial" => 1,
            "unsupported" => 2,
            "failed" | "error" => 3,
            _ => 1,
        }
    }
    let selected = values
        .iter()
        .copied()
        .max_by_key(|status| rank(status))
        .unwrap_or("complete");
    match rank(selected) {
        0 => "complete".to_string(),
        1 => "partial".to_string(),
        _ => selected.to_string(),
    }
}

fn parse_hex_u64(text: &str) -> Result<u64> {
    let trimmed = text.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
            .with_context(|| format!("invalid hexadecimal integer '{text}'"))
    } else {
        trimmed
            .parse::<u64>()
            .with_context(|| format!("invalid decimal integer '{text}'"))
    }
}

fn parse_address(value: AddrValue) -> Result<u64> {
    match value {
        AddrValue::Number(number) => Ok(number),
        AddrValue::Text(text) => parse_hex_u64(&text),
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
enum AddrValue {
    Number(u64),
    Text(String),
}

#[derive(Debug, Deserialize)]
struct ImportOut {
    binary_id: String,
}

#[derive(Debug, Deserialize)]
struct InspectOut {
    image: InspectImage,
}

#[derive(Debug, Deserialize)]
struct InspectImage {
    #[serde(default)]
    entry: Option<AddrValue>,
}

#[derive(Debug, Deserialize)]
struct StatusOut {
    #[serde(default = "default_complete_status")]
    status: String,
    #[serde(default)]
    message: Option<String>,
}

fn default_complete_status() -> String {
    "complete".to_string()
}

#[derive(Debug, Deserialize)]
struct SweepPrepareOut {
    #[serde(default = "default_complete_status")]
    status: String,
    #[serde(default)]
    sweep_id: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SweepRunOut {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    progress: Option<SweepProgress>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SweepProgress {
    #[serde(default)]
    pending: usize,
}

#[derive(Debug, Deserialize)]
struct SweepPageOut {
    #[serde(default)]
    entries: Vec<SweepPageEntry>,
    #[serde(default)]
    next_offset: Option<usize>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SweepPageEntry {
    candidate: SweepCandidate,
    result: SweepResult,
}

#[derive(Debug, Deserialize)]
struct SweepCandidate {
    address: AddrValue,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SweepResult {
    status: String,
    #[serde(default)]
    graph_status: Option<String>,
    #[serde(default)]
    decompilation_status: Option<String>,
}

#[derive(Debug, Clone)]
struct SweepFunction {
    name: Option<String>,
    status: String,
}

#[derive(Debug, Deserialize)]
struct SymbolsOut {
    #[serde(default)]
    symbols: Vec<SymbolRow>,
    #[serde(default)]
    next_offset: Option<usize>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct SymbolRow {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    address: Option<AddrValue>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    role: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CalleesOut {
    #[serde(default)]
    callees: Vec<CalleeRow>,
    #[serde(default)]
    next_offset: Option<usize>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
struct CalleeRow {
    #[serde(default)]
    address: Option<AddrValue>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    import: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct StringsXrefsOut {
    #[serde(default)]
    strings: Vec<StringXrefEntry>,
    #[serde(default)]
    next_offset: Option<usize>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct StringXrefEntry {
    string: XrefString,
    #[serde(default)]
    references: Vec<StringReferenceRow>,
}

#[derive(Debug, Deserialize)]
struct XrefString {
    #[serde(default)]
    address: Option<AddrValue>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    text_truncated: Option<bool>,
    #[serde(default)]
    byte_length: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct StringReferenceRow {
    #[serde(default)]
    function_address: Option<AddrValue>,
    #[serde(default)]
    function: Option<XrefFunction>,
}

#[derive(Debug, Deserialize)]
struct XrefFunction {
    #[serde(default)]
    address: Option<AddrValue>,
}

#[derive(Debug, Deserialize)]
struct LibsigApplyOut {
    #[serde(default = "default_complete_status")]
    status: String,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    sets: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct LibsigMatchesOut {
    #[serde(default)]
    rows: Vec<LibsigMatchRow>,
    #[serde(default)]
    next_offset: Option<usize>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct LibsigMatchRow {
    #[serde(default)]
    address: Option<AddrValue>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    shown: Option<bool>,
}

fn decode_base64(input: &str) -> Result<Vec<u8>> {
    let bytes = input.trim().as_bytes();
    if bytes.len() % 4 != 0 {
        bail!("base64 length is not a multiple of 4");
    }
    fn value(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let mut index = 0;
    while index < bytes.len() {
        let group = &bytes[index..index + 4];
        let is_last = index + 4 == bytes.len();
        let pad = if group[3] == b'=' {
            if group[2] == b'=' {
                2
            } else {
                1
            }
        } else {
            0
        };
        if pad > 0 && !is_last {
            bail!("base64 padding before final group");
        }
        let v0 = value(group[0]).context("invalid base64 character")?;
        let v1 = value(group[1]).context("invalid base64 character")?;
        let v2 = if group[2] == b'=' {
            0
        } else {
            value(group[2]).context("invalid base64 character")?
        };
        let v3 = if group[3] == b'=' {
            0
        } else {
            value(group[3]).context("invalid base64 character")?
        };
        if pad == 2 {
            if group[3] != b'=' {
                bail!("invalid base64 padding");
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if pad == 1 {
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
        index += 4;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("zword-0.2.6")
    }

    fn read_fixture(name: &str) -> String {
        fs::read_to_string(fixture_dir().join(name))
            .unwrap_or_else(|err| panic!("failed to read fixture {name}: {err}"))
    }

    #[test]
    fn base64_decoder_handles_padding_and_text() {
        assert_eq!(decode_base64("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(decode_base64("aGk=").unwrap(), b"hi");
        assert_eq!(decode_base64("").unwrap(), b"");
        assert!(decode_base64("a").is_err());
        assert!(decode_base64("!!!!").is_err());
    }

    #[test]
    fn recorded_zword_outputs_parse_and_normalize() {
        let inspect: InspectOut =
            serde_json::from_str(&read_fixture("inspect.json")).expect("parse inspect fixture");
        assert_eq!(
            inspect.image.entry.map(parse_address).transpose().unwrap(),
            Some(0x1080)
        );

        let prepare: StatusOut =
            serde_json::from_str(&read_fixture("prepare.json")).expect("parse prepare fixture");
        assert_eq!(prepare.status, "ready");
        ensure_status_ok(&prepare.status, prepare.message.as_deref(), "prepare").unwrap();

        let page: SweepPageOut = serde_json::from_str(&read_fixture("sweep-page.json"))
            .expect("parse sweep-page fixture");
        assert_eq!(page.entries.len(), 17);
        assert!(page.next_offset.is_none());
        let entry = page
            .entries
            .iter()
            .find(|entry| parse_address(entry.candidate.address.clone()).unwrap() == 0x1020)
            .expect("sub_1020 sweep entry");
        assert_eq!(derive_analysis_status(&entry.result), "partial");
        let main_entry = page
            .entries
            .iter()
            .find(|entry| entry.candidate.name.as_deref() == Some("main"))
            .expect("main sweep entry");
        assert_eq!(derive_analysis_status(&main_entry.result), "complete");

        let imports: SymbolsOut = serde_json::from_str(&read_fixture("symbols-imports.json"))
            .expect("parse symbols-imports fixture");
        assert_eq!(imports.symbols.len(), 7);
        assert!(imports
            .symbols
            .iter()
            .any(|symbol| symbol.name.as_deref() == Some("puts")
                && symbol.role.as_deref() == Some("import")));

        let callees: CalleesOut = serde_json::from_str(&read_fixture("callees-main.json"))
            .expect("parse callees fixture");
        assert!(callees
            .callees
            .iter()
            .any(|row| row.name.as_deref() == Some("puts@plt")
                && row
                    .address
                    .as_ref()
                    .map(|value| parse_address(value.clone()).unwrap())
                    == Some(0x1060)));

        let xrefs: StringsXrefsOut =
            serde_json::from_str(&read_fixture("strings-xrefs-hello.json"))
                .expect("parse strings-xrefs fixture");
        let entry = xrefs
            .strings
            .iter()
            .find(|entry| {
                entry
                    .string
                    .address
                    .clone()
                    .map(|value| parse_address(value).unwrap())
                    == Some(0x2015)
            })
            .expect("hello zword string entry");
        assert_eq!(entry.string.text.as_deref(), Some("hello zword sample"));
        assert_eq!(
            entry
                .references
                .first()
                .and_then(|reference| reference.function_address.clone())
                .map(|value| parse_address(value).unwrap()),
            Some(4593)
        );

        let decompile: serde_json::Value =
            serde_json::from_str(&read_fixture("decompile-main.json"))
                .expect("parse decompile fixture");
        assert_eq!(decompile["analysis_status"], "partial");
        assert!(decompile["pseudocode"]
            .as_str()
            .unwrap()
            .starts_with("// assumes:"));
    }

    #[test]
    fn recorded_zword_fixtures_are_sanitized() {
        let dir = fixture_dir();
        let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        assert!(!entries.is_empty());
        for path in entries {
            let name = path.file_name().unwrap().to_string_lossy();
            if name.ends_with(".json") {
                let text = fs::read_to_string(&path).unwrap();
                serde_json::from_str::<serde_json::Value>(&text)
                    .unwrap_or_else(|err| panic!("{name} is not valid JSON: {err}"));
                for forbidden in [
                    "/tmp/",
                    "/home/",
                    "/root/",
                    "\"elapsed_ms\"",
                    "\"prepare_ms\"",
                    "\"sweep_ms\"",
                    "\"export_ms\"",
                    "opencode",
                ] {
                    assert!(
                        !text.contains(forbidden),
                        "{name} contains volatile/private marker {forbidden}"
                    );
                }
            }
        }
        let version = read_fixture("version.txt");
        assert!(version.starts_with("zword 0.2.6 (commit 9c99967111a8,"));
    }

    #[test]
    fn import_ids_are_canonical_and_safe() {
        assert_eq!(canonical_import_id("puts"), "imp:puts");
        assert_eq!(
            canonical_import_id("_ZNSt3__1L19__libcpp_verbose_abortEPKcz"),
            "imp:_ZNSt3__1L19__libcpp_verbose_abortEPKcz"
        );
        assert_eq!(canonical_import_id("a b<c>"), "imp:a%20b%3Cc%3E");
        assert_eq!(canonical_import_id("a%20b"), "imp:a%2520b");
    }

    #[test]
    fn parallel_callee_fetch_is_ordered_and_deterministic() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("fake-zword");
        fs::write(
            &script,
            "#!/bin/sh\n             addr=\"$3\"\n             sleep 0.01\n             printf '{\"callees\":[{\"address\":\"%s\",\"name\":\"callee_%s\",\"import\":false}],\"next_offset\":null,\"status\":\"complete\"}\\n' \"$addr\" \"$addr\"\n",
        )
        .unwrap();
        let mut permissions = fs::metadata(&script).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script, permissions).unwrap();

        let extractor = ZwordCliExtractor::new(&script, dir.path().join("store")).with_jobs(1);
        let addresses = [0x30, 0x10, 0x40, 0x20, 0x50];
        let sequential = extractor
            .fetch_all_callees("test-binary", &addresses)
            .unwrap();
        let parallel = extractor
            .with_jobs(4)
            .fetch_all_callees("test-binary", &addresses)
            .unwrap();
        assert_eq!(sequential, parallel);
        assert_eq!(
            sequential.keys().copied().collect::<Vec<_>>(),
            vec![0x10, 0x20, 0x30, 0x40, 0x50]
        );
        for (address, rows) in &sequential {
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].name, Some(format!("callee_0x{address:x}")));
        }
    }

    #[test]
    fn libsig_outputs_parse_from_verified_shape() {
        let apply: LibsigApplyOut = serde_json::from_str(
            r#"{"status":"partial","sets":[{"id":"3cd596d7d7c6a5f2c7a3b2bb957c56c1a557b434b297480426366e9224332082","functions":1}]}"#,
        )
        .unwrap();
        assert_eq!(apply.status, "partial");
        assert_eq!(apply.sets.len(), 1);
        let matches: LibsigMatchesOut = serde_json::from_str(
            r#"{"status":"complete","next_offset":null,"rows":[{"address":"0x117a","confidence":"medium","name":"p2p_helper","status":"matched","shown":true}]}"#,
        )
        .unwrap();
        assert_eq!(matches.rows.len(), 1);
        let row = &matches.rows[0];
        assert_eq!(row.status.as_deref(), Some("matched"));
        assert_eq!(row.shown, Some(true));
        assert_eq!(row.name.as_deref(), Some("p2p_helper"));
        assert_eq!(
            row.address.clone().map(parse_address).transpose().unwrap(),
            Some(0x117a)
        );
        let not_applied: LibsigMatchesOut =
            serde_json::from_str(r#"{"status":"not_applied","rows":[],"next_offset":null}"#)
                .unwrap();
        assert!(ensure_status_ok(
            not_applied.status.as_deref().unwrap_or("complete"),
            not_applied.message.as_deref(),
            "libsig-matches"
        )
        .is_err());
    }

    #[test]
    fn analysis_status_uses_most_severe_component() {
        let result = SweepResult {
            status: "complete".to_string(),
            graph_status: Some("partial".to_string()),
            decompilation_status: Some("complete".to_string()),
        };
        assert_eq!(derive_analysis_status(&result), "partial");
        let result = SweepResult {
            status: "complete".to_string(),
            graph_status: Some("complete".to_string()),
            decompilation_status: Some("complete".to_string()),
        };
        assert_eq!(derive_analysis_status(&result), "complete");
    }
}
