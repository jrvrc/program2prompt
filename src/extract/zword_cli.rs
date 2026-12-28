use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context, Result};

use super::{parse_fixture_json, Extraction, Extractor};

/// Adapter around the `zword` CLI.
///
/// No `zword` binary was available during bootstrap, so no command or flag is
/// guessed here. The default constructor is explicitly unverified and fails
/// with instructions to consult `docs/zword-cli.md`. Once flags are verified,
/// callers can provide the exact argv via [`ZwordCliExtractor::from_verified_args`].
#[derive(Debug, Clone, Default)]
pub struct ZwordCliExtractor {
    program: Option<OsString>,
    args: Vec<OsString>,
}

impl ZwordCliExtractor {
    /// Explicitly unverified adapter; `extract` returns an actionable error.
    pub fn unverified() -> Self {
        Self::default()
    }

    /// Build an adapter from a verified `zword` executable and argument list.
    /// The binary path is appended as the final argument, and stdout must be
    /// normalized JSON matching `docs/zword-cli.md`.
    pub fn from_verified_args(program: impl Into<OsString>, args: Vec<String>) -> Self {
        Self {
            program: Some(program.into()),
            args: args.into_iter().map(OsString::from).collect(),
        }
    }
}

impl Extractor for ZwordCliExtractor {
    fn kind(&self) -> &'static str {
        "zword-cli"
    }

    fn extract(&self, binary: &Path) -> Result<Extraction> {
        let Some(program) = &self.program else {
            bail!(
                "zword CLI interface was not verified in this environment (zword is not installed); \
                 see docs/zword-cli.md. Use --fixture <json> or construct ZwordCliExtractor with \
                 verified arguments before invoking the real CLI."
            );
        };
        let output = Command::new(program)
            .args(&self.args)
            .arg(binary)
            .output()
            .with_context(|| format!("failed to execute zword program {program:?}"))?;
        if !output.status.success() {
            bail!(
                "zword command failed with status {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let stdout =
            String::from_utf8(output.stdout).context("zword command produced non-UTF-8 stdout")?;
        parse_fixture_json(&stdout, binary, self.kind())
    }
}
