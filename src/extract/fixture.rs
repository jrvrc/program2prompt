use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::{parse_fixture_json, Extraction, Extractor};

/// Loads a recorded, normalized zword JSON fixture.
///
/// This keeps CI and local tests independent of a `zword` installation.
#[derive(Debug, Clone)]
pub struct FixtureExtractor {
    fixture_path: PathBuf,
}

impl FixtureExtractor {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            fixture_path: path.into(),
        }
    }

    pub fn fixture_path(&self) -> &Path {
        &self.fixture_path
    }
}

impl Extractor for FixtureExtractor {
    fn kind(&self) -> &'static str {
        "fixture"
    }

    fn extract(&self, binary: &Path) -> Result<Extraction> {
        let json = fs::read_to_string(&self.fixture_path).with_context(|| {
            format!(
                "failed to read fixture JSON {}",
                self.fixture_path.display()
            )
        })?;
        parse_fixture_json(&json, binary, self.kind())
    }
}
