/// Pluggable token counter used for deterministic budgeting.
///
/// Implementations must be pure functions of the input text so that repeated
/// runs produce identical token counts.
pub trait Tokenizer {
    fn name(&self) -> &'static str;
    fn version(&self) -> &'static str;
    fn count_tokens(&self, text: &str) -> usize;
}

/// Deterministic heuristic tokenizer pinned as the v1 default.
///
/// Rules:
/// - runs of alphanumeric/underscore characters count as `ceil(len / 4)` tokens;
/// - every non-whitespace punctuation/symbol character counts as one token;
/// - whitespace separates runs and is not counted.
#[derive(Debug, Clone, Copy, Default)]
pub struct DeterministicTokenizer;

impl Tokenizer for DeterministicTokenizer {
    fn name(&self) -> &'static str {
        "p2p-heuristic"
    }

    fn version(&self) -> &'static str {
        "1"
    }

    fn count_tokens(&self, text: &str) -> usize {
        let mut tokens = 0usize;
        let mut word_len = 0usize;
        for ch in text.chars() {
            if ch.is_alphanumeric() || ch == '_' {
                word_len += 1;
            } else {
                if word_len > 0 {
                    tokens += word_len.div_ceil(4);
                    word_len = 0;
                }
                if !ch.is_whitespace() {
                    tokens += 1;
                }
            }
        }
        if word_len > 0 {
            tokens += word_len.div_ceil(4);
        }
        tokens
    }
}

const TIKTOKEN_RS_VERSION: &str = "0.12.1";

/// Selectable tokenizer used by planning, rendering, and metadata.
///
/// The OpenAI BPE variants use vocab tables embedded in the pinned
/// `tiktoken-rs` crate; no network access or external data files are needed at
/// runtime.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TokenizerKind {
    #[default]
    Heuristic,
    Cl100k,
    O200k,
}

impl Tokenizer for TokenizerKind {
    fn name(&self) -> &'static str {
        match self {
            TokenizerKind::Heuristic => DeterministicTokenizer.name(),
            TokenizerKind::Cl100k => "cl100k",
            TokenizerKind::O200k => "o200k",
        }
    }

    fn version(&self) -> &'static str {
        match self {
            TokenizerKind::Heuristic => DeterministicTokenizer.version(),
            TokenizerKind::Cl100k | TokenizerKind::O200k => TIKTOKEN_RS_VERSION,
        }
    }

    fn count_tokens(&self, text: &str) -> usize {
        match self {
            TokenizerKind::Heuristic => DeterministicTokenizer.count_tokens(text),
            TokenizerKind::Cl100k => tiktoken_rs::cl100k_base_singleton()
                .encode_ordinary(text)
                .len(),
            TokenizerKind::O200k => tiktoken_rs::o200k_base_singleton()
                .encode_ordinary(text)
                .len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bpe_tokenizer_names_and_versions_are_pinned() {
        assert_eq!(TokenizerKind::Heuristic.name(), "p2p-heuristic");
        assert_eq!(TokenizerKind::Heuristic.version(), "1");
        assert_eq!(TokenizerKind::Cl100k.name(), "cl100k");
        assert_eq!(TokenizerKind::Cl100k.version(), "0.12.1");
        assert_eq!(TokenizerKind::O200k.name(), "o200k");
        assert_eq!(TokenizerKind::O200k.version(), "0.12.1");
    }

    #[test]
    fn bpe_tokenizers_count_deterministically_without_network() {
        let text = "deterministic binary analysis prompt fn:0x401000\n";
        for kind in [TokenizerKind::Cl100k, TokenizerKind::O200k] {
            let first = kind.count_tokens(text);
            let second = kind.count_tokens(text);
            assert_eq!(first, second);
            assert!(first > 0);
            assert_eq!(kind.count_tokens(""), 0);
        }
        assert_eq!(
            TokenizerKind::Heuristic.count_tokens(text),
            DeterministicTokenizer.count_tokens(text)
        );
    }
}
