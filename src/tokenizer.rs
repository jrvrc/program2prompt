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
