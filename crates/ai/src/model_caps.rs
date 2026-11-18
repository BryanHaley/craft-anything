//! What a model can take in one request, from the `model_caps.toml` table: whether it takes every
//! tool, or at most so many. [`crate::tool_pick::plan_for`] decides from it whether a build's tools
//! are picked for each step.

use crate::BackendKind;
use std::sync::OnceLock;

/// One row of the table.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCaps {
    /// The backend kind it applies to.
    pub kind: BackendKind,
    /// The start of the model id, lower-case; empty matches any model of that kind.
    #[serde(default)]
    pub model: String,
    /// It takes every tool we have.
    #[serde(default)]
    pub all_tools: bool,
    /// The most tools one request may carry.
    #[serde(default)]
    pub max_tools: Option<usize>,
}

#[derive(serde::Deserialize)]
struct Table {
    #[serde(default)]
    model: Vec<ModelCaps>,
}

fn parse(text: &str) -> Result<Vec<ModelCaps>, toml::de::Error> {
    toml::from_str::<Table>(text).map(|t| t.model)
}

fn table() -> &'static [ModelCaps] {
    static TABLE: OnceLock<Vec<ModelCaps>> = OnceLock::new();
    TABLE.get_or_init(|| {
        parse(include_str!("model_caps.toml")).unwrap_or_else(|e| {
            log::warn!("model_caps.toml doesn't parse, so no model's limits are known: {e}");
            Vec::new()
        })
    })
}

/// What `model` on a backend of `kind` can take, when the table knows.
pub fn caps(kind: BackendKind, model: &str) -> Option<&'static ModelCaps> {
    let model = model.trim().to_lowercase();
    table().iter().find(|c| c.kind == kind && model.starts_with(&c.model))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_parses_and_knows_claude_and_the_128_tool_services() {
        let rows = parse(include_str!("model_caps.toml")).unwrap();
        assert!(!rows.is_empty());
        for row in &rows {
            assert!(row.all_tools != row.max_tools.is_some(), "each row says one thing: {row:?}");
            assert_eq!(row.model, row.model.to_lowercase(), "{row:?}");
        }
        assert!(caps(BackendKind::Anthropic, "claude-opus-5-5").unwrap().all_tools);
        assert!(caps(BackendKind::AgentCli, "Claude-Code").unwrap().all_tools);
        assert_eq!(caps(BackendKind::AgentCli, "copilot").unwrap().max_tools, Some(128));
        assert_eq!(caps(BackendKind::Openai, "gpt-5.2").unwrap().max_tools, Some(128));
        assert_eq!(caps(BackendKind::OpenaiCompatible, "qwen3.8-flash-next"), None, "a local server isn't known");
        assert_eq!(caps(BackendKind::AgentCli, "codex"), None);
    }

    #[test]
    fn a_bad_row_is_refused_not_guessed() {
        assert!(parse("[[model]]\nkind = \"anthropic\"\nmax_tool = 3\n").is_err());
        assert!(parse("[[model]]\nkind = \"nonsense\"\n").is_err());
    }
}
