//! The tools an agent is offered this turn, when its model takes only so many.
//!
//! Some agents refuse more tools than a fixed number (GitHub Copilot's models take 128), and a Deep
//! build lists every tool. A second session picks the ones the latest prompt needs and writes them
//! here; our MCP server reads the file each time it lists its tools, and says the list changed when
//! the file does. One writer (the picker in the AI crate), one reader (the MCP server).

use craft_anything_evidence::ToolError;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// The file's current version.
pub const TOOL_SELECTION_VERSION: u32 = 1;
/// Most tool ids read from one file: well above any model's limit, so a damaged file can't make
/// the server hold an unbounded list.
pub const MAX_SELECTED_TOOLS: usize = 4096;
/// Largest file read (a list of 4096 ids fits easily).
const MAX_FILE_BYTES: u64 = 512 * 1024;

/// `<file>`: `{version, tools}`. The ids are tool ids (`web_page_capture`), never MCP names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSelection {
    pub version: u32,
    pub tools: Vec<String>,
}

impl ToolSelection {
    pub fn new(tools: Vec<String>) -> Self {
        ToolSelection { version: TOOL_SELECTION_VERSION, tools }
    }

    /// Save it atomically (the server may read it at any moment).
    pub fn save(&self, path: &Path) -> Result<(), ToolError> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| ToolError::internal(format!("Couldn't write the tool selection: {e}")))?;
        craft_anything_platform::fs::write_atomic(path, &bytes)
    }

    /// Read it. A missing file is `Ok(None)` (nothing picked yet); a file that can't be read, isn't
    /// a selection, or is from a newer version is an error, which the reader treats as "no
    /// selection" rather than as an empty list (an empty list would hide every tool).
    pub fn load(path: &Path) -> Result<Option<ToolSelection>, ToolError> {
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(ToolError::internal(format!("Couldn't read the tool selection {}: {e}", path.display()))),
        };
        if meta.len() > MAX_FILE_BYTES {
            return Err(ToolError::invalid(format!("The tool selection {} is too large ({} bytes).", path.display(), meta.len())));
        }
        let bytes = std::fs::read(path).map_err(|e| ToolError::internal(format!("Couldn't read the tool selection {}: {e}", path.display())))?;
        Self::parse(&bytes).map(Some)
    }

    /// Parse the file's bytes (see [`ToolSelection::load`]).
    pub fn parse(bytes: &[u8]) -> Result<ToolSelection, ToolError> {
        let mut sel: ToolSelection = serde_json::from_slice(bytes).map_err(|e| ToolError::invalid(format!("The tool selection isn't readable: {e}")))?;
        if sel.version > TOOL_SELECTION_VERSION {
            return Err(ToolError::invalid(format!("The tool selection is version {}, newer than this build reads ({TOOL_SELECTION_VERSION}).", sel.version))
                .with_remediation("Update Craft Anything."));
        }
        if sel.version == 0 {
            return Err(ToolError::invalid("The tool selection has no version."));
        }
        sel.tools.truncate(MAX_SELECTED_TOOLS);
        Ok(sel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_and_loads_the_same_list() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tools.json");
        assert_eq!(ToolSelection::load(&path).unwrap(), None, "no file yet: nothing picked");
        let sel = ToolSelection::new(vec!["core_session_show".into(), "build_file_write".into()]);
        sel.save(&path).unwrap();
        assert_eq!(ToolSelection::load(&path).unwrap(), Some(sel));
    }

    #[test]
    fn refuses_newer_unversioned_and_broken_files_instead_of_hiding_every_tool() {
        assert!(ToolSelection::parse(br#"{"version": 2, "tools": []}"#).is_err());
        assert!(ToolSelection::parse(br#"{"version": 0, "tools": ["a"]}"#).is_err());
        assert!(ToolSelection::parse(br#"{"tools": ["a"]}"#).is_err());
        assert!(ToolSelection::parse(b"not json").is_err());
        assert!(ToolSelection::parse(br#"{"version": 1, "tools": "a"}"#).is_err());
    }

    #[test]
    fn a_huge_list_is_capped() {
        let many: Vec<String> = (0..MAX_SELECTED_TOOLS + 10).map(|i| format!("t{i}")).collect();
        let bytes = serde_json::to_vec(&ToolSelection::new(many)).unwrap();
        assert_eq!(ToolSelection::parse(&bytes).unwrap().tools.len(), MAX_SELECTED_TOOLS);
    }
}
