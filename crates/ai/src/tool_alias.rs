//! Tool names a model brings from other coding agents (`read`, `Bash`, `str_replace`), mapped to
//! ours. A local model building SCZ called `read` and `build_file_run` and lost a turn each time
//! to "Nothing in your previous response ran"; a call by a name we know runs as our tool instead,
//! and its result says which tool that was.

use serde_json::{Map, Value};

/// One of our tools and the names other agents give it.
struct Alias {
    ours: &'static str,
    names: &'static [&'static str],
    /// Argument names other agents use, and ours.
    args: &'static [(&'static str, &'static str)],
    /// Our argument names; anything else is left out (our tools refuse unknown fields).
    keeps: &'static [&'static str],
}

const PATH_ARGS: &[(&str, &str)] = &[("file_path", "path"), ("filepath", "path"), ("filename", "path"), ("file", "path"), ("target_file", "path")];

const ALIASES: &[Alias] = &[
    Alias {
        ours: "build_file_read",
        names: &["read", "read_file", "readfile", "view", "view_file", "open_file", "cat", "file_read"],
        args: PATH_ARGS,
        keeps: &["path", "offset", "limit"],
    },
    Alias {
        ours: "build_file_write",
        names: &["write", "write_file", "writefile", "create_file", "file_write", "save_file"],
        args: &[
            ("file_path", "path"),
            ("filepath", "path"),
            ("filename", "path"),
            ("file", "path"),
            ("target_file", "path"),
            ("contents", "content"),
            ("text", "content"),
            ("file_text", "content"),
            ("code", "content"),
        ],
        keeps: &["path", "content"],
    },
    Alias {
        ours: "build_file_edit",
        names: &["edit", "edit_file", "str_replace", "str_replace_editor", "replace", "replace_in_file", "file_edit", "search_replace"],
        args: &[
            ("file_path", "path"),
            ("filepath", "path"),
            ("filename", "path"),
            ("file", "path"),
            ("target_file", "path"),
            ("old_string", "old_text"),
            ("old_str", "old_text"),
            ("search", "old_text"),
            ("new_string", "new_text"),
            ("new_str", "new_text"),
            ("replace", "new_text"),
        ],
        keeps: &["path", "old_text", "new_text", "replace_all"],
    },
    Alias {
        ours: "build_command_run",
        names: &[
            "bash",
            "shell",
            "sh",
            "run",
            "run_command",
            "run_shell_command",
            "run_terminal_cmd",
            "execute",
            "execute_command",
            "exec",
            "terminal",
            "powershell",
            "cmd",
            "build_file_run",
            "build_run",
        ],
        args: &[("cmd", "command"), ("script", "command"), ("timeout_seconds", "timeout_secs")],
        keeps: &["command", "timeout_secs"],
    },
    Alias {
        ours: "build_files_list",
        names: &["ls", "list", "list_files", "list_dir", "list_directory", "dir", "glob", "files_list"],
        args: &[("dir", "path"), ("directory", "path"), ("dir_path", "path"), ("folder", "path")],
        keeps: &["path", "depth"],
    },
    Alias { ours: "build_checklist", names: &["todowrite", "todo_write", "write_todos", "update_plan", "todo", "todos"], args: &[], keeps: &["todos"] },
];

/// Our tool and input for a call named `name` that isn't one of ours, when `name` is another
/// agent's name for a tool `offered` says this model has. Arguments are renamed to ours, and any
/// we don't take are left out.
pub fn ours(name: &str, input: &Value, offered: impl Fn(&str) -> bool) -> Option<(String, Value)> {
    if offered(name) {
        return None;
    }
    let key = name.trim().to_lowercase().replace('-', "_");
    let alias = ALIASES.iter().find(|a| a.names.contains(&key.as_str()))?;
    if !offered(alias.ours) {
        return None;
    }
    let mut out = Map::new();
    if let Some(given) = input.as_object() {
        // Our own argument names first, so they win over another agent's spelling of the same.
        for (k, v) in given {
            if alias.keeps.contains(&k.as_str()) {
                out.insert(k.clone(), v.clone());
            }
        }
        for (k, v) in given {
            if let Some((_, ours)) = alias.args.iter().find(|(theirs, _)| theirs.eq_ignore_ascii_case(k))
                && alias.keeps.contains(ours)
                && !out.contains_key(*ours)
            {
                out.insert(ours.to_string(), v.clone());
            }
        }
    }
    Some((alias.ours.to_string(), Value::Object(out)))
}

/// Said with the result of a call that was run under our name.
pub fn note(asked: &str, ran: &str) -> String {
    format!("(`{asked}` isn't a tool here; it ran as {ran}, which is the name to use.)")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const OURS: &[&str] = &["build_file_read", "build_file_write", "build_file_edit", "build_command_run", "build_files_list", "build_checklist"];

    fn offered(name: &str) -> bool {
        OURS.contains(&name)
    }

    #[test]
    fn other_agents_names_run_as_ours_with_our_argument_names() {
        assert_eq!(
            ours("read", &json!({"file_path": "app/main.gd", "limit": 50}), offered),
            Some(("build_file_read".into(), json!({"path": "app/main.gd", "limit": 50})))
        );
        assert_eq!(ours("build_file_run", &json!({"command": "godot --version"}), offered).unwrap().0, "build_command_run");
        assert_eq!(
            ours("Bash", &json!({"command": "ls", "timeout": 120000, "description": "List"}), offered),
            Some(("build_command_run".into(), json!({"command": "ls"})))
        );
        assert_eq!(
            ours("str_replace", &json!({"path": "a", "old_str": "x", "new_str": "y"}), offered),
            Some(("build_file_edit".into(), json!({"path": "a", "old_text": "x", "new_text": "y"})))
        );
        assert_eq!(ours("Write", &json!({"file_path": "a", "content": "z"}), offered), Some(("build_file_write".into(), json!({"path": "a", "content": "z"}))));
        assert_eq!(ours("TodoWrite", &json!({"todos": []}), offered).unwrap().0, "build_checklist");
        assert_eq!(ours("list-dir", &json!({"directory": "app"}), offered), Some(("build_files_list".into(), json!({"path": "app"}))));
    }

    #[test]
    fn our_own_names_unknown_names_and_tools_not_offered_are_left_alone() {
        assert_eq!(ours("build_file_read", &json!({}), offered), None);
        assert_eq!(ours("frobnicate", &json!({}), offered), None);
        assert_eq!(ours("read", &json!({}), |n| n == "core_session_show"), None, "build_file_read isn't offered");
        // A first spelling wins when two map to one of ours.
        assert_eq!(ours("read", &json!({"path": "a", "file_path": "b"}), offered).unwrap().1, json!({"path": "a"}));
        assert_eq!(ours("read", &json!("not an object"), offered).unwrap().1, json!({}));
    }
}
