//! Every project's layout (`workspace::Layout::Standard`): craft.json and the folders rebuild/,
//! bin/, scratch/, source/, supporting/ and tools/ at the top, nothing else. What's out of place is listed
//! (`project_layout`, for the person, the CLI and the app) and the builder sorts it
//! (`build_project_sort`), the one way anything gets into source/, supporting/ or tools/, which it can't write.

use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use crate::workspace::{MANIFEST, OS_BIN, OS_REBUILD, OS_SOURCE, OS_SUPPORT, OS_SUPPORTING, OS_TOOLS, TargetRef, Workspace, inside};
use craft_anything_evidence::ToolError;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// Most moves one call makes.
const MAX_MOVES: usize = 500;

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: "project_layout",
            title: "Project layout",
            summary: "Whether a project is laid out as every project is: craft.json, rebuild/ (the rebuilt source, a git repository), bin/ (what it builds), scratch/ (the builder's working files, with Craft Anything's records in scratch/craft/), source/ (the original), supporting/ (documentation, related code and other material that's neither the original nor the rebuild) and tools/ (a toolchain not on the PATH), and nothing else at the top. Returns `loose`, what's at the top outside them, and `problems`, each in words. The builder sorts loose files with build_project_sort.",
            beginner: "Shows whether a project's folder is tidy, and what isn't.",
            toolset: Toolset::Projects,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<LayoutParams>,
            run: project_layout,
        },
        ToolSpec {
            id: "build_project_sort",
            title: "Sort the project's loose files",
            summary: "Move loose files at the top of the project into source (the original), supporting (docs), tools (a compiler), scratch or rebuild.",
            beginner: "Tidies loose files into the project's folders.",
            toolset: Toolset::Build,
            effects: Effects::WRITES_FILESYSTEM,
            requires: Requires::Nothing,
            input_schema: schema_of::<SortParams>,
            run: build_project_sort,
        },
    ]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LayoutParams {
    /// The project's folder.
    pub project: PathBuf,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SortParams {
    /// Each loose name and where it goes: a folder, or a path in it to rename it, like
    /// {"manual.pdf": "supporting", "setup.zip": "source/game.zip"}.
    pub moves: std::collections::BTreeMap<String, String>,
}

/// One file or folder to move: its name at the top of the project, the folder it goes in and,
/// optionally, its path there.
#[derive(Debug)]
pub struct SortMove {
    pub name: String,
    pub to: String,
    pub rename: Option<String>,
}

impl SortMove {
    /// From a [`SortParams`] entry: `dest` is `folder` or `folder/path`.
    fn of(name: &str, dest: &str) -> SortMove {
        let dest = dest.trim().replace('\\', "/");
        let (to, rest) = dest.split_once('/').unwrap_or((dest.as_str(), ""));
        let rest = rest.trim_matches('/');
        SortMove { name: name.to_string(), to: to.to_string(), rename: (!rest.is_empty()).then(|| rest.to_string()) }
    }
}

/// The names that belong at the top of a laid-out project.
fn belongs(name: &str) -> bool {
    name.eq_ignore_ascii_case(MANIFEST)
        || [OS_REBUILD, OS_BIN, "scratch", OS_SOURCE, OS_SUPPORTING, OS_SUPPORT, OS_TOOLS].iter().any(|n| name.eq_ignore_ascii_case(n))
        // A file the person keeps beside the project's own for git, and craft.json's atomic write
        // (its temporary copy, which a closed app can leave behind, is the app's, not the builder's).
        || [".git", ".gitignore", ".gitattributes"].iter().any(|n| name.eq_ignore_ascii_case(n))
        || name.starts_with(".craft.json")
        || name.starts_with(".craft-anything.tmp-")
}

/// What's at the top of `ws` outside the layout, by name, sorted. None for an app edited in place,
/// whose files are the person's own and stay where they are.
pub fn loose(ws: &Workspace) -> Vec<String> {
    if !ws.manifest.layout.is_laid_out() {
        return Vec::new();
    }
    let mut v: Vec<String> =
        std::fs::read_dir(&ws.root).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| !belongs(n)).collect();
    v.sort_by_key(|n| n.to_lowercase());
    v
}

/// What's wrong with `ws`'s layout, in words; empty when it's as it should be.
pub fn problems(ws: &Workspace) -> Vec<String> {
    let mut out = Vec::new();
    if ws.manifest.layout.is_legacy() {
        if ws.manifest.app_in_root {
            return out;
        }
        out.push("The project hasn't been moved to the layout yet (something in it was in use); it's tried again when the project is next opened.".into());
        return out;
    }
    for d in [OS_REBUILD, OS_BIN, "scratch", OS_SOURCE, OS_TOOLS] {
        if !ws.root.join(d).is_dir() {
            out.push(format!("{d}/ is missing."));
        }
    }
    if ws.supporting_dir().is_some_and(|d| !d.is_dir()) {
        out.push(format!("{OS_SUPPORTING}/ is missing."));
    }
    let loose = loose(ws);
    if !loose.is_empty() {
        out.push(format!("Loose at the top, for the builder to sort: {}.", shorten(&loose)));
    }
    if let TargetRef::Local { path } = &ws.manifest.target
        && let Some(source) = ws.source_dir()
        && !inside(&source, path)
    {
        if inside(&ws.root, path) {
            out.push(format!("The original ({}) isn't in source/ yet.", path.display()));
        } else {
            out.push(format!(
                "The original stays where it is ({}): it's over 2 GB, or was there before the project moved, so it isn't copied into source/.",
                path.display()
            ));
        }
    }
    out
}

fn shorten(names: &[String]) -> String {
    const SHOWN: usize = 12;
    let mut s = names.iter().take(SHOWN).cloned().collect::<Vec<_>>().join(", ");
    if names.len() > SHOWN {
        s.push_str(&format!(" and {} more", names.len() - SHOWN));
    }
    s
}

fn project_layout(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: LayoutParams = parse_params(params)?;
    let ws = Workspace::open(&p.project)?;
    let (loose, problems) = (loose(&ws), problems(&ws));
    let summary = if problems.is_empty() { "The project is laid out as it should be.".to_string() } else { problems.join(" ") };
    Ok(ToolOutput::Value(json!({
        "project": ws.root.display().to_string(),
        "layout": ws.manifest.layout,
        "loose": loose,
        "problems": problems,
        "summary": summary,
    })))
}

fn build_project_sort(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SortParams = parse_params(params)?;
    let mut ws = super::build_tools::workspace(ctx)?;
    let moves: Vec<SortMove> = p.moves.iter().map(|(name, dest)| SortMove::of(name, dest)).collect();
    sort(&mut ws, &moves)
}

/// Move each of `moves` from the top of `ws` into its folder; every move is checked before any is
/// made. The project's target follows the original when it moves.
pub fn sort(ws: &mut Workspace, moves: &[SortMove]) -> Result<ToolOutput, ToolError> {
    if !ws.manifest.layout.is_laid_out() {
        return Err(ToolError::invalid("This project's files are the person's own app, edited in place: they stay where they are."));
    }
    if moves.is_empty() || moves.len() > MAX_MOVES {
        return Err(ToolError::invalid(format!("Give 1 to {MAX_MOVES} moves.")));
    }
    let now_loose = loose(ws);
    let mut plan: Vec<(PathBuf, PathBuf)> = Vec::new();
    for m in moves {
        let name = m.name.trim().trim_end_matches(['/', '\\']);
        let Some(found) = now_loose.iter().find(|l| l.eq_ignore_ascii_case(name)) else {
            return Err(
                ToolError::invalid(format!("{name} isn't loose at the top of the project.")).with_remediation("Move only what project_layout lists as loose.")
            );
        };
        let folder = match m.to.trim().trim_end_matches('/').to_ascii_lowercase().as_str() {
            "source" => OS_SOURCE,
            "supporting" | "support" => match ws.supporting_dir().and_then(|d| d.file_name().map(|n| n.to_string_lossy().into_owned())) {
                Some(n) if n.eq_ignore_ascii_case(OS_SUPPORT) => OS_SUPPORT,
                _ => OS_SUPPORTING,
            },
            "tools" => OS_TOOLS,
            "scratch" => "scratch",
            "rebuild" | "app" => OS_REBUILD,
            other => return Err(ToolError::invalid(format!("to is {other:?}: source, supporting, tools, scratch or rebuild."))),
        };
        let rel = m.rename.as_deref().map(str::trim).filter(|r| !r.is_empty()).unwrap_or(found);
        let dir = ws.root.join(folder);
        let to = dir.join(rel);
        let lexical_inside = Path::new(rel).components().all(|c| matches!(c, std::path::Component::Normal(_)));
        if !lexical_inside || !inside(&dir, &to) || (folder == "scratch" && inside(&ws.records_dir(), &to)) {
            return Err(ToolError::invalid(format!("{rel} isn't a path inside {folder}/.")));
        }
        if to.exists() || plan.iter().any(|(_, t)| t == &to) {
            return Err(ToolError::invalid(format!("{folder}/{rel} already exists.")).with_remediation("Give it another name with `as`."));
        }
        plan.push((ws.root.join(found), to));
    }
    let mut moved = Vec::new();
    for (from, to) in &plan {
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent).map_err(|e| ToolError::io(parent.display(), e))?;
        }
        std::fs::rename(from, to).map_err(|e| ToolError::io(from.display(), e))?;
        // The original moved: the project follows it.
        if let TargetRef::Local { path } = &ws.manifest.target
            && inside(from, path)
        {
            let rest = path.strip_prefix(from).map(Path::to_path_buf).unwrap_or_default();
            let next = if rest.as_os_str().is_empty() { to.clone() } else { to.join(rest) };
            ws.manifest.target = TargetRef::Local { path: next };
            ws.save()?;
        }
        moved.push(json!({"from": from.display().to_string(), "to": to.display().to_string()}));
    }
    let left = loose(ws);
    let summary = if left.is_empty() {
        format!("Moved {}; nothing is loose at the top now.", moved.len())
    } else {
        format!("Moved {}; still loose: {}.", moved.len(), shorten(&left))
    };
    Ok(ToolOutput::Value(json!({"moved": moved, "loose": left, "summary": summary})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::Layout;

    fn mv(name: &str, to: &str) -> SortMove {
        SortMove { name: name.into(), to: to.into(), rename: None }
    }

    /// A new project holds only the layout; a person's loose files are listed, the builder sorts
    /// them, and the project follows its original into source/.
    #[test]
    fn loose_files_are_listed_and_sorted_into_the_layout() {
        let d = tempfile::tempdir().unwrap();
        let orig = d.path().join("prog.exe");
        std::fs::write(&orig, b"MZ").unwrap();
        let mut ws = Workspace::create(&d.path().join("projects"), "p", "rebuild it", TargetRef::Local { path: orig.clone() }).unwrap();
        assert!(problems(&ws).is_empty(), "{:?}", problems(&ws));
        assert!(matches!(&ws.manifest.target, TargetRef::Local { path } if inside(&ws.root.join(OS_SOURCE), path)), "the original is copied into source/");
        assert!(ws.transcript_path().starts_with(ws.root.join("scratch")), "records are in scratch/");

        std::fs::write(ws.root.join("notes.txt"), "n").unwrap();
        std::fs::create_dir(ws.root.join("SDK")).unwrap();
        std::fs::write(ws.root.join("other.exe"), b"MZ").unwrap();
        std::fs::write(ws.root.join(".craft-anything.tmp-1-0"), b"{}").unwrap();
        ws.manifest.target = TargetRef::Local { path: ws.root.join("other.exe") };
        assert_eq!(loose(&ws), ["notes.txt", "other.exe", "SDK"]);
        assert!(!problems(&ws).is_empty());

        assert!(sort(&mut ws, &[mv("craft.json", "scratch")]).is_err(), "only loose files move");
        assert!(sort(&mut ws, &[SortMove::of("notes.txt", "scratch/craft/x")]).is_err(), "never into the records");
        assert!(sort(&mut ws, &[mv("notes.txt", "elsewhere")]).is_err());

        std::fs::write(ws.root.join("manual.pdf"), "m").unwrap();
        sort(&mut ws, &[mv("notes.txt", "scratch"), mv("SDK", "tools"), mv("other.exe", "source"), mv("manual.pdf", "supporting")]).unwrap();
        assert!(loose(&ws).is_empty());
        assert!(ws.root.join("supporting/manual.pdf").is_file());
        assert!(ws.root.join("tools/SDK").is_dir() && ws.root.join("scratch/notes.txt").is_file());
        assert_eq!(Workspace::open(&ws.root).unwrap().manifest.target, TargetRef::Local { path: ws.root.join("source/other.exe") }, "the target follows");
    }

    /// A project from before the layout is moved when opened: its records into scratch/craft/ and
    /// app/ to rebuild/, with nothing of it lost.
    #[test]
    fn an_older_project_is_moved_into_the_layout_when_opened() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("old");
        std::fs::create_dir_all(root.join("app/src")).unwrap();
        std::fs::write(root.join("app/src/main.c"), "int main(){}").unwrap();
        std::fs::write(root.join("transcript.json"), "[]").unwrap();
        std::fs::create_dir_all(root.join("checks/round-1")).unwrap();
        std::fs::write(root.join("loose.txt"), "x").unwrap();
        std::fs::write(
            root.join(MANIFEST),
            r#"{"version":8,"name":"old","request":"r","target":{"kind":"none"},"stack":"","status":"stopped","note":"","created_ms":0,"updated_ms":0}"#,
        )
        .unwrap();
        let ws = Workspace::open(&root).unwrap();
        assert_eq!(ws.manifest.layout, Layout::Standard);
        assert!(ws.app_dir().join("src/main.c").is_file() && !root.join("app").exists());
        assert!(ws.transcript_path().is_file() && ws.checks_dir().join("round-1").is_dir());
        assert!(!root.join("transcript.json").exists());
        assert_eq!(loose(&ws), ["loose.txt"]);
        assert_eq!(Workspace::open(&root).unwrap().manifest.layout, Layout::Standard, "saved");
    }
}
