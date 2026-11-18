//! Starting a project from a request: the target, the folder, the stack the person asked for, the
//! asset budget from settings and whether assets may be generated. Shared by the CLI's `rebuild` and the `rebuild_start` tool.

use super::*;
use craft_anything_engine::Settings;
use craft_anything_engine::workspace::{ExistingFiles, suggest_name};

/// Where a new project goes.
#[derive(Debug, Clone, Copy, Default)]
pub enum Place<'a> {
    /// A new folder in the projects folder from settings.
    #[default]
    Projects,
    /// A new folder inside this one.
    In(&'a Path),
    /// This folder itself ([`Workspace::create_at`]), with what its files are if it has any.
    At(&'a Path, Option<ExistingFiles>),
}

/// A stack picked by name for `--build-with` / `build_with` (an engine id or a stack's full name).
pub fn build_with(name: &str) -> Result<&'static stacks::Stack, ToolError> {
    stacks::resolve(name).ok_or_else(|| {
        let known = stacks::catalogue().iter().map(|s| s.engine.clone().unwrap_or_else(|| s.name.clone())).collect::<Vec<_>>().join(", ");
        ToolError::invalid(format!("Unknown build-with {name:?}.")).with_remediation(format!("Use one of: {known}."))
    })
}

/// Whether a stack picked with `--build-with` fits what's being rebuilt: a game engine for a
/// console program (its header says so, or the request says command-line), or a console stack
/// for a game, is refused with the stack that fits. In the lz4 run `--build-with rust` made a
/// command-line compressor a macroquad game ("Listing its maps, pictures, models and sounds").
pub fn stack_fits(stack: &stacks::Stack, target: &TargetRef, request: &str) -> Result<(), ToolError> {
    let words = format!(" {} ", request.to_lowercase().replace(['.', ',', '!', '?', ':'], " "));
    let console_words = [" command-line ", " command line ", " console ", " cli ", " terminal "].iter().any(|w| words.contains(w));
    let console_target = matches!(target, TargetRef::Local { path } if !path.is_dir() && kinds::runs::is_console(path));
    let game = [" game ", " games ", " game's "].iter().any(|w| words.contains(w));
    let fit = |want: &str| {
        stacks::catalogue()
            .iter()
            .filter(|s| if want == "console" { s.console } else { s.engine.is_none() && !s.site && !s.console })
            .map(|s| s.name.clone())
            .collect::<Vec<_>>()
            .join(", ")
    };
    if stack.engine.is_some() && (console_target || console_words) && !game {
        let why = if console_target { "the program is a console program" } else { "the request asks for a command-line program" };
        return Err(ToolError::invalid(format!("--build-with {} is a game engine, but {why}.", stack.engine.as_deref().unwrap_or(&stack.name)))
            .with_remediation(format!("Leave --build-with out (\"in Rust\" in the request picks Rust), or name a console stack: {}.", fit("console"))));
    }
    if stack.console && game && !console_words {
        return Err(ToolError::invalid(format!("--build-with {} builds a console program, but the request is for a game.", stack.name))
            .with_remediation("Leave --build-with out, or name a game engine (unity, unreal, godot, rust)."));
    }
    Ok(())
}

/// The stack a project starts with. One edited in place keeps what its files are built with,
/// unless its request names another; any other goes by its request and target.
pub(super) fn first_stack(kinds: &KindRegistry, ws: &Workspace, deep: bool) -> Option<&'static str> {
    let m = &ws.manifest;
    let own = m.app_in_root && kinds.named(&m.request, &m.target).is_none();
    let found = own.then(|| stacks::found_in(&ws.app_dir())).flatten();
    found.map(|s| s.name.as_str()).or_else(|| kinds.choose(&m.request, &m.target, deep).map(|(_, stack)| stack))
}

/// A new project for `request` about `target` (a web address, an absolute path, or `-` for none),
/// at `place`, with the stack the person
/// picked (`build_with`), the asset budget from settings, and `generate_assets`: the person lets the
/// builder generate pictures and 3D models.
pub fn new_project(
    settings: &Settings,
    target: &str,
    request: &str,
    place: Place,
    build_with: Option<&str>,
    generate_assets: bool,
    builder: Option<&str>,
) -> Result<Workspace, ToolError> {
    let stack = build_with.map(self::build_with).transpose()?;
    let target_ref = if target.trim() == "-" { TargetRef::None } else { TargetRef::parse(target) };
    if target_ref == TargetRef::None && target.trim() != "-" {
        return Err(ToolError::invalid(format!("{target:?} is neither a web address nor an existing absolute path"))
            .with_remediation("Pass https://… for a website, a full path for a program, or - for none."));
    }
    // Before any folder is made: a refused stack leaves nothing behind.
    if let Some(s) = stack {
        stack_fits(s, &target_ref, request)?;
    }
    let name = suggest_name(request, &target_ref);
    let mut ws = match place {
        Place::Projects => Workspace::create(&settings.projects_dir(), &name, request, target_ref)?,
        Place::In(dir) => Workspace::create(dir, &name, request, target_ref)?,
        Place::At(folder, existing) => {
            if folder.join(craft_anything_engine::workspace::MANIFEST).is_file() {
                Workspace::open(folder)?
            } else {
                Workspace::create_at(folder, &name, request, target_ref, existing)?
            }
        }
    };
    if let Some(s) = stack {
        ws.manifest.stack = s.name.clone();
    }
    let budget = settings.assets.budget();
    ws.set_person(|m| {
        m.asset_budget_usd = budget;
        m.generate_assets = generate_assets;
        m.builder = builder.map(str::to_string);
    })?;
    Ok(ws)
}
