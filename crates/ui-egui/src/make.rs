//! Simple mode's front door, for people new to computers: two numbered questions in plain words
//! ("What do you want to recreate?", "Say what you want"), big targets and one big Start button. Below it,
//! the projects made so far.

use crate::i18n::{tr, trf};
use crate::state::{MakeDraft, Screen};
use crate::theme::{self, Tokens};
use crate::{CraftApp, Pick, icons, widgets};
use craft_anything_engine::Mode;
use craft_anything_engine::tools::web_common;
use craft_anything_engine::workspace::{self, ExistingFiles, FolderState, Status, TargetRef};
use egui::{RichText, Sense, Ui, Vec2};

const SUGGESTIONS_WEB: &[&str] = &["Recreate this website", "Recreate it with darker colours"];
const SUGGESTIONS_APP: &[&str] = &["Make my own version of this app", "Recreate just its main feature"];
const SUGGESTIONS_GAME: &[&str] = &["Make a game that plays like this", "Make a simpler version of this game"];
const SUGGESTIONS_NONE: &[&str] = &["A website for my bakery", "A simple snake game"];
const SUGGESTIONS_OS: &[&str] = &["Rebuild this operating system", "Rebuild just its kernel"];
const SUGGESTIONS_MATCH: &[&str] = &["Rebuild it so it compiles to the same instructions", "Rebuild it in C so it compiles to the same instructions"];

/// The first http(s) address in some text.
pub fn find_url(text: &str) -> Option<String> {
    text.split_whitespace()
        .map(|w| w.trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')' | '<' | '>' | ',' | '.' | ';')))
        .find(|w| w.starts_with("http://") || w.starts_with("https://"))
        .map(str::to_string)
}

/// Why a typed web address can't be used, or `None` when it's fine (or empty).
pub fn url_problem(typed: &str) -> Option<&'static str> {
    let t = typed.trim();
    if t.is_empty() {
        return None;
    }
    let url = normalize_url(t);
    let host = url.split("://").nth(1).unwrap_or_default().split(['/', '?', '#']).next().unwrap_or_default();
    let host = host.rsplit('@').next().unwrap_or_default().split(':').next().unwrap_or_default();
    let ok = (url.starts_with("http://") || url.starts_with("https://"))
        && !t.chars().any(char::is_whitespace)
        && (host == "localhost" || (host.contains('.') && !host.starts_with('.') && !host.ends_with('.')));
    (!ok).then_some("Enter a full web address, like example.com or https://example.com/page.")
}

/// "example.com" → "https://example.com"; anything with a scheme is kept.
pub fn normalize_url(s: &str) -> String {
    let t = s.trim();
    if t.is_empty() || t.contains("://") { t.to_string() } else { format!("https://{t}") }
}

/// The target the draft will use: the picked one, the typed address, or an address in the request.
/// "Work on my project" has none: an address in its request is a link to add, not an original.
pub fn resolve_target(d: &MakeDraft) -> TargetRef {
    if d.mine {
        return TargetRef::None;
    }
    if d.target != TargetRef::None {
        return d.target.clone();
    }
    if !d.url.trim().is_empty() {
        return TargetRef::parse(&normalize_url(&d.url));
    }
    find_url(&d.request).map(|url| TargetRef::Website { url }).unwrap_or(TargetRef::None)
}

/// A game is being copied or made, so it's built with a game engine ("Build with").
/// Never a matching rebuild: it's built with the original's own compiler, not an engine.
pub fn is_game(kinds: &craft_anything_ai::rebuild::KindRegistry, d: &MakeDraft) -> bool {
    use craft_anything_ai::rebuild::GameKind;
    if d.matching && matches!(d.target, TargetRef::Local { .. }) {
        return false;
    }
    if let Some(stack) = own_stack(kinds, d) {
        return craft_anything_engines::game::Builder::from_stack(stack).is_some();
    }
    d.found.is_some()
        || (d.game && matches!(d.target, TargetRef::Local { .. }))
        || kinds.choose(&d.request, &resolve_target(d), false).is_some_and(|(k, _)| k.id() == GameKind::ID)
}

/// What the person's own files are built with, when they're the app and the request names no
/// other stack (the run decides the same way: `project::first_stack`).
pub fn own_stack<'a>(kinds: &craft_anything_ai::rebuild::KindRegistry, d: &'a MakeDraft) -> Option<&'a str> {
    let own = d.existing == Some(ExistingFiles::Edit) && kinds.named(&d.request, &resolve_target(d)).is_none();
    d.folder_stack.as_deref().filter(|_| own)
}

/// The front door: make your own version of something, work on a project you already have, or
/// just look inside something.
pub fn hero(app: &mut CraftApp, ui: &mut Ui, w: f32) {
    let t = Tokens::get(ui.ctx());
    let door = if app.state.make.look { 2 } else { usize::from(app.state.make.mine) };
    // The ways in, with Simple / Advanced at the row's end (it adds no height above Start), or
    // on a line of its own when the window is too narrow for both.
    let (picked, fits) = ui
        .horizontal(|ui| {
            let picked = widgets::segmented(ui, &["Make my own version", "Work on my project", "Just look inside"], door, theme::ControlSize::Large);
            let fits = ui.available_width() >= mode_choice_width(ui);
            if fits {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| mode_choice(app, ui));
            }
            (picked, fits)
        })
        .inner;
    if !fits {
        ui.add_space(theme::space::SM);
        ui.horizontal(|ui| ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| mode_choice(app, ui)));
    }
    let d = &mut app.state.make;
    if let Some(i) = picked {
        let left = d.mine && i != 1;
        (d.mine, d.look) = (i == 1, i == 2);
        if d.mine {
            // The person's own project: there's nothing to recreate.
            (d.target, d.editing_url, d.found, d.builder, d.game) = (TargetRef::None, false, None, None, false);
            d.url.clear();
        }
        if left && d.existing == Some(ExistingFiles::Edit) {
            // A version made on Make never edits the project picked here.
            (d.folder, d.folder_files, d.existing) = (None, None, None);
        }
    }
    ui.add_space(theme::space::LG);
    if app.state.make.look {
        look(app, ui, w);
        return;
    }
    if app.state.make.mine {
        mine(app, ui, w);
        return;
    }
    ui.label(theme::heading(tr("What do you want to make?"), theme::TITLE));
    ui.add_space(theme::space::SM);
    ui.label(RichText::new(tr("Choose what to recreate, say what you want, then press Start.")).size(theme::LEAD).color(t.text_dim));
    ui.add_space(theme::space::LG);
    widgets::card(&t).inner_margin(theme::pad::ROOMY).show(ui, |ui| {
        ui.set_width(w - 50.0);
        step_title(ui, 1, "What do you want to recreate?");
        ui.add_space(theme::space::MD);
        choose_target(app, ui);
        // How closely the original may be looked at: in view from the start, chosen once there is one.
        ui.add_space(theme::space::LG);
        reach_choice(app, ui);
        ui.add_space(theme::space::LG);
        step_title(ui, 2, "Say what you want");
        ui.add_space(theme::space::MD);
        // The example matches the tile picked above (a "recreate this website" hint under
        // "Nothing — start fresh" contradicts the choice).
        let d = &app.state.make;
        let hint = match &d.target {
            TargetRef::Local { .. } if d.os => "For example: the same system, written in Rust",
            TargetRef::Local { .. } if d.matching => "For example: rebuild it in C so it compiles to the same instructions",
            TargetRef::Local { .. } if d.game => "For example: the same game, with a high-score table",
            TargetRef::Local { .. } => "For example: the same app, but simpler",
            TargetRef::Website { .. } => "For example: recreate this website",
            TargetRef::None if d.editing_url || !d.url.is_empty() => "For example: recreate this website",
            TargetRef::None => "For example: a website for my bakery",
        };
        // Websites are photographed for the builder; anything else looks right from pictures.
        let website = matches!(resolve_target(d), TargetRef::Website { .. }) || d.editing_url;
        let submit = request_box(app, ui, hint, (!website).then_some("Add pictures of the original (optional: screenshots help it look right)"));
        if app.state.make.request.trim().is_empty() {
            ui.add_space(theme::space::SM);
            suggestions(app, ui);
        }
        engine_choices(app, ui);
        ui.add_space(theme::space::LG);
        ui.horizontal(|ui| {
            crate::builders::built_by(app, ui);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let ready = !app.state.make.request.trim().is_empty()
                    && url_problem(&app.state.make.url).is_none()
                    && app.creating.is_none()
                    && app.signing_in.is_none();
                let start =
                    ui.add(widgets::Button::new(widgets::ButtonKind::Primary, "Start").icon(Some("sparkles")).size(theme::ControlSize::Hero).enabled(ready));
                let wait = if app.signing_in.is_some() { "Finish signing in to the site first." } else { "Say what you want first." };
                let start = if ready { start } else { start.on_disabled_hover_text(tr(wait)) };
                if (start.clicked() || submit) && ready {
                    app.start_make();
                }
            });
        });
        // Where it's saved: secondary to Start, so under it.
        ui.add_space(theme::space::SM);
        crate::folders::make_line(app, ui);
        // The person's own check, under Start too, so Start stays where it is.
        ui.add_space(theme::space::SM);
        check_line(app, ui);
    });
}

/// "Add a check of your own…", and once it's opened, the command every build must pass and how
/// long it may run (the project panel's Project check, set before the project starts).
fn check_line(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    // A matching rebuild's own check is in addition to the instruction match, which always runs.
    let matching = app.state.make.matching && matches!(app.state.make.target, TargetRef::Local { .. });
    let Some((command, minutes)) = app.state.make.check.as_mut() else {
        ui.horizontal(|ui| {
            ui.add_space(theme::space::XL);
            let add = if matching { "Add a check in addition to the instruction match…" } else { "Add a check of your own…" };
            if widgets::link(ui, add).clicked() {
                app.state.make.check = Some((String::new(), craft_anything_engine::workspace::CHECK_MINUTES));
            }
        });
        return;
    };
    let (caption, about) = check_words(matching);
    widgets::caption(ui, caption);
    ui.label(RichText::new(tr(about)).size(theme::SMALL).color(t.text_faint));
    ui.add_space(theme::space::XS);
    let field = ui.add(
        egui::TextEdit::singleline(command)
            .hint_text(tr("For example: python scratch/check.py"))
            .desired_width(f32::INFINITY)
            .font(theme::mono(theme::CODE))
            .frame(widgets::text_field_frame(&t)),
    );
    widgets::named(field, "Check command");
    let mut remove = false;
    ui.horizontal(|ui| {
        ui.label(RichText::new(tr("Up to")).size(theme::SMALL).color(t.text_dim));
        ui.add(egui::DragValue::new(minutes).range(1..=1440).suffix(" min"));
        remove = widgets::link(ui, "Remove").clicked();
    });
    if remove {
        app.state.make.check = None;
    }
}

/// The person's own check's name and what it does: in an instruction-matching rebuild it's in
/// addition to the instruction match, which every round checks first whatever it says; it runs
/// once the match reaches its goal.
pub fn check_words(matching: bool) -> (&'static str, &'static str) {
    if matching {
        (
            "Additional check",
            "Optional. A command run in the project's folder once the instruction match reaches its goal, after the match in each round from then on; it passes when it exits 0. The instruction match is always checked, and the build succeeds only when both pass.",
        )
    } else {
        ("Project check", "A command every build must pass, run in the project's folder. It passes when it exits 0.")
    }
}

/// "Work on my project": the folder of a project the person already has, whose files the builder
/// edits in place, and what to change. There's no original to pick, so no Clean room / Deep choice.
fn mine(app: &mut CraftApp, ui: &mut Ui, w: f32) {
    let t = Tokens::get(ui.ctx());
    ui.label(theme::heading(tr("Work on a project you already have"), theme::TITLE));
    ui.add_space(theme::space::SM);
    ui.label(RichText::new(tr("Pick its folder, say what you want, then press Start.")).size(theme::LEAD).color(t.text_dim));
    ui.add_space(theme::space::LG);
    widgets::card(&t).inner_margin(theme::pad::ROOMY).show(ui, |ui| {
        ui.set_width(w - 50.0);
        step_title(ui, 1, "Where is your project?");
        ui.add_space(theme::space::MD);
        // A folder picked on Make for another use isn't this project's.
        let d = &app.state.make;
        let folder = d.folder.clone().filter(|_| d.existing == Some(ExistingFiles::Edit));
        match &folder {
            None => {
                let size = Vec2::new(ui.available_width(), 60.0);
                if widgets::choice_tile(ui, size, "folder", "Choose your project's folder…", "", false).clicked() {
                    app.pick(Pick::OwnProject);
                }
            }
            Some(f) => {
                let place = f.display().to_string();
                ui.horizontal(|ui| {
                    icons::show(ui, "folder", theme::icon::MD, t.icon);
                    ui.add(egui::Label::new(RichText::new(&place).font(theme::semibold(theme::BODY))).truncate()).on_hover_text(&place);
                });
                ui.horizontal_wrapped(|ui| {
                    ui.add_space(theme::space::XL);
                    ui.label(RichText::new(tr("your files there are the app, edited in place")).size(theme::SMALL).color(t.text_dim));
                    ui.label(RichText::new("·").size(theme::SMALL).color(t.text_faint));
                    if widgets::link(ui, "Pick another folder…").clicked() {
                        app.pick(Pick::OwnProject);
                    }
                });
            }
        }
        ui.add_space(theme::space::LG);
        step_title(ui, 2, "Say what you want");
        ui.add_space(theme::space::MD);
        let submit = request_box(app, ui, "For example: add a dark mode", Some("Attach pictures (or drop or paste them here)"));
        engine_choices(app, ui);
        ui.add_space(theme::space::LG);
        ui.horizontal(|ui| {
            crate::builders::built_by(app, ui);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let said = !app.state.make.request.trim().is_empty();
                let ready = folder.is_some() && said && app.creating.is_none();
                let start =
                    ui.add(widgets::Button::new(widgets::ButtonKind::Primary, "Start").icon(Some("sparkles")).size(theme::ControlSize::Hero).enabled(ready));
                let start = if ready {
                    start
                } else {
                    start.on_disabled_hover_text(tr(if folder.is_none() { "Pick your project's folder first." } else { "Say what you want first." }))
                };
                if (start.clicked() || submit) && ready {
                    app.start_make();
                }
            });
        });
    });
}

/// "Say what you want": the request, and the pictures that go with it (`attach` names the
/// paperclip; `None` takes none). True when it was sent from the keyboard.
fn request_box(app: &mut CraftApp, ui: &mut Ui, hint: &str, attach: Option<&str>) -> bool {
    let previews = app.previews(ui.ctx(), &app.state.make.pictures.clone());
    let out = crate::prompt_box::show(
        ui,
        &mut app.state.make.request,
        &app.state.make.pictures,
        crate::prompt_box::PromptBox {
            name: "Say what you want",
            hint: tr(hint),
            rows: (3, 10),
            share: crate::prompt_box::SHARE,
            attach,
            previews: &previews,
            stop_button: None,
            stopping: false,
            send: false,
            recall: false,
            history: None,
            font_size: theme::LEAD,
        },
    );
    if let Some(i) = out.remove {
        app.state.make.pictures.remove(i);
    }
    if out.attach {
        app.pick(Pick::Pictures);
    }
    if out.paste {
        app.paste_pictures(false);
    }
    out.send
}

/// For a game: the engine it's built with, and whether the builder may generate its assets.
fn engine_choices(app: &mut CraftApp, ui: &mut Ui) {
    if is_game(&app.kinds, &app.state.make) {
        ui.add_space(theme::space::LG);
        crate::engine_ui::build_with(app, ui);
        ui.add_space(theme::space::LG);
        let on = app.state.make.generate_assets;
        crate::engine_ui::assets_toggle(app, ui, on);
    }
}

/// "Just look inside": what to look at, each opening straight away. Nothing is built or run.
fn look(app: &mut CraftApp, ui: &mut Ui, w: f32) {
    let t = Tokens::get(ui.ctx());
    ui.label(theme::heading(tr("What do you want to look inside?"), theme::TITLE));
    ui.add_space(theme::space::SM);
    ui.label(RichText::new(tr("We only read it; nothing runs. Every answer shows how sure we are.")).size(theme::LEAD).color(t.text_dim));
    ui.add_space(theme::space::LG);
    widgets::card(&t).inner_margin(theme::pad::ROOMY).show(ui, |ui| {
        ui.set_width(w - 50.0);
        // Each of these reads the original, which Clean room never does.
        if !app.settings.deep_mode {
            crate::engine_ui::deep_needed(app, ui);
            return;
        }
        let size = Vec2::new(ui.available_width(), 72.0);
        ui.spacing_mut().item_spacing.y = theme::space::SM;
        if widgets::choice_tile(ui, size, "app-window", "An app or a file", "See how a program works: what it does, what it talks to, what's inside.", false)
            .clicked()
        {
            app.pick(Pick::OpenFile);
        }
        if widgets::choice_tile(ui, size, "globe", "A website", "See how a page is built: its layout, styles, scripts and the requests it makes.", false)
            .clicked()
        {
            app.state.modal = Some(crate::state::Modal::Website);
        }
        if widgets::choice_tile(ui, size, "package", "A game's files", "See what a game packs, and save its pictures as PNG files.", false).clicked() {
            app.state.screen = crate::state::Screen::GameFiles;
        }
    });
}

/// "Matching rebuild" picked `folder`, the project's own: the program to match is found in it
/// (its source/, or loose at the top for the builder to sort in), and the project is made in the
/// folder itself, laid out as every project is. A folder that's already a project carries on
/// there. Matching reads the original's code and checks it, so Deep and High accuracy go on.
pub fn match_folder_picked(app: &mut CraftApp, folder: std::path::PathBuf) {
    let programs = workspace::programs_in(&folder);
    let Some(program) = programs.first().cloned() else {
        let place = folder.display().to_string();
        return app.toast(
            trf("No program was found in {folder}. Put the program to rebuild in its source folder, then pick the folder again.", &[("folder", &place)]),
            true,
        );
    };
    let (files, existing) = match workspace::folder_state(&folder) {
        Ok(FolderState::HasFiles { names, count }) => {
            let clash = workspace::clashes(&folder, ExistingFiles::StartFrom);
            if !clash.is_empty() {
                let names = clash.join(", ");
                return app.toast(
                    trf(
                        "That folder already has {names}, where Craft Anything keeps its own files. Pick another folder, or move those out first.",
                        &[("names", &names)],
                    ),
                    true,
                );
            }
            (Some((names, count)), Some(ExistingFiles::StartFrom))
        }
        Ok(FolderState::Project | FolderState::Empty) => (None, None),
        Err(e) => return app.toast(e.for_people(), true),
    };
    // A folder that's already a matching project shows the goal it's held to, and whether small
    // model mode is on for it.
    let was = workspace::Workspace::open(&folder).ok().map(|w| w.manifest);
    let held = was.as_ref().and_then(|w| w.matching).map(|g| g.goal);
    let m = &mut app.state.make;
    m.target = TargetRef::Local { path: program };
    m.match_goal = held;
    m.match_small_model = was.as_ref().is_some_and(|w| w.match_small_model.is_some());
    m.match_small_setup = was.and_then(|w| w.match_small_model).unwrap_or_default();
    (m.matching, m.match_programs) = (true, programs);
    (m.game, m.os, m.os_here, m.editing_url, m.builder, m.found) = (false, false, false, false, None, None);
    m.url.clear();
    (m.folder, m.folder_files, m.folder_stack, m.existing) = (Some(folder), files, None, existing);
    if m.request.trim().is_empty() {
        m.request = tr(SUGGESTIONS_MATCH[0]);
    }
    app.set_accurate(true);
}

/// What an instruction-matching rebuild is held to: the share of the original's instructions its
/// build compiles to, in percent, checked in every round whatever other check is added. True in
/// the response's `changed` when the person changed it.
pub fn match_goal_field(ui: &mut Ui, goal: &mut f64) -> egui::Response {
    let t = Tokens::get(ui.ctx());
    let field = ui
        .horizontal(|ui| {
            ui.label(RichText::new(tr("Instruction match goal")).size(theme::BODY).color(t.text));
            let field = ui.add(egui::DragValue::new(goal).range(0.0..=100.0).speed(0.1).max_decimals(1).suffix("%"));
            widgets::named(field, "Instruction match goal")
        })
        .inner;
    ui.label(
        RichText::new(tr(
            "The share of the original's instructions the rebuild must compile to. It's checked in every round, and the build succeeds only once it's reached.",
        ))
        .size(theme::SMALL)
        .color(t.text_faint),
    );
    field
}

/// Small model mode for an instruction-matching rebuild (project_match_set's `small_model`), with
/// what it does said under it. The response's `changed` is true when the person switched it.
pub fn small_model_toggle(ui: &mut Ui, on: &mut bool) -> egui::Response {
    let t = Tokens::get(ui.ctx());
    let toggle = widgets::toggle(ui, on, "Small model mode");
    ui.label(
        RichText::new(tr(
            "For a small local model: it gets one function at a time to translate to C, and that's all it does. Craft Anything prepares the split itself, and the later steps (grouping functions into files, the build system and other whole-program work) are skipped. Takes effect when the build next starts.",
        ))
        .size(theme::SMALL)
        .color(t.text_faint),
    );
    toggle
}

/// One choice from a list in a dropdown with its visible label first: `None` is `unset`. True
/// when the person picked another.
fn small_model_pick(ui: &mut Ui, id: &str, label: &str, unset: &str, options: &[String], value: &mut Option<String>) -> bool {
    let t = Tokens::get(ui.ctx());
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.label(RichText::new(tr(label)).size(theme::BODY).color(t.text));
        let shown = value.clone().unwrap_or_else(|| tr(unset));
        let r = widgets::dropdown(id).selected_text(shown).show_ui(ui, |ui| {
            if widgets::menu_item(ui, value.is_none(), tr(unset)).clicked() && value.is_some() {
                *value = None;
                changed = true;
            }
            for o in options {
                if widgets::menu_item(ui, value.as_deref() == Some(o.as_str()), o).clicked() && value.as_deref() != Some(o.as_str()) {
                    *value = Some(o.clone());
                    changed = true;
                }
            }
        });
        widgets::named(r.response, label);
    });
    changed
}

/// Small model mode's model, thinking level and swarm (project_match_set's `small_model_model`,
/// `small_model_effort`, `swarm`, `swarm_workers`, `swarm_model` and `swarm_effort`), shown under
/// its switch while it's on. `backends`: the names in Settings → AI. True when the person changed one.
pub fn small_model_options(ui: &mut Ui, mode: &mut craft_anything_engine::workspace::SmallModelMode, backends: &[String]) -> bool {
    let t = Tokens::get(ui.ctx());
    let levels: Vec<String> = craft_anything_ai::Effort::CLI_ALL.iter().map(|e| e.as_str().to_string()).collect();
    let mut changed = small_model_pick(ui, "small-model-model", "Model", "The builder's", backends, &mut mode.model);
    changed |= small_model_pick(ui, "small-model-effort", "Thinking", "The backend's own", &levels, &mut mode.effort);
    let mut swarm = mode.swarm.is_some();
    if widgets::toggle(ui, &mut swarm, "Swarm mode").changed() {
        mode.swarm = swarm.then_some(craft_anything_engine::workspace::SwarmMode::of(2));
        changed = true;
    }
    ui.label(
        RichText::new(tr(
            "Workers translate functions at the same time as the model above, each on its own copy of the split. The model above then merges their answers into the build in the program's order and any that don't hold up there are done again in the next round.",
        ))
        .size(theme::SMALL)
        .color(t.text_faint),
    );
    if let Some(s) = &mut mode.swarm {
        let counts: Vec<String> = (1..=craft_anything_engine::workspace::MAX_SWARM_WORKERS).map(|n| n.to_string()).collect();
        let mut workers = Some(s.workers.to_string());
        if small_model_pick(ui, "swarm-workers", "Workers", "2", &counts, &mut workers) {
            s.workers = workers.and_then(|w| w.parse().ok()).unwrap_or(2);
            changed = true;
        }
        changed |= small_model_pick(ui, "swarm-model", "Workers' model", "The same model", backends, &mut s.model);
        changed |= small_model_pick(ui, "swarm-effort", "Workers' thinking", "The backend's own", &levels, &mut s.effort);
        // One more on another model; any others set through the tool stay.
        let mut also = s.also.first().cloned();
        if small_model_pick(ui, "swarm-also", "Another worker's model", "None", backends, &mut also) {
            s.also.splice(..s.also.len().min(1), also);
            changed = true;
        }
        ui.horizontal(|ui| {
            ui.label(RichText::new(tr("Permuter passes")).size(theme::BODY).color(t.text));
            let mut passes = s.passes();
            let field = ui.add(egui::DragValue::new(&mut passes).range(0..=craft_anything_engine::workspace::MAX_PERMUTER_PASSES).speed(10));
            if field.changed() {
                s.permuter_passes = Some(passes);
                changed = true;
            }
            widgets::named(field, "Permuter passes");
        });
        ui.label(
            RichText::new(tr(
                "When a function's first session doesn't match, the permuter rewrites its best C mechanically up to this many times (statement order, control flow, values kept in locals, copies, casts, types and others), compiling each and keeping what matches more. Then a second session starts from the best so far, told what the permuter tried and every difference from the original, and the permuter runs once more if it got further. 0 skips the permuter.",
            ))
            .size(theme::SMALL)
            .color(t.text_faint),
        );
        changed |= small_model_pick(ui, "swarm-second-model", "Second session's model", "The lane's own", backends, &mut s.second_model);
        changed |= small_model_pick(ui, "swarm-second-effort", "Second session's thinking", "The lane's", &levels, &mut s.second_effort);
    }
    changed
}

/// project_match_set's parameters for small model mode's choices in `mode`.
pub fn small_model_params(mode: &craft_anything_engine::workspace::SmallModelMode) -> serde_json::Value {
    let or_empty = |v: &Option<String>| v.clone().unwrap_or_default();
    let mut p = serde_json::json!({
        "small_model": true,
        "small_model_model": or_empty(&mode.model),
        "small_model_effort": or_empty(&mode.effort),
        "swarm": mode.swarm.is_some(),
    });
    if let Some(s) = &mode.swarm {
        p["swarm_workers"] = s.workers.into();
        p["swarm_model"] = or_empty(&s.model).into();
        p["swarm_effort"] = or_empty(&s.effort).into();
        p["swarm_also"] = s.also.clone().into();
        p["permuter_passes"] = s.passes().into();
        p["second_session_model"] = or_empty(&s.second_model).into();
        p["second_session_effort"] = or_empty(&s.second_effort).into();
    }
    p
}

/// Another kind of start than "Matching rebuild": its folder was the project's, so it goes too.
pub fn leave_matching(m: &mut MakeDraft) {
    if std::mem::take(&mut m.matching) {
        (m.folder, m.folder_files, m.folder_stack, m.existing) = (None, None, None, None);
        m.match_programs.clear();
        m.match_goal = None;
        m.match_small_model = false;
        m.match_small_setup = Default::default();
    }
}

/// "1  What do you want to recreate?" — a numbered circle and a plain question.
fn step_title(ui: &mut Ui, n: u32, text: &str) {
    let t = Tokens::get(ui.ctx());
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::hover());
        ui.painter().rect(r, r.width() / 2.0, t.raised, egui::Stroke::new(1.0, t.card_border), egui::StrokeKind::Inside);
        let g = widgets::label_galley(ui, &n.to_string(), theme::SMALL, t.text);
        ui.painter().galley_with_override_text_color(r.center() - g.size() / 2.0, g, t.text);
        ui.add_space(theme::space::XS);
        ui.label(theme::heading(tr(text), theme::SECTION));
    });
}

fn choose_target(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    let d = &app.state.make;
    let local = matches!(d.target, TargetRef::Local { .. }).then_some(d.game);
    let os = local.is_some() && d.os;
    let matching = local.is_some() && d.matching;
    let website = local.is_none() && (d.editing_url || !d.url.is_empty());
    let scratch = local.is_none() && !website;
    // One row of six wherever there's room, so Start stays in view, close together to keep room
    // for their words.
    let gap = theme::space::SM;
    let cols = if ui.available_width() > 700.0 {
        6
    } else if ui.available_width() > 480.0 {
        3
    } else {
        2
    };
    let tile_w = ((ui.available_width() - gap * (cols as f32 - 1.0)) / cols as f32).floor();
    let size = Vec2::new(tile_w, 60.0);
    let mut pick = None;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::splat(gap);
        for (i, (icon, label, on)) in [
            ("globe", "A website", website),
            ("app-window", "An app", local == Some(false) && !os && !matching),
            ("puzzle", "A game", local == Some(true)),
            ("hard-drive", "An OS", os),
            ("binary", "Matching rebuild", matching),
            ("sparkles", "Nothing — start fresh", scratch),
        ]
        .into_iter()
        .enumerate()
        {
            if widgets::choice_tile(ui, size, icon, label, "", on).clicked() {
                pick = Some(i);
            }
        }
    });
    let m = &mut app.state.make;
    if matches!(pick, Some(0) | Some(5)) {
        // A different kind of start: forget the last game's engine and the engine picked for it.
        m.found = None;
        m.builder = None;
        (m.os, m.os_here) = (false, false);
        leave_matching(m);
    }
    match pick {
        Some(0) => {
            m.target = TargetRef::None;
            m.editing_url = true;
        }
        Some(1) => app.pick(Pick::TargetFile),
        Some(2) => app.pick(Pick::TargetFolder),
        Some(3) => app.pick(Pick::OsFolder),
        // The project's folder, its program found in it (`match_folder_picked`).
        Some(4) => app.pick(Pick::MatchFolder),
        Some(_) => {
            m.target = TargetRef::None;
            m.url.clear();
            m.editing_url = false;
        }
        None => {}
    }
    let backend_names: Vec<String> = app.backends.iter().map(|b| b.name.clone()).collect();
    let m = &mut app.state.make;
    // Recomputed so the address field shows on the very frame "A website" is clicked.
    let website = !matches!(m.target, TargetRef::Local { .. }) && (m.editing_url || !m.url.is_empty());
    if let TargetRef::Local { path } = m.target.clone() {
        ui.add_space(theme::space::LG);
        ui.horizontal(|ui| {
            ui.label(RichText::new(tr("You chose:")).size(theme::BODY).color(t.text_dim));
            // A long name (an APK from a mirror) is cut short, whole on hover, so the row never widens the page.
            let name = m.target.label();
            ui.add(egui::Label::new(RichText::new(name.clone()).font(theme::semibold(theme::BODY))).truncate()).on_hover_text(name);
            ui.add(egui::Label::new(RichText::new(crate::short_path(&path)).color(t.text_faint).size(theme::SMALL)).truncate());
        });
        if m.matching && m.match_programs.len() > 1 {
            // More than one program in the folder: the likeliest is picked, and any other can be.
            ui.horizontal(|ui| {
                ui.label(RichText::new(tr("Program to match:")).size(theme::SMALL).color(t.text_dim));
                let name = |p: &std::path::Path| p.file_name().map_or_else(|| p.display().to_string(), |n| n.to_string_lossy().into_owned());
                let mut chosen = path.clone();
                let combo = egui::ComboBox::from_id_salt("match-program").selected_text(name(&chosen)).show_ui(ui, |ui| {
                    for p in &m.match_programs {
                        ui.selectable_value(&mut chosen, p.clone(), name(p)).on_hover_text(p.display().to_string());
                    }
                });
                widgets::named(combo.response, "Program to match");
                if chosen != path {
                    m.target = TargetRef::Local { path: chosen };
                }
            });
        }
        if m.matching {
            ui.label(
                RichText::new(tr("It's rebuilt with Deep and High accuracy on, using the original's own compiler and flags."))
                    .size(theme::SMALL)
                    .color(t.text_dim),
            );
            ui.add_space(theme::space::XS);
            let mut goal = m.match_goal.unwrap_or_else(|| app.settings.match_goal());
            if match_goal_field(ui, &mut goal).changed() {
                m.match_goal = Some(goal);
            }
            ui.add_space(theme::space::XS);
            small_model_toggle(ui, &mut m.match_small_model);
            if m.match_small_model {
                small_model_options(ui, &mut m.match_small_setup, &backend_names);
            }
        }
        if m.os {
            // What the project will hold (workspace::Layout::Os); a folder already laid out so is used as it is.
            ui.label(
                RichText::new(tr("Its project is laid out in rebuild, bin, scratch, source, supporting and tools; folders it already has are kept."))
                    .size(theme::SMALL)
                    .color(t.text_dim),
            );
        }
    } else if website {
        ui.add_space(theme::space::LG);
        ui.label(RichText::new(tr("Type the website's address:")).size(theme::BODY).color(t.text_dim));
        ui.add_space(theme::space::SM);
        let r = ui.add(
            egui::TextEdit::singleline(&mut m.url)
                .hint_text("example.com")
                .desired_width(520.0)
                .font(egui::FontId::proportional(theme::LEAD))
                .frame(widgets::text_field_frame(&t).inner_margin(theme::pad::ROW)),
        );
        if pick == Some(0) {
            r.request_focus();
        }
        // Say what's wrong right under the field, once something has been typed.
        if let Some(problem) = url_problem(&m.url) {
            ui.add_space(theme::space::XS);
            ui.horizontal(|ui| {
                icons::show(ui, "triangle-alert", theme::icon::MD, t.danger);
                ui.label(RichText::new(tr(problem)).color(t.danger).size(theme::BODY));
            });
        }
    }
    let m = &app.state.make;
    // Nothing typed or picked: Start studies the address in the request (`resolve_target`), so
    // that one can be signed in to as well.
    let from_request = m.url.trim().is_empty() && m.target == TargetRef::None;
    let url = if from_request { find_url(&m.request) } else { website.then(|| normalize_url(&m.url)) };
    let url = url.filter(|u| url_problem(u).is_none());
    // A window already open stays in view (with its way out) whatever is picked meanwhile.
    if url.is_some() || app.signing_in.is_some() {
        sign_in(app, ui, url.as_deref(), from_request);
    }
}

/// A site that shows more to someone signed in: the person signs in to it in a browser window
/// of its own, and studies of the site then see what they see (`web_site_sign_in`). One saved
/// already is said, with a way to forget it (`web_site_sign_out`).
fn sign_in(app: &mut CraftApp, ui: &mut Ui, url: Option<&str>, from_request: bool) {
    let t = Tokens::get(ui.ctx());
    ui.add_space(theme::space::SM);
    ui.horizontal_wrapped(|ui| {
        icons::show(ui, "key-round", theme::icon::MD, t.icon);
        if let Some(job) = app.signing_in {
            ui.label(RichText::new(tr("Sign in in the browser window that opened, then close it.")).size(theme::SMALL).color(t.text_dim));
            if widgets::link(ui, "Stop waiting").clicked() {
                app.jobs.cancel(job);
            }
        } else if let Some(url) = url {
            // The address isn't in view up here: name the site it's for.
            if from_request {
                let (from, site) = (tr("From your request:"), site_name(&serde_json::json!({ "url": url })));
                ui.label(RichText::new(format!("{from} {site}")).size(theme::SMALL).color(t.text));
            }
            let saved = app.sign_in_saved(url);
            let question = tr(if saved { "A sign-in is saved for this site, and studies of it use it." } else { "Does the site show more once you're signed in?" });
            ui.label(RichText::new(question).size(theme::SMALL).color(t.text_dim));
            let hint = tr(if saved {
                "The window opens with the saved sign-in; what you leave when you close it replaces it. To use another account, sign out on the site there first."
            } else {
                "A browser window opens: sign in there yourself, then close it. Craft Anything never sees your password. The sign-in is kept on this computer and used when this site is studied."
            });
            let free = app.creating.is_none();
            let busy = tr("Wait until the new project is made.");
            let button = ui.add(widgets::Button::new(widgets::ButtonKind::Secondary, "Sign in to this site").enabled(free));
            let button = if free { button.on_hover_text(hint) } else { button.on_disabled_hover_text(busy.as_str()) };
            if button.clicked() && free {
                app.sign_in_to_site(url);
            }
            if saved {
                let forget = ui.add(widgets::Button::new(widgets::ButtonKind::Secondary, "Forget the saved sign-in").enabled(free));
                let forget = if free { forget.on_hover_text(tr("Studies of this site start signed out again.")) } else { forget.on_disabled_hover_text(busy.as_str()) };
                if forget.clicked() && free {
                    app.forget_site_sign_in(url);
                }
            }
        }
    });
}

/// What to tell the person once a sign-in window has closed, from `web_site_sign_in`'s result,
/// and whether it's a warning.
pub fn sign_in_words(result: &serde_json::Value) -> (String, bool) {
    let check = &result["check"];
    match result["ended"].as_str() {
        Some("timed_out") => (tr("The sign-in window was open too long, so it was closed. What it had saved is kept."), true),
        Some("cancelled") => (tr("Stopped waiting for the sign-in window. What it had saved is kept."), false),
        _ if check["sign_in_page"].as_bool() == Some(true) => {
            (tr("Your sign-in was saved, but the site still asks you to sign in. Sign in again and choose \"remember me\" if the site offers it."), true)
        }
        _ if check["done"].as_bool() != Some(true) => (tr("Your sign-in was saved, but opening the site again to check it didn't work."), true),
        // No password field after the window closed doesn't prove a sign-in (a public page, a
        // passwordless flow): say what happened, not what it may mean.
        _ => (tr("The sign-in window was closed. Studies of this site will use what it saved."), false),
    }
}

/// The site a `web_site_sign_in` call was for, as the person typed it (without `https://`), less
/// any credentials, query or fragment: it's shown in a toast.
pub fn site_name(params: &serde_json::Value) -> String {
    let url = web_common::sanitize_url(params["url"].as_str().unwrap_or_default());
    let url = url.split(['?', '#']).next().unwrap_or_default();
    let host = url.split_once("://").map_or(url, |(_, rest)| rest);
    host.strip_suffix('/').unwrap_or(host).to_string()
}

/// Why Clean room and High accuracy can't be changed for a matching rebuild.
const LOCKED: &str = "A matching rebuild always uses Deep and High accuracy.";

/// Clean room or Deep for what is recreated: the title bar's switch, as a plain choice.
fn look_inside(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    // A matching rebuild reads the original's code and proves each routine matches: Deep and
    // High accuracy stay on while it's picked, whatever else turned them off.
    let locked = app.state.make.matching && matches!(app.state.make.target, TargetRef::Local { .. });
    if locked && !(app.settings.deep_mode && app.settings.accurate_mode) {
        app.set_accurate(true);
    }
    // The app's one setting (the title bar's switch), not this project's: said where it's chosen.
    let mut accurate = None;
    ui.horizontal(|ui| {
        ui.label(RichText::new(tr("How closely may Craft Anything look at it?")).size(theme::BODY).color(t.text_dim));
        ui.label(RichText::new(tr("For everything you make, like the switch in the title bar.")).size(theme::SMALL).color(t.text_faint));
        // High accuracy is Deep and more, so it's offered once Deep is picked; on this line, so
        // the choice takes no more room above Start.
        if app.settings.deep_mode {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let mut on = app.settings.accurate_mode;
                let blurb = tr("Deep, and the build proves it matches the original: its names, interfaces and important routines.");
                let toggle = ui.add_enabled_ui(!locked, |ui| widgets::toggle(ui, &mut on, "High accuracy")).inner;
                let toggle = if locked { toggle.on_disabled_hover_text(tr(LOCKED)) } else { toggle.on_hover_text(blurb) };
                if toggle.changed() {
                    accurate = Some(on);
                }
            });
        }
    });
    if let Some(on) = accurate {
        app.set_accurate(on);
    }
    ui.add_space(theme::space::SM);
    let deep = app.settings.deep_mode;
    let gap = theme::space::MD;
    let size = Vec2::new(((ui.available_width() - gap) / 2.0).floor(), 72.0);
    let mut pick = None;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        for (on, icon, label, blurb) in [
            (false, "shield-check", "Clean room", "Nothing inside it is read; Craft Anything works from what you can see. Your version gets its own art."),
            (true, "microscope", "Deep", "Craft Anything reads its code and files with every tool it has. For your private use."),
        ] {
            let tile = ui.add_enabled_ui(on || !locked, |ui| widgets::choice_tile(ui, size, icon, label, blurb, deep == on)).inner;
            let tile = if locked { tile.on_disabled_hover_text(tr(LOCKED)) } else { tile };
            if tile.clicked() {
                pick = Some(on);
            }
        }
    });
    if locked {
        ui.add_space(theme::space::XS);
        ui.horizontal(|ui| {
            icons::show(ui, "lock", theme::icon::SM, t.text_faint);
            ui.label(RichText::new(tr(LOCKED)).size(theme::SMALL).color(t.text_dim));
        });
    }
    match pick {
        // Clean room here is a plain choice: High accuracy (which needs Deep) goes off with it.
        Some(false) => {
            app.set_accurate(false);
            app.set_deep(false);
        }
        Some(true) => app.set_deep(true),
        None => {}
    }
    // Ghidra reads programs, not websites.
    if !matches!(app.state.make.target, TargetRef::Local { .. }) {
        return;
    }
    if app.settings.deep_mode && !app.ghidra_missing() {
        ui.add_space(theme::space::SM);
        ui.horizontal_wrapped(|ui| {
            icons::show(ui, "cpu", theme::icon::MD, t.icon);
            let line = format!("{} {}", crate::engine_ui::ghidra_memory_words(app), tr("More makes a big program's first look faster."));
            ui.label(RichText::new(line).size(theme::SMALL).color(t.text_dim)).on_hover_text(crate::engine_ui::ghidra_memory_guide());
            if widgets::link(ui, "Change").clicked() {
                app.state.settings_open = true;
                app.state.settings_tab = crate::state::SettingsTab::Engines;
            }
        });
    }
    if app.settings.deep_mode && app.ghidra_missing() {
        ui.add_space(theme::space::SM);
        ui.horizontal(|ui| {
            icons::show(ui, "triangle-alert", theme::icon::MD, t.warning);
            ui.label(RichText::new(tr("Ghidra isn't on this computer yet, so the built-in decompiler stands in.")).size(theme::SMALL).color(t.text_dim));
            if app.ghidra.job.is_none() && widgets::secondary(ui, Some("download"), "Get Ghidra").clicked() {
                app.state.modal = Some(crate::state::Modal::Ghidra);
            }
        });
    }
}

fn suggestions(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    let list = match resolve_target(&app.state.make) {
        TargetRef::Website { .. } => SUGGESTIONS_WEB,
        TargetRef::Local { .. } if app.state.make.os => SUGGESTIONS_OS,
        TargetRef::Local { .. } if app.state.make.matching => SUGGESTIONS_MATCH,
        TargetRef::Local { .. } if app.state.make.game => SUGGESTIONS_GAME,
        TargetRef::Local { .. } => SUGGESTIONS_APP,
        TargetRef::None => SUGGESTIONS_NONE,
    };
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::splat(theme::space::SM);
        ui.label(RichText::new(tr("Ideas:")).size(theme::BODY).color(t.text_dim));
        for s in list.iter().take(2) {
            if widgets::suggestion(ui, s).clicked() {
                app.state.make.request = tr(s);
            }
        }
    });
}

/// The room [`mode_choice`] takes: the Simple / Advanced switch and its name, measured in the
/// language shown (a longer translation needs more), with the gaps beside each.
fn mode_choice_width(ui: &Ui) -> f32 {
    let t = Tokens::get(ui.ctx());
    let switch = widgets::segmented_width(ui, &["Simple", "Advanced"], theme::ControlSize::Medium);
    let name = widgets::label_galley(ui, &tr("Mode"), theme::SMALL, t.text_dim).size().x;
    switch + name + 2.0 * ui.spacing().item_spacing.x + theme::space::SM
}

/// Simple or Advanced, beside the ways in. Simple mode's title bar leaves the switch out, so
/// someone starting here would never see that Advanced exists. It's the app's one setting
/// (`set_mode`, as in Settings and the title bar). Advanced normally opens on the workbench; from
/// here it stays on this screen (Advanced shows it too), so the draft stays in view.
/// Drawn right to left: the switch, then its name.
fn mode_choice(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    let sel = usize::from(app.settings.mode == Mode::Experienced);
    if let Some(i) = widgets::segmented(ui, &["Simple", "Advanced"], sel, theme::ControlSize::Medium) {
        let screen = app.state.screen;
        app.set_mode(if i == 0 { Mode::Beginner } else { Mode::Experienced });
        if screen == Screen::Home {
            app.state.screen = Screen::Home;
        }
    }
    ui.label(RichText::new(tr("Mode")).size(theme::SMALL).color(t.text_dim))
        .on_hover_text(tr("Simple: say what you want and it's handled for you. Advanced: every tool, the evidence and the logs."));
}

/// Clean room or Deep, shown from the start so the choice is in view before anything is picked.
/// With no original yet there's nothing to look inside: the tiles are dimmed and say so.
fn reach_choice(app: &mut CraftApp, ui: &mut Ui) {
    let d = &app.state.make;
    let original = matches!(d.target, TargetRef::Local { .. }) || d.editing_url || !d.url.is_empty();
    ui.add_enabled_ui(original, |ui| look_inside(app, ui));
    if !original {
        let t = Tokens::get(ui.ctx());
        ui.add_space(theme::space::XS);
        ui.label(RichText::new(tr("This applies once you choose something to recreate above.")).size(theme::SMALL).color(t.text_faint));
    }
}

/// Time since `ms` in plain words.
pub fn ago(ms: u64) -> String {
    let now = craft_anything_engine::inbox::now_ms();
    let s = now.saturating_sub(ms) / 1000;
    match s {
        0..=59 => tr("just now"),
        60..=3599 => crate::i18n::trf("{n} min ago", &[("n", &(s / 60).to_string())]),
        3600..=86_399 => crate::i18n::trf("{n} h ago", &[("n", &(s / 3600).to_string())]),
        86_400..=172_799 => tr("yesterday"),
        _ => crate::i18n::trf("{n} days ago", &[("n", &(s / 86_400).to_string())]),
    }
}

/// A project's status as the app shows it: waiting its turn, interrupted (its run stopped
/// part-way: the app or the computer closed), or the one it saved. (label, text, fill).
pub fn status_shown(app: &CraftApp, ws: &craft_anything_engine::workspace::Workspace, t: &Tokens) -> (&'static str, egui::Color32, egui::Color32) {
    let s = ws.manifest.status;
    let (label, look) = if app.asking.contains(&ws.root) {
        ("Needs you", Status::NeedsYou)
    } else if app.runs.position(&ws.root).is_some() {
        ("Waiting", s)
    } else if crate::project::interrupted(app, ws) {
        ("Interrupted", Status::NeedsYou)
    } else {
        (s.label(), s)
    };
    let (fg, bg) = status_colors(t, look);
    (label, fg, bg)
}

pub fn status_colors(t: &Tokens, s: Status) -> (egui::Color32, egui::Color32) {
    match s {
        Status::Ready => (t.success, t.raised),
        Status::NeedsYou => (t.warning, t.raised),
        Status::Stopped | Status::New => (t.text_dim, t.raised),
        _ => (t.accent_ink, t.accent_soft),
    }
}

/// A project's icon: a game (built with a game engine), a website, an app, or something new.
pub fn project_icon(m: &craft_anything_engine::workspace::Manifest) -> &'static str {
    if craft_anything_engines::game::Builder::from_stack(&m.stack).is_some() {
        return "puzzle";
    }
    if !m.layout.is_app() {
        return "hard-drive";
    }
    match m.target {
        TargetRef::Website { .. } => "globe",
        TargetRef::Local { .. } => "app-window",
        TargetRef::None => "sparkles",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn no_update_installs_while_a_sign_in_window_is_open() {
        let mut app = crate::demo::app(crate::demo::engine(craft_anything_engine::Mode::Beginner, true));
        assert!(app.safe_to_install());
        app.signing_in = Some(1);
        assert!(!app.safe_to_install(), "installing closes the app before the sign-in is saved");
        app.signing_in = None;
        assert!(app.safe_to_install(), "and is fine again once it ends");
    }

    #[test]
    fn web_addresses_are_checked_inline() {
        for ok in ["", "example.com", "https://a.b/c?d", "http://localhost:5173", "sub.example.co.uk/page"] {
            assert!(url_problem(ok).is_none(), "{ok}");
        }
        for bad in ["example", "https://", "two words.com", "ftp://x.y", "https://.com", "x."] {
            assert!(url_problem(bad).is_some(), "{bad}");
        }
    }

    #[test]
    fn the_persons_own_files_say_whether_it_is_a_game() {
        use crate::engine_ui::chosen;
        use craft_anything_engines::game::Builder;
        let kinds = craft_anything_ai::rebuild::KindRegistry::built_in();
        let own = |stack: Option<&str>, request: &str| MakeDraft {
            folder_stack: stack.map(str::to_string),
            existing: Some(ExistingFiles::Edit),
            request: request.into(),
            ..Default::default()
        };
        let godot = own(Some("Godot"), "Fix the jump");
        assert!(is_game(&kinds, &godot), "whatever the request's words say");
        assert_eq!(chosen(&kinds, &godot), Some(Builder::Godot));
        assert!(!is_game(&kinds, &own(Some("Python"), "Fix my game")), "no engine to get for a Python game");
        assert_eq!(chosen(&kinds, &own(Some("Python"), "Fix my game with Godot")), Some(Builder::Godot), "the person's words come first");
        assert!(is_game(&kinds, &own(None, "Fix my game")), "nothing read from the folder: the words decide");
        let start_from = MakeDraft { existing: Some(ExistingFiles::StartFrom), ..own(Some("Python"), "Fix my game") };
        assert!(is_game(&kinds, &start_from), "material to start from doesn't decide");
    }

    #[test]
    fn a_closed_sign_in_window_says_what_was_kept() {
        use serde_json::json;
        let checked = |sign_in_page: bool| json!({"done": true, "sign_in_page": sign_in_page, "error": null});
        let words = |ended: &str, check: serde_json::Value| sign_in_words(&json!({"saved": true, "ended": ended, "check": check}));
        assert_eq!(words("closed", checked(false)), ("The sign-in window was closed. Studies of this site will use what it saved.".to_string(), false));
        let (still_asks, warn) = words("closed", checked(true));
        assert!(warn && still_asks.contains("still asks you to sign in"), "{still_asks}");
        let (unchecked, warn) = words("closed", json!({"done": false, "sign_in_page": null, "error": "the browser closed"}));
        assert!(warn && unchecked.contains("didn't work"), "{unchecked}");
        let (late, warn) = words("timed_out", checked(false));
        assert!(warn && late.contains("open too long"), "{late}");
        let (stopped, warn) = words("cancelled", checked(false));
        assert!(!warn && stopped.starts_with("Stopped waiting"), "{stopped}");
        // A result without a check (an older or a changed tool) isn't taken for a good sign-in.
        assert!(sign_in_words(&json!({"saved": true})).1);
    }

    #[test]
    fn a_sign_in_names_the_site_as_typed() {
        use serde_json::json;
        assert_eq!(site_name(&json!({"url": "https://example.com"})), "example.com");
        assert_eq!(site_name(&json!({"url": "https://example.com/"})), "example.com");
        assert_eq!(site_name(&json!({"url": "http://example.com:8080/app"})), "example.com:8080/app");
        assert_eq!(site_name(&json!({})), "");
        // A toast never shows credentials, a query or a fragment.
        assert_eq!(site_name(&json!({"url": "https://alice:pw@example.com/app?token=abc#k"})), "example.com/app");
        assert_eq!(site_name(&json!({"url": "https://example.com/?token=abc"})), "example.com");
        assert_eq!(site_name(&json!({"url": "https://example.com/@profile"})), "example.com/@profile");
    }

    #[test]
    fn targets_from_the_draft() {
        let mut d = MakeDraft { request: "Please recreate https://example.com/pricing.".into(), ..Default::default() };
        assert_eq!(resolve_target(&d), TargetRef::Website { url: "https://example.com/pricing".into() });
        d.url = "acme.io".into();
        assert_eq!(resolve_target(&d), TargetRef::Website { url: "https://acme.io".into() }, "the typed address wins");
        d.url.clear();
        d.request = "a snake game".into();
        assert_eq!(resolve_target(&d), TargetRef::None);
        assert_eq!(normalize_url("http://x.y"), "http://x.y");
        let own = MakeDraft { mine: true, request: "Link the footer to https://example.com".into(), ..Default::default() };
        assert_eq!(resolve_target(&own), TargetRef::None, "an address in the request isn't an original");
    }
}
