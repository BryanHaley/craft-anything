use super::*;

fn brief(id: &str, summary: &str) -> ToolBrief {
    ToolBrief::new(id, summary, summary, &Value::Null)
}

/// A catalogue of `n` filler tools plus the always-offered ones and a few named ones.
fn catalog_of(n: usize) -> Vec<ToolBrief> {
    let mut c: Vec<ToolBrief> = ALWAYS_OFFERED.iter().map(|id| brief(id, "always")).collect();
    c.push(brief("web_page_capture", "Photograph a web page in a browser"));
    c.push(brief("android_apk_open", "Open an Android package"));
    c.push(brief("native_functions_list", "List the functions in a native program"));
    for i in 0..n {
        c.push(brief(&format!("filler_tool_{i}"), "Does something unrelated"));
    }
    c
}

/// The catalogue a Deep build lists, as the apps build it: the engine's tools and this crate's.
fn deep_catalog() -> Vec<ToolBrief> {
    let r = Registry::new(craft_anything_engine::tools::all().into_iter().chain(crate::tools()).collect());
    catalog(&r, false, None)
}

#[test]
fn the_default_limit_is_128_and_picking_is_off_unless_asked() {
    let mut o = crate::config::BackendOptions::default();
    assert_eq!(limit_for(&o), None);
    o.tool_limit = Some(50);
    assert_eq!(limit_for(&o), None, "a limit alone doesn't turn picking on");
    o.pick_tools = Some(true);
    assert_eq!(limit_for(&o), Some(50));
    o.tool_limit = None;
    assert_eq!(limit_for(&o), Some(DEFAULT_TOOL_LIMIT));
    o.tool_limit = Some(0);
    assert_eq!(limit_for(&o), Some(DEFAULT_TOOL_LIMIT), "zero counts as unset");
    // An offer leaves room for search_tools and call_tool, so the list stays within the limit.
    assert_eq!(pick_size(32), 30);
    assert_eq!(pick_size(1), 1);
}

fn backend(name: &str, kind: crate::BackendKind, model: &str) -> crate::BackendEntry {
    crate::BackendEntry {
        config: crate::BackendConfig { name: name.into(), kind, model: model.into(), base_url: None, ssh_host: None, enabled: true },
        options: crate::config::BackendOptions::default(),
    }
}

#[test]
fn a_model_that_takes_every_tool_gets_every_tool_unless_the_person_asked_for_picking() {
    // Opus building SCZ was offered 30 of 331 tools because its options turned picking on.
    let mut claude = backend("Claude", crate::BackendKind::Anthropic, "claude-opus-5-5");
    assert_eq!(plan_for(&claude, 331), PickPlan::default(), "unset: Claude is offered them all, with nothing to say");
    claude.options.pick_tools = Some(true);
    claude.options.tool_limit = Some(32);
    let plan = plan_for(&claude, 331);
    assert_eq!(plan.limit, Some(32), "the person's setting still wins");
    let note = plan.note.unwrap();
    assert!(note.contains("30 most used of 331") && note.contains("Turn pick_tools off for Claude"), "{note}");
    claude.options.pick_tools = Some(false);
    assert_eq!(plan_for(&claude, 331), PickPlan::default());
    // A service known to take at most 128 is limited when there are more, and says why.
    let copilot = backend("Copilot", crate::BackendKind::AgentCli, "copilot");
    let plan = plan_for(&copilot, 331);
    assert_eq!(plan.limit, Some(128));
    assert!(plan.note.unwrap().contains("takes at most 128 tools"));
    assert_eq!(plan_for(&copilot, 100), PickPlan::default(), "nothing to limit when they all fit");
    let mut off = copilot.clone();
    off.options.pick_tools = Some(false);
    assert_eq!(plan_for(&off, 331).limit, None, "turned off stays off");
    // A local server isn't known: limited only when asked.
    let mut gmk = backend("GMK", crate::BackendKind::OpenaiCompatible, "qwen3.8-flash-next");
    assert_eq!(plan_for(&gmk, 331), PickPlan::default());
    gmk.options.pick_tools = Some(true);
    gmk.options.tool_limit = Some(32);
    assert_eq!(plan_for(&gmk, 331), PickPlan { limit: Some(32), note: None, budget: None });
}

/// The real registry has more tools than Copilot takes, so a Deep build needs a limit.
#[test]
fn a_deep_catalogue_is_over_the_default_limit_and_clean_room_is_smaller() {
    let r = Registry::new(craft_anything_engine::tools::all().into_iter().chain(crate::tools()).collect());
    let deep = catalog(&r, false, None);
    let clean = catalog(&r, true, None);
    assert!(deep.len() > DEFAULT_TOOL_LIMIT, "{} tools", deep.len());
    assert!(clean.len() < deep.len());
    assert!(clean.iter().all(|t| craft_anything_engine::clean_room::allows(&t.id)));
    for id in ALWAYS_OFFERED {
        assert!(deep.iter().any(|t| t.id == *id), "{id} is a real tool");
    }
    for id in DEEP_PROGRAM_KIT {
        assert!(deep.iter().any(|t| t.id == *id), "{id} in the Deep kit is a real tool");
    }
    for id in MATCHING_REQUIRED {
        assert!(deep.iter().any(|t| t.id == *id), "{id}, always offered in matching, is a real tool");
    }
}

/// A renamed or removed tool would quietly drop out of every limited offer: the ranking names
/// real tools, each once.
#[test]
fn the_use_ranking_names_real_tools_once_each() {
    let deep = deep_catalog();
    let ranked = by_use();
    assert!(ranked.len() > 50, "{} ranked", ranked.len());
    let mut seen = HashSet::new();
    for id in &ranked {
        assert!(deep.iter().any(|t| &t.id == id), "{id} in tool_use_rank.txt is a real tool");
        assert!(seen.insert(id), "{id} is ranked twice");
    }
}

/// The FDNY build on Qwen4 spent minutes per message because a second session picked the tools
/// anew: its question pushed the builder's prompt out of the server, and a changed list made it
/// read the whole conversation again. The offer is the build's own tools, then the most used,
/// filled to the limit, and only the limit changes it.
#[test]
fn a_limited_offer_is_the_builds_own_tools_then_the_most_used() {
    let deep = deep_catalog();
    let ranked = by_use();
    let kit = vec!["native_reasm_swap".to_string()];
    let small = offer(&deep, 30, &[], &kit, None);
    let large = offer(&deep, 60, &[], &kit, None);
    assert_eq!((small.len(), large.len()), (30, 60), "filled to the limit");
    for id in ALWAYS_OFFERED.iter().map(|s| s.to_string()).chain(kit.iter().cloned()) {
        assert!(small.contains(&id), "{id} kept");
    }
    // More used comes first: whatever the small offer has from the ranking, the large one has
    // too, and the most used tool beyond the build's own is in both.
    let top = ranked.iter().find(|id| !small.iter().take(ALWAYS_OFFERED.len() + kit.len()).any(|s| s == *id)).unwrap();
    assert!(small.contains(top) && large.contains(top), "{top}");
    assert!(small.iter().all(|id| large.contains(id)), "a larger limit only adds");
    let least = ranked.last().unwrap();
    assert!(!small.contains(least), "the least used isn't in a small offer: {least}");
    // Past the ranking, the rest of the catalogue fills the limit in order.
    assert_eq!(offer(&deep, 1000, &[], &[], None).len(), deep.len());
}

/// Measured with the real registry: a token budget keeps the offered tools' size within it, the
/// essentials always stay, and 30 tools chosen by count alone can be far bigger.
#[test]
fn a_token_budget_keeps_the_real_tools_within_it() {
    let deep = deep_catalog();
    assert!(deep.iter().all(|t| t.tokens > 0), "every tool has a size");
    let total: usize = deep.iter().map(|t| t.tokens).sum();
    assert!(total > 20_000, "the whole Deep catalogue is big: {total} tokens");
    let ids: Vec<String> = deep.iter().map(|t| t.id.clone()).collect();
    let size = |v: &[String]| v.iter().map(|id| deep.iter().find(|t| &t.id == id).unwrap().tokens).sum::<usize>();
    let essentials: usize = ALWAYS_OFFERED.iter().map(|id| deep.iter().find(|t| t.id == *id).unwrap().tokens).sum();
    let budget = essentials + 3_000;
    let fitted = within_budget(assemble(&[&ALWAYS_OFFERED.iter().map(|s| s.to_string()).collect::<Vec<_>>(), &ids], &deep, 30), &deep, budget, &[]);
    assert!(size(&fitted) <= budget, "{} > {budget}", size(&fitted));
    for id in ALWAYS_OFFERED {
        assert!(fitted.contains(&id.to_string()));
    }
    // The essentials alone over a tiny budget are still all offered.
    assert_eq!(within_budget(fitted.clone(), &deep, 1, &[]).len(), ALWAYS_OFFERED.len());
    let got = offer(&deep, 128, &[], &[], Some(budget));
    assert!(size(&got) <= budget && got.len() < 128, "{} tools, {} tokens", got.len(), size(&got));
}

#[test]
fn trim_to_keeps_the_essentials_then_the_best_matches_in_order() {
    let def = |name: &str, description: &str| crate::model::ToolDef {
        name: name.into(),
        description: description.into(),
        schema: serde_json::json!({"type": "object"}),
    };
    let tools = vec![
        def("web_page_capture", "Capture a web page"),
        def("game_pak_extract", "Extract a game archive"),
        def("build_file_write", "Write a file"),
        def("core_person_ask", "Ask the person"),
        def("apple_calls_observe", "Observe calls"),
    ];
    let names = |v: Vec<crate::model::ToolDef>| v.into_iter().map(|t| t.name).collect::<Vec<_>>();
    assert_eq!(names(trim_to(tools.clone(), "capture the web page", 3, &[])), ["web_page_capture", "build_file_write", "core_person_ask"]);
    assert_eq!(names(trim_to(tools.clone(), "anything", 9, &[])).len(), 5, "under the limit, nothing goes");
    assert_eq!(names(trim_to(tools, "extract the game", 1, &[])), ["core_person_ask"], "the essentials come before matches");
}

#[test]
fn a_deep_program_build_always_keeps_its_reading_kit() {
    assert!(kit_for(false, true, false, false).is_empty() && kit_for(true, false, true, true).is_empty(), "only Deep builds of programs");
    let kit = kit_for(true, true, false, false);
    assert!(!kit.contains(&"native_function_emulate".to_string()), "the emulator comes with High accuracy mode");
    let accurate = kit_for(true, true, true, false);
    assert!(accurate.contains(&"native_function_emulate".to_string()) && !accurate.contains(&"managed_method_run".to_string()));
    assert!(kit_for(true, true, true, true).contains(&"managed_method_run".to_string()), ".NET programs get the method runner");
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("native.exe"), b"MZ\0\0 not managed").unwrap();
    assert!(!is_dotnet(&d.path().join("native.exe")) && !is_dotnet(&d.path().join("missing.exe")));
    assert!(kit.contains(&"native_function_pseudocode".to_string()) && kit.contains(&"core_target_open".to_string()));
    let mut catalog = catalog_of(300);
    catalog.extend(DEEP_PROGRAM_KIT.iter().map(|id| brief(id, "read the program")));
    let got = offer(&catalog, 30, &[], &kit, None);
    for id in &kit {
        assert!(got.contains(id), "{id} kept: {got:?}");
    }
}

/// The xv6 builder wasn't offered rebuild_kernel_boot in its pick of 30. A kind's required tools
/// are in every offer, within any token budget, and kept when a server's tool limit trims the list.
#[test]
fn a_kinds_required_tools_are_offered_in_every_way_tools_are_chosen() {
    let deep = deep_catalog();
    let os = crate::rebuild::KindRegistry::built_in();
    let required: Vec<String> = os.get("os").unwrap().builder_tools().iter().map(|s| s.to_string()).collect();
    assert_eq!(required, ["rebuild_kernel_boot"]);
    assert!(deep.iter().any(|t| t.id == "rebuild_kernel_boot"), "the tool the OS kind names exists");
    // A tiny budget leaves room for nothing else.
    let got = offer(&deep, 30, &required, &[], Some(1));
    assert!(got.contains(&"rebuild_kernel_boot".to_string()), "{got:?}");
    assert!(!offer(&deep, 30, &[], &[], None).contains(&"rebuild_kernel_boot".to_string()), "only because the kind requires it");
    // A server that takes 10 tools (the essentials alone are 9).
    let defs: Vec<crate::model::ToolDef> = deep
        .iter()
        .map(|t| crate::model::ToolDef { name: t.id.clone(), description: t.summary.clone(), schema: serde_json::json!({"type": "object"}) })
        .collect();
    let names: Vec<String> = trim_to(defs.clone(), "write the file table", 10, &required).into_iter().map(|t| t.name).collect();
    assert!(names.contains(&"rebuild_kernel_boot".to_string()) && names.len() == 10, "{names:?}");
    let without: Vec<String> = trim_to(defs, "write the file table", 10, &[]).into_iter().map(|t| t.name).collect();
    assert!(!without.contains(&"rebuild_kernel_boot".to_string()), "only because the kind requires it: {without:?}");
    // Other kinds require nothing of their own.
    for id in ["website", "app", "game"] {
        assert!(os.get(id).unwrap().builder_tools().is_empty(), "{id}");
    }
}
