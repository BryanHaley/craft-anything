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

/// A session B that answers with fixed text, or fails, or never answers.
struct FakeB {
    answer: Option<String>,
    error: Option<String>,
    sent: Arc<Mutex<Vec<String>>>,
    queued: Vec<AgentEvent>,
    stopped: Arc<AtomicBool>,
}

impl Conversation for FakeB {
    fn send(&mut self, text: &str) {
        self.sent.lock().unwrap().push(text.to_string());
        if let Some(e) = &self.error {
            self.queued.push(AgentEvent::Error { message: e.clone(), remediation: None, log: None });
        }
        if let Some(a) = &self.answer {
            // In pieces, as a stream arrives.
            let (x, y) = a.split_at(a.len() / 2);
            self.queued.push(AgentEvent::TextDelta { text: x.into() });
            self.queued.push(AgentEvent::TextDelta { text: y.into() });
        }
        if self.answer.is_some() || self.error.is_some() {
            self.queued.push(AgentEvent::TurnDone {
                tokens_unknown: false,
                backend: "B".into(),
                input_tokens: 1,
                output_tokens: 1,
                cost_usd: None,
                cost_is_estimate: false,
            });
        }
    }
    fn poll(&mut self) -> Vec<AgentEvent> {
        std::mem::take(&mut self.queued)
    }
    fn answer_consent(&mut self, _: &str, _: bool) {}
    fn stop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
    }
    fn is_busy(&self) -> bool {
        false
    }
}

struct Spy {
    sent: Arc<Mutex<Vec<String>>>,
    sessions: Arc<Mutex<Vec<Option<String>>>>,
    stopped: Arc<AtomicBool>,
}

fn session_b(answer: Option<&str>, error: Option<&str>) -> (SessionB, Spy) {
    let spy = Spy { sent: Arc::default(), sessions: Arc::default(), stopped: Arc::default() };
    let (sent, sessions, stopped) = (spy.sent.clone(), spy.sessions.clone(), spy.stopped.clone());
    let (answer, error) = (answer.map(str::to_string), error.map(str::to_string));
    let b: SessionB = Box::new(move |a: Option<String>| -> Result<Box<dyn Conversation>, ToolError> {
        sessions.lock().unwrap().push(a);
        Ok(Box::new(FakeB { answer: answer.clone(), error: error.clone(), sent: sent.clone(), queued: Vec::new(), stopped: stopped.clone() })
            as Box<dyn Conversation>)
    });
    (b, spy)
}

fn picker(limit: usize, b: SessionB, sel: SharedSelection, wait: Duration) -> Picker {
    Picker::new("Copilot".into(), catalog_of(300), limit, Box::new(SharedSink(sel)), b, wait)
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
    assert!(!Picker::needed(128, 128) && Picker::needed(129, 128));
    // A pick leaves room for search_tools and call_tool, so the list stays within the limit.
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
    assert!(note.contains("30 of 331") && note.contains("Turn pick_tools off for Claude"), "{note}");
    claude.options.pick_tools = Some(false);
    assert_eq!(plan_for(&claude, 331), PickPlan::default());
    // A service known to take at most 128 has them picked when there are more, and says why.
    let copilot = backend("Copilot", crate::BackendKind::AgentCli, "copilot");
    let plan = plan_for(&copilot, 331);
    assert_eq!(plan.limit, Some(128));
    assert!(plan.note.unwrap().contains("takes at most 128 tools"));
    assert_eq!(plan_for(&copilot, 100), PickPlan::default(), "nothing to pick when they all fit");
    let mut off = copilot.clone();
    off.options.pick_tools = Some(false);
    assert_eq!(plan_for(&off, 331).limit, None, "turned off stays off");
    // A local server isn't known: as before, picking only when asked.
    let mut gmk = backend("GMK", crate::BackendKind::OpenaiCompatible, "qwen3.8-flash-next");
    assert_eq!(plan_for(&gmk, 331), PickPlan::default());
    gmk.options.pick_tools = Some(true);
    gmk.options.tool_limit = Some(32);
    assert_eq!(plan_for(&gmk, 331), PickPlan { limit: Some(32), note: None, budget: None });
}

#[test]
fn reads_the_list_from_a_wordy_answer_and_agent_names() {
    let a = "Let me think. Draft: {\"tools\": [\"x\"]}\nFinal:\n```json\n{\"tools\": [\"web_page_capture\", \"mcp__craft-anything__android_apk_open\", \"craft-anything-native_functions_list\"]}\n```";
    assert_eq!(parse_answer(a).unwrap(), ["web_page_capture", "android_apk_open", "native_functions_list"]);
    assert_eq!(parse_answer("[\"a\", \"b\"]").unwrap(), ["a", "b"]);
    assert_eq!(parse_answer("{\"tools\": []}").unwrap(), Vec::<String>::new());
    assert_eq!(parse_answer("I can't help with that."), None);
    assert_eq!(parse_answer("{\"tools\": "), None);
    assert_eq!(parse_answer("{{{{[[[[").map(|v| v.len()), None, "broken JSON is not a crash");
}

#[test]
fn the_list_keeps_known_tools_once_within_the_limit_with_the_builders_own_first() {
    let c = catalog_of(10);
    let picked: Vec<String> = ["web_page_capture", "made_up", "web_page_capture", "filler_tool_3"].map(String::from).into();
    let out = finish(&picked, &c, 100);
    assert_eq!(&out[..ALWAYS_OFFERED.len()], ALWAYS_OFFERED);
    assert_eq!(&out[ALWAYS_OFFERED.len()..], ["web_page_capture", "filler_tool_3"]);
    assert_eq!(finish(&picked, &c, 3).len(), 3, "never more than the limit, even for the always-offered tools");
    assert!(finish(&picked, &c, 0).is_empty());
}

#[test]
fn words_rank_the_tools_when_session_b_cant() {
    let c = catalog_of(20);
    let ranked = rank_by_words("Please capture the web page of the shop", &c);
    assert_eq!(ranked[0], "web_page_capture");
    let ranked = rank_by_words("open this android apk", &c);
    assert_eq!(ranked[0], "android_apk_open");
    assert_eq!(rank_by_words("", &c).len(), c.len(), "nothing in common: catalogue order, all of them");
}

#[test]
fn session_b_reads_session_a_and_its_pick_is_offered() {
    let sel = SharedSelection::default();
    let (b, spy) = session_b(Some("{\"tools\": [\"web_page_capture\", \"filler_tool_7\"]}"), None);
    let p = picker(128, b, sel.clone(), Duration::from_secs(5));
    let mut notes = SessionNotes::default();
    notes.person("Rebuild the shop's website");
    notes.saw(&AgentEvent::TextDelta { text: "I'll look at ".into() });
    notes.saw(&AgentEvent::TextDelta { text: "the home page.".into() });
    notes.saw(&AgentEvent::ToolStarted { call_id: "1".into(), tool: "web_site_open".into(), input: Value::Null });
    let got = p.pick(&notes, Some("session-a".into()), "Now add the cart page", &CancelToken::default()).unwrap();
    assert_eq!(got.by, PickedBy::SessionB);
    assert!(got.tools.contains(&"web_page_capture".to_string()) && got.tools.contains(&"filler_tool_7".to_string()));
    assert_eq!(sel.lock().unwrap().clone().unwrap(), got.tools.iter().cloned().collect::<BTreeSet<_>>());
    assert_eq!(spy.sessions.lock().unwrap().clone(), [Some("session-a".to_string())], "session B is given session A to read");
    let prompt = spy.sent.lock().unwrap()[0].clone();
    for part in [
        "Rebuild the shop's website",
        "Agent: I'll look at the home page.",
        "Agent used tool: web_site_open",
        "Now add the cart page",
        "- android_apk_open: Open an Android package",
        "at most 128",
    ] {
        assert!(prompt.contains(part), "{part} missing from:\n{prompt}");
    }
}

#[test]
fn a_session_b_that_fails_or_answers_nothing_usable_falls_back_to_words_within_the_limit() {
    for (answer, error) in [(None, Some("Copilot isn't signed in")), (Some("Sure! I'd use the browser."), None), (Some("{\"tools\": [\"made_up\"]}"), None)] {
        let sel = SharedSelection::default();
        let (b, _) = session_b(answer, error);
        let got =
            picker(20, b, sel.clone(), Duration::from_secs(5)).pick(&SessionNotes::default(), None, "capture the web page", &CancelToken::default()).unwrap();
        assert!(matches!(got.by, PickedBy::Words(_)), "{answer:?} {error:?}: {got:?}");
        assert_eq!(got.tools.len(), 20, "filled to the limit");
        assert!(got.tools.contains(&"web_page_capture".to_string()));
        assert_eq!(sel.lock().unwrap().as_ref().map(BTreeSet::len), Some(20));
    }
    let failing: SessionB = Box::new(|_: Option<String>| -> Result<Box<dyn Conversation>, ToolError> { Err(ToolError::unavailable("no program")) });
    let got =
        picker(10, failing, SharedSelection::default(), Duration::from_secs(5)).pick(&SessionNotes::default(), None, "x", &CancelToken::default()).unwrap();
    assert_eq!(got.by, PickedBy::Words("no program".into()));
}

#[test]
fn a_silent_session_b_is_stopped_at_its_time_limit_and_a_stop_ends_the_pick() {
    let (b, spy) = session_b(None, None);
    let got = picker(10, b, SharedSelection::default(), Duration::from_millis(200)).pick(&SessionNotes::default(), None, "x", &CancelToken::default()).unwrap();
    assert!(matches!(got.by, PickedBy::Words(_)), "{got:?}");
    assert!(spy.stopped.load(Ordering::SeqCst), "the silent session is stopped, not left running");

    let (b, spy) = session_b(None, None);
    let cancel = CancelToken::default();
    cancel.cancel();
    let e = picker(10, b, SharedSelection::default(), Duration::from_secs(60)).pick(&SessionNotes::default(), None, "x", &cancel).unwrap_err();
    assert_eq!(e.code, ErrorCode::Cancelled);
    assert!(spy.stopped.load(Ordering::SeqCst));
}

#[test]
fn notes_keep_the_newest_within_budget() {
    let mut n = SessionNotes::default();
    for i in 0..200 {
        n.person(&format!("message {i}"));
    }
    let text = n.render(200);
    assert!(text.chars().count() <= 200, "{text}");
    assert!(text.ends_with("Person: message 199"), "{text}");
    assert!(!text.contains("message 0\n"));
    assert!(n.render(MAX_CONTEXT_CHARS).lines().count() <= MAX_NOTES);
}

/// Session A as a test sees it: records what it's sent and finishes each turn at once.
struct FakeA {
    sent: Arc<Mutex<Vec<String>>>,
    queued: Vec<AgentEvent>,
}

impl Conversation for FakeA {
    fn send(&mut self, text: &str) {
        self.sent.lock().unwrap().push(format!("send:{text}"));
        self.queued.push(AgentEvent::TextDelta { text: format!("done {text}") });
        // A message about a plan makes it write its checklist, as builders do.
        if text.contains("plan") {
            self.queued.push(AgentEvent::ToolStarted { call_id: "p".into(), tool: "build_checklist".into(), input: Value::Null });
        }
        self.queued.push(AgentEvent::TurnDone {
            tokens_unknown: false,
            backend: "A".into(),
            input_tokens: 0,
            output_tokens: 0,
            cost_usd: None,
            cost_is_estimate: false,
        });
    }
    fn retry(&mut self, text: &str) {
        self.sent.lock().unwrap().push(format!("retry:{text}"));
        self.queued.push(AgentEvent::TurnDone {
            tokens_unknown: false,
            backend: "A".into(),
            input_tokens: 0,
            output_tokens: 0,
            cost_usd: None,
            cost_is_estimate: false,
        });
    }
    fn session_id(&self) -> Option<String> {
        Some("a-1".into())
    }
    fn poll(&mut self) -> Vec<AgentEvent> {
        std::mem::take(&mut self.queued)
    }
    fn answer_consent(&mut self, _: &str, _: bool) {}
    fn stop(&mut self) {}
    fn is_busy(&self) -> bool {
        false
    }
}

/// Every event until a `TurnDone`, or panic after 10 s.
fn turn(c: &mut ToolPicking) -> Vec<AgentEvent> {
    let start = Instant::now();
    let mut all = Vec::new();
    loop {
        let got = c.poll();
        let done = got.iter().any(|e| matches!(e, AgentEvent::TurnDone { .. }));
        all.extend(got);
        if done {
            return all;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "no TurnDone: {all:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn each_message_is_picked_for_before_session_a_gets_it_and_a_retry_keeps_the_pick() {
    let sel = SharedSelection::default();
    let (b, spy) = session_b(Some("{\"tools\": [\"web_page_capture\"]}"), None);
    let sent: Arc<Mutex<Vec<String>>> = Arc::default();
    let mut c = ToolPicking::new(Box::new(FakeA { sent: sent.clone(), queued: Vec::new() }), picker(50, b, sel.clone(), Duration::from_secs(5)));
    c.send("build the site");
    let events = turn(&mut c);
    assert!(events.iter().any(|e| matches!(e, AgentEvent::Status { text } if text.starts_with("Offering "))), "{events:?}");
    assert!(sel.lock().unwrap().as_ref().is_some_and(|s| s.contains("web_page_capture")));
    assert_eq!(sent.lock().unwrap().clone(), ["send:build the site"]);
    assert!(!c.is_busy());

    c.retry("build the site");
    turn(&mut c);
    assert_eq!(spy.sent.lock().unwrap().len(), 1, "a retry of the same message keeps its pick");
    // On the same checklist step the next message keeps the pick, without asking session B.
    c.send("now plan the cart");
    let events = turn(&mut c);
    assert_eq!(spy.sent.lock().unwrap().len(), 1, "kept");
    assert!(events.iter().any(|e| matches!(e, AgentEvent::Status { text } if text.contains("checklist hasn't changed"))), "{events:?}");
    // It wrote its checklist, so the message after that is picked for afresh.
    c.send("now the cart");
    turn(&mut c);
    let prompts = spy.sent.lock().unwrap().clone();
    assert_eq!(prompts.len(), 2);
    assert!(prompts[1].contains("Agent: done build the site"), "session A's reply is in the next prompt:\n{}", prompts[1]);
    assert_eq!(spy.sessions.lock().unwrap().last().cloned().flatten().as_deref(), Some("a-1"));
    assert_eq!(sent.lock().unwrap().clone(), ["send:build the site", "retry:build the site", "send:now plan the cart", "send:now the cart"]);
}

#[test]
fn a_stop_while_picking_ends_the_turn_without_reaching_session_a() {
    let (b, _) = session_b(None, None);
    let sent: Arc<Mutex<Vec<String>>> = Arc::default();
    let mut c =
        ToolPicking::new(Box::new(FakeA { sent: sent.clone(), queued: Vec::new() }), picker(50, b, SharedSelection::default(), Duration::from_secs(60)));
    c.send("build it");
    std::thread::sleep(Duration::from_millis(100));
    c.stop();
    let events = turn(&mut c);
    assert!(events.iter().any(|e| matches!(e, AgentEvent::Status { text } if text == "Stopped.")), "{events:?}");
    assert!(sent.lock().unwrap().is_empty(), "session A never got the message");
    assert!(!c.is_busy());
}

/// The real registry has more tools than Copilot takes, so a Deep build needs the pick.
#[test]
fn a_deep_catalogue_is_over_the_default_limit_and_clean_room_is_smaller() {
    // As the apps build it: the engine's tools and this crate's (rebuild_check).
    let r = Registry::new(craft_anything_engine::tools::all().into_iter().chain(crate::tools()).collect());
    let deep = catalog(&r, false, None);
    let clean = catalog(&r, true, None);
    assert!(Picker::needed(deep.len(), DEFAULT_TOOL_LIMIT), "{} tools", deep.len());
    assert!(clean.len() < deep.len());
    assert!(clean.iter().all(|t| craft_anything_engine::clean_room::allows(&t.id)));
    for id in ALWAYS_OFFERED {
        assert!(deep.iter().any(|t| t.id == *id), "{id} is a real tool");
    }
    for id in DEEP_PROGRAM_KIT {
        assert!(deep.iter().any(|t| t.id == *id), "{id} in the Deep kit is a real tool");
    }
}

/// Measured with the real registry: a token budget keeps the picked tools' size within it, the
/// essentials always stay, and 30 tools picked by count alone can be far bigger.
#[test]
fn a_token_budget_keeps_the_real_tools_within_it() {
    let r = Registry::new(craft_anything_engine::tools::all().into_iter().chain(crate::tools()).collect());
    let deep = catalog(&r, false, None);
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
    // Through a picker with a budget.
    let (b, _) = session_b(Some(&format!("{{\"tools\": {}}}", serde_json::to_string(&ids).unwrap())), None);
    let p =
        Picker::new("Qwen".into(), deep.clone(), 128, Box::new(SharedSink(SharedSelection::default())), b, Duration::from_secs(5)).with_budget(Some(budget));
    let got = p.pick(&SessionNotes::default(), None, "build it", &CancelToken::default()).unwrap();
    assert!(size(&got.tools) <= budget && got.tools.len() < 128, "{} tools, {} tokens", got.tools.len(), size(&got.tools));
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

fn started(tool: &str) -> AgentEvent {
    AgentEvent::ToolStarted { call_id: "c".into(), tool: tool.into(), input: Value::Null }
}

#[test]
fn a_later_message_on_the_same_step_keeps_the_pick_without_asking_again() {
    let sel = SharedSelection::default();
    let (b, spy) = session_b(Some("{\"tools\": [\"filler_tool_7\", \"filler_tool_8\"]}"), None);
    let p = picker(40, b, sel.clone(), Duration::from_secs(5));
    let mut notes = SessionNotes::default();
    notes.saw(&started("build_checklist"));
    let first = p.pick(&notes, None, "Build the game", &CancelToken::default()).unwrap();
    assert_eq!(first.by, PickedBy::SessionB);
    assert_eq!(spy.sessions.lock().unwrap().len(), 1);
    // The agent used a tool session B didn't pick (through call_tool), then a nudge arrives.
    notes.saw(&started("mcp__craft-anything__android_apk_open"));
    let kept = p.pick(&notes, None, "Capture the web page of the shop", &CancelToken::default()).unwrap();
    assert_eq!(spy.sessions.lock().unwrap().len(), 1, "session B wasn't asked: same checklist");
    assert!(matches!(kept.by, PickedBy::Kept(n) if (1..=MAX_SWAPS + 1).contains(&n)), "{:?}", kept.by);
    for id in ["filler_tool_7", "filler_tool_8", "android_apk_open", "web_page_capture"] {
        assert!(kept.tools.contains(&id.to_string()), "{id} in {:?}", kept.tools);
    }
    assert!(kept.tools.len() <= 40);
    let changed = kept.tools.iter().filter(|t| !first.tools.contains(t)).count();
    assert!(changed <= MAX_SWAPS + 1, "only a few change: {changed}");
    assert_eq!(sel.lock().unwrap().clone().unwrap(), kept.tools.iter().cloned().collect::<BTreeSet<_>>());
    // A new checklist asks session B again.
    notes.saw(&started("build_checklist"));
    let again = p.pick(&notes, None, "Next step", &CancelToken::default()).unwrap();
    assert_eq!(again.by, PickedBy::SessionB);
    assert_eq!(spy.sessions.lock().unwrap().len(), 2);
}

/// A kept pick (an OpenAI-style server that reuses what it read only for the same prompt) offers
/// the first pick's tools to every later message, on a new checklist too, without asking session
/// B again: each question pushed the builder's prompt out of the server, and each changed list
/// made it read the whole conversation again.
#[test]
fn a_kept_pick_offers_the_first_tools_for_good_without_asking_again() {
    let sel = SharedSelection::default();
    let (b, spy) = session_b(Some("{\"tools\": [\"filler_tool_7\", \"filler_tool_8\"]}"), None);
    let p = picker(40, b, sel.clone(), Duration::from_secs(5)).with_kept_pick(true);
    let mut notes = SessionNotes::default();
    notes.saw(&started("build_checklist"));
    let first = p.pick(&notes, None, "Build the game", &CancelToken::default()).unwrap();
    assert_eq!(first.by, PickedBy::SessionB);
    notes.saw(&started("mcp__craft-anything__android_apk_open"));
    notes.saw(&started("build_checklist"));
    for message in ["Capture the web page of the shop", "Next step"] {
        let later = p.pick(&notes, None, message, &CancelToken::default()).unwrap();
        assert_eq!((later.by, &later.tools), (PickedBy::Fixed, &first.tools));
        assert_eq!(sel.lock().unwrap().clone().unwrap(), first.tools.iter().cloned().collect::<BTreeSet<_>>());
    }
    assert_eq!(spy.sessions.lock().unwrap().len(), 1, "session B was asked once");
}

#[test]
fn session_b_is_asked_again_after_a_few_messages_on_one_step() {
    let (b, spy) = session_b(Some("{\"tools\": [\"filler_tool_1\"]}"), None);
    let p = picker(40, b, SharedSelection::default(), Duration::from_secs(5));
    let notes = SessionNotes::default();
    for _ in 0..=REPICK_AFTER {
        p.pick(&notes, None, "Keep going", &CancelToken::default()).unwrap();
    }
    assert_eq!(spy.sessions.lock().unwrap().len(), 1);
    let fresh = p.pick(&notes, None, "Keep going", &CancelToken::default()).unwrap();
    assert_eq!(fresh.by, PickedBy::SessionB);
    assert_eq!(spy.sessions.lock().unwrap().len(), 2);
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
    let (b, _) = session_b(Some("{\"tools\": [\"filler_tool_1\"]}"), None);
    let p = Picker::new("Qwen".into(), catalog, 30, Box::new(SharedSink(SharedSelection::default())), b, Duration::from_secs(5)).with_kit(kit.clone());
    let got = p.pick(&SessionNotes::default(), None, "Make the menu look right", &CancelToken::default()).unwrap();
    for id in &kit {
        assert!(got.tools.contains(id), "{id} kept: {:?}", got.tools);
    }
    assert!(got.tools.contains(&"filler_tool_1".to_string()));
}

/// The xv6 builder wasn't offered rebuild_kernel_boot in its pick of 30. A kind's required tools
/// are in every pick (session B's, the words', a kept one), within any token budget, and kept when
/// a server's tool limit trims the list.
#[test]
fn a_kinds_required_tools_are_offered_in_every_way_tools_are_chosen() {
    let r = Registry::new(craft_anything_engine::tools::all().into_iter().chain(crate::tools()).collect());
    let deep = catalog(&r, false, None);
    let os = crate::rebuild::KindRegistry::built_in();
    let required: Vec<String> = os.get("os").unwrap().builder_tools().iter().map(|s| s.to_string()).collect();
    assert_eq!(required, ["rebuild_kernel_boot"]);
    assert!(deep.iter().any(|t| t.id == "rebuild_kernel_boot"), "the tool the OS kind names exists");
    // Session B picks other tools; a tiny budget leaves room for nothing else.
    let (b, _) = session_b(Some("{\"tools\": [\"core_target_open\", \"native_function_pseudocode\"]}"), None);
    let p = Picker::new("Qwen".into(), deep.clone(), 30, Box::new(SharedSink(SharedSelection::default())), b, Duration::from_secs(5))
        .with_required(required.clone())
        .with_budget(Some(1));
    let got = p.pick(&SessionNotes::default(), None, "fix the page table code", &CancelToken::default()).unwrap();
    assert!(got.tools.contains(&"rebuild_kernel_boot".to_string()), "{:?}", got.tools);
    // Session B can't answer: the message's words choose, and the boot tool is still there.
    let (b, _) = session_b(None, None);
    let p = Picker::new("Qwen".into(), deep.clone(), 30, Box::new(SharedSink(SharedSelection::default())), b, Duration::from_secs(5))
        .with_required(required.clone());
    let got = p.pick(&SessionNotes::default(), None, "write the file table", &CancelToken::default()).unwrap();
    assert!(got.tools.contains(&"rebuild_kernel_boot".to_string()), "{:?}", got.tools);
    // A server that takes 10 tools (the essentials alone are 8).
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
