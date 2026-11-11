use super::*;

fn brief(id: &str, summary: &str) -> ToolBrief {
    ToolBrief { id: id.into(), summary: summary.into() }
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
            self.queued.push(AgentEvent::TurnDone { backend: "B".into(), input_tokens: 1, output_tokens: 1, cost_usd: None, cost_is_estimate: false });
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
    Picker { backend: "Copilot".into(), catalog: catalog_of(300), limit, sink: Box::new(SharedSink(sel)), session_b: b, wait }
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
        self.queued.push(AgentEvent::TurnDone { backend: "A".into(), input_tokens: 0, output_tokens: 0, cost_usd: None, cost_is_estimate: false });
    }
    fn retry(&mut self, text: &str) {
        self.sent.lock().unwrap().push(format!("retry:{text}"));
        self.queued.push(AgentEvent::TurnDone { backend: "A".into(), input_tokens: 0, output_tokens: 0, cost_usd: None, cost_is_estimate: false });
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
    c.send("now the cart");
    turn(&mut c);
    let prompts = spy.sent.lock().unwrap().clone();
    assert_eq!(prompts.len(), 2);
    assert!(prompts[1].contains("Agent: done build the site"), "session A's reply is in the next prompt:\n{}", prompts[1]);
    assert_eq!(spy.sessions.lock().unwrap().last().cloned().flatten().as_deref(), Some("a-1"));
    assert_eq!(sent.lock().unwrap().clone(), ["send:build the site", "retry:build the site", "send:now the cart"]);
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
    assert_eq!(names(trim_to(tools.clone(), "capture the web page", 3)), ["web_page_capture", "build_file_write", "core_person_ask"]);
    assert_eq!(names(trim_to(tools.clone(), "anything", 9)).len(), 5, "under the limit, nothing goes");
    assert_eq!(names(trim_to(tools, "extract the game", 1)), ["core_person_ask"], "the essentials come before matches");
}
