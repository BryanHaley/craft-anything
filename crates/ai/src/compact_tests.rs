use super::*;
use serde_json::{Value, json};

fn prompt(text: &str) -> Msg {
    Msg::user_text(text)
}

fn reply(text: &str) -> Msg {
    Msg { role: Speaker::Assistant, blocks: vec![Block::Text { text: text.into() }] }
}

fn call(id: &str, path: &str) -> Msg {
    Msg {
        role: Speaker::Assistant,
        blocks: vec![Block::ToolUse { id: id.into(), name: "build_file_write".into(), input: json!({"path": path, "content": "x".repeat(3000)}) }],
    }
}

fn result(id: &str, size: usize) -> Msg {
    Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: id.into(), content: "r".repeat(size), is_error: false }] }
}

/// A build: a request, a first answer, many file writes, a second request half-way, more writes,
/// and a last answer.
fn build(steps: usize) -> Vec<Msg> {
    let mut h = vec![prompt("Build a notes app in Rust"), reply("I'll start with the project layout.")];
    for i in 0..steps {
        if i == steps / 2 {
            h.push(prompt("Also add a dark theme"));
            h.push(reply("Adding the dark theme."));
        }
        h.push(call(&format!("c{i}"), &format!("app/src/part{i}.rs")));
        h.push(result(&format!("c{i}"), 2000));
    }
    h.push(reply("The app builds."));
    h.push(prompt("Now make the window resizable"));
    h
}

/// Every message is someone's turn in order, starts with the person, and each call has its result
/// in the next message.
fn assert_shape(h: &[Msg]) {
    assert_eq!(h.first().map(|m| m.role), Some(Speaker::User));
    for pair in h.windows(2) {
        assert_ne!(pair[0].role, pair[1].role, "two messages from one side: {pair:?}");
    }
    for (i, m) in h.iter().enumerate() {
        for b in &m.blocks {
            if let Block::ToolUse { id, .. } = b {
                let next = h.get(i + 1).expect("a call's results follow it");
                assert!(next.blocks.iter().any(|b| matches!(b, Block::ToolResult { tool_use_id, .. } if tool_use_id == id)), "{id}");
            }
            if let Block::ToolResult { tool_use_id, .. } = b {
                let before = &h[i - 1];
                assert!(before.blocks.iter().any(|b| matches!(b, Block::ToolUse { id, .. } if id == tool_use_id)), "{tool_use_id}");
            }
        }
    }
}

/// A model that answers each request with short notes naming every path it was shown, and
/// records the requests.
struct Notes {
    seen: Vec<String>,
    words: usize,
}

impl Notes {
    fn ask(&mut self, a: Ask<'_>) -> Result<String, ToolError> {
        self.seen.push(format!("{}\n---\n{}", a.system, a.prompt));
        let is_path = |c: char| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_');
        let mut paths: Vec<&str> = a
            .prompt
            .match_indices("app/src/part")
            .map(|(i, _)| {
                let rest = &a.prompt[i..];
                &rest[..rest.find(|c: char| !is_path(c)).unwrap_or(rest.len())]
            })
            .collect();
        paths.sort();
        paths.dedup();
        Ok(format!("Goal: a notes app.{} Files: {}", " word".repeat(self.words), paths.join(", ")))
    }
}

#[test]
fn the_ends_stay_word_for_word_and_the_middle_becomes_notes_with_its_paths() {
    let history = build(40);
    let mut model = Notes { seen: Vec::new(), words: 10 };
    let mut progress = Vec::new();
    let limit = estimate_tokens(&history);
    let cfg = Compaction { chunk_tokens: 4_000, keep: 1, effort: None };
    let out = compact(&history, cfg, limit, &mut |a| model.ask(a), &mut |p| progress.push((p.pass, p.index, p.count))).unwrap();
    assert_shape(&out.history);
    assert!(out.after <= limit / 4, "{} of {limit}", out.after);
    assert_eq!(out.passes, 1);
    // The first request and answer, and the last answer and request, word for word.
    assert_eq!(out.history[0].text(), "Build a notes app in Rust");
    assert_eq!(out.history[1].text(), "I'll start with the project layout.");
    let last = out.history.last().unwrap().text();
    assert!(last.contains("Now make the window resizable"), "{last}");
    assert!(out.history.iter().any(|m| m.text() == "The app builds."));
    // The notes: every chunk was read, paths from all of them kept.
    let notes = out.history.iter().map(Msg::text).find(|t| t.contains(NOTES_OPEN)).unwrap();
    assert!(notes.contains("app/src/part0.rs") || out.chunks > 1, "{notes}");
    assert!(out.chunks > 1 && progress.len() == out.chunks, "{progress:?}");
    assert!(model.seen.iter().all(|r| r.contains("exact path")), "every request asks for paths");
    assert!(model.seen.iter().all(|r| r.contains("<<<asked>>>\nBuild a notes app in Rust")), "every request sees what the person asked, kept in the head");
    assert!(model.seen.iter().any(|r| r.contains("app/src/part39.rs")), "the last chunk was read");
    // Each chunk after the first starts with the end of the one before.
    let parts: Vec<&str> = model.seen.iter().map(|r| r.split("<<<part>>>\n").nth(1).unwrap()).collect();
    for pair in parts.windows(2) {
        let end_of_first = pair[0].split("\n<<<end of part>>>").next().unwrap();
        let tail: String = end_of_first.chars().rev().take(50).collect::<Vec<_>>().into_iter().rev().collect();
        assert!(pair[1].contains(&tail), "chunks overlap");
    }
}

/// This is a reverse-engineering tool: every request asks for what was learned about the
/// original, character for character, and a second pass shortens everything else first.
#[test]
fn every_request_asks_to_keep_findings_about_the_original_exactly() {
    let history = build(40);
    let mut model = Notes { seen: Vec::new(), words: 10 };
    let limit = estimate_tokens(&history);
    compact(&history, Compaction { chunk_tokens: 4_000, keep: 1, effort: None }, limit, &mut |a| model.ask(a), &mut |_| {}).unwrap();
    for r in &model.seen {
        for words in [
            "Findings about the original",
            "character for character",
            "addresses, offsets",
            "magic bytes",
            "byte order",
            "confidence",
            "open unknowns",
            "Lessons about the tools and this computer",
            "shell and quoting traps",
        ] {
            assert!(r.contains(words), "{words}: {r}");
        }
    }
    let mut seen = Vec::new();
    let mut ask = |a: Ask<'_>| -> Result<String, ToolError> {
        seen.push(a.prompt.to_string());
        Ok(if a.prompt.contains("too long") { "Goal: a notes app.".into() } else { "word ".repeat(20_000) })
    };
    let out = compact(&history, Compaction { chunk_tokens: 4_000, keep: 1, effort: None }, limit, &mut ask, &mut |_| {}).unwrap();
    assert_eq!(out.passes, 2);
    assert!(seen.last().is_some_and(|r| r.contains("Shorten everything else before the findings about the original")), "{seen:?}");
}

/// The messages the notes replaced come back word for word for the archive, and the way to look
/// them up is told once, however many times the conversation is compacted.
#[test]
fn the_replaced_messages_come_back_and_the_way_to_search_them_is_told_once() {
    let history = build(40);
    let limit = estimate_tokens(&history);
    let cfg = Compaction { chunk_tokens: 4_000, keep: 1, effort: None };
    let recall = Some("Search them with rebuild_conversation_search.");
    let out = compact_with(&history, cfg, limit, recall, &mut |_| Ok("Goal: notes app.".into()), &mut |_| {}).unwrap();
    assert!(!out.replaced.is_empty());
    // Neighbours from one side may be joined into one message; their blocks are as they were.
    let blocks = |h: &[Msg]| h.iter().flat_map(|m| m.blocks.clone()).collect::<Vec<_>>();
    let (before, after) = (blocks(&history), blocks(&out.history));
    for b in blocks(&out.replaced) {
        assert!(before.contains(&b), "word for word: {b:?}");
        assert!(!after.contains(&b), "replaced: {b:?}");
    }
    let mut again = out.history.clone();
    again.extend(build(40).into_iter().skip(1));
    let limit = estimate_tokens(&again);
    let twice = compact_with(&again, cfg, limit, recall, &mut |_| Ok("Goal: notes app.".into()), &mut |_| {}).unwrap();
    let told: usize = twice.history.iter().map(|m| m.text().matches("rebuild_conversation_search").count()).sum();
    assert_eq!(told, 1);
    assert!(twice.replaced.iter().all(|m| !m.text().contains(NOTES_PREFIX)), "earlier notes aren't archived as messages");
    // Without a kept conversation, nothing is said about one.
    let plain = compact(&history, cfg, estimate_tokens(&history), &mut |_| Ok("Goal: notes app.".into()), &mut |_| {}).unwrap();
    assert!(!plain.history.iter().any(|m| m.text().contains("rebuild_conversation_search")));
}

#[test]
fn a_request_in_the_middle_is_kept_word_for_word_when_it_is_among_the_last() {
    let history = build(40);
    let mut model = Notes { seen: Vec::new(), words: 5 };
    let cfg = Compaction { chunk_tokens: 4_000, keep: 2, effort: None };
    let out = compact(&history, cfg, estimate_tokens(&history), &mut |a| model.ask(a), &mut |_| {}).unwrap();
    let notes = out.history.iter().map(Msg::text).find(|t| t.contains(NOTES_OPEN)).unwrap();
    assert!(notes.contains(&format!("{PROMPT_OPEN}\nAlso add a dark theme\n{PROMPT_CLOSE}")), "{notes}");
    assert_shape(&out.history);
}

#[test]
fn notes_too_long_for_a_quarter_get_a_second_pass() {
    let history = build(40);
    let limit = estimate_tokens(&history);
    let mut calls = 0;
    let mut ask = |a: Ask<'_>| -> Result<String, ToolError> {
        calls += 1;
        // Long notes until asked to shorten them.
        Ok(if a.prompt.contains("too long") { "Goal: a notes app. Files: app/src/part0.rs".into() } else { "word ".repeat(20_000) })
    };
    let out = compact(&history, Compaction { chunk_tokens: 4_000, keep: 1, effort: None }, limit, &mut ask, &mut |_| {}).unwrap();
    assert_eq!(out.passes, 2);
    assert!(out.after <= limit / 4);
    assert_shape(&out.history);
}

#[test]
fn notes_still_too_long_after_two_passes_are_refused() {
    let history = build(40);
    let limit = estimate_tokens(&history);
    let err =
        compact(&history, Compaction { chunk_tokens: 4_000, keep: 1, effort: None }, limit, &mut |_| Ok("word ".repeat(20_000)), &mut |_| {}).unwrap_err();
    assert!(matches!(err, CompactError::StillTooLarge { .. }), "{err:?}");
}

#[test]
fn compacting_again_reads_the_earlier_notes_instead_of_keeping_them_twice() {
    let history = build(40);
    let limit = estimate_tokens(&history);
    let cfg = Compaction { chunk_tokens: 4_000, keep: 1, effort: None };
    let first = compact(&history, cfg, limit, &mut |_| Ok("FIRST NOTES app/src/part3.rs".into()), &mut |_| {}).unwrap();
    let mut longer = first.history.clone();
    for i in 100..140 {
        longer.push(call(&format!("c{i}"), &format!("app/src/part{i}.rs")));
        longer.push(result(&format!("c{i}"), 2000));
    }
    longer.push(reply("Done again."));
    longer.push(prompt("Next step"));
    let mut seen = Vec::new();
    let second = compact(
        &longer,
        cfg,
        estimate_tokens(&longer),
        &mut |a| {
            seen.push(a.prompt.to_string());
            Ok("SECOND NOTES".into())
        },
        &mut |_| {},
    )
    .unwrap();
    assert!(seen[0].contains("FIRST NOTES app/src/part3.rs"), "the earlier notes are the starting notes");
    let all: String = second.history.iter().map(Msg::text).collect();
    assert!(!all.contains("FIRST NOTES") && all.contains("SECOND NOTES"), "{all}");
    assert_eq!(all.matches(NOTES_OPEN).count(), 1);
    assert_shape(&second.history);
}

fn checklist(id: &str, done: usize) -> Vec<Msg> {
    let steps = ["Read the original's code", "Convert the pictures", "Write the rules sheet", "Build the game"];
    let todos: Vec<Value> = steps
        .iter()
        .enumerate()
        .map(|(i, s)| json!({"content": s, "activeForm": format!("Doing: {s}"), "status": if i < done { "completed" } else if i == done { "in_progress" } else { "pending" }}))
        .collect();
    vec![
        Msg { role: Speaker::Assistant, blocks: vec![Block::ToolUse { id: id.into(), name: "build_checklist".into(), input: json!({"todos": todos}) }] },
        result(id, 20),
    ]
}

fn kept_checklist(history: &[Msg]) -> Vec<Value> {
    let all: String = history.iter().map(Msg::text).collect();
    all.split(CHECKLIST_OPEN).skip(1).map(|s| serde_json::from_str(s.split(CHECKLIST_CLOSE).next().unwrap().trim()).unwrap()).collect()
}

/// A live build's plan sat in the part that was compacted: notes lose a checklist's steps and
/// their status, and the builder carried on without its plan. The latest checklist is kept word
/// for word, ready to send again, through any number of compactions, and only the newest.
#[test]
fn the_builders_latest_checklist_is_kept_word_for_word_through_compactions() {
    let mut history = build(40);
    let early = checklist("plan1", 0);
    let late = checklist("plan2", 1);
    history.splice(2..2, early.clone());
    history.splice(30..30, late.clone());
    let cfg = Compaction { chunk_tokens: 4_000, keep: 1, effort: None };
    let input = |m: &Msg| match &m.blocks[0] {
        Block::ToolUse { input, .. } => input.clone(),
        other => panic!("{other:?}"),
    };
    let first = compact(&history, cfg, estimate_tokens(&history), &mut |_| Ok("NOTES".into()), &mut |_| {}).unwrap();
    assert_shape(&first.history);
    assert_eq!(kept_checklist(&first.history), [input(&late[0])], "the newest, exactly as sent, once");
    let notes = first.history.iter().map(Msg::text).find(|t| t.contains(CHECKLIST_OPEN)).unwrap();
    assert!(notes.contains("call build_checklist again"), "{notes}");

    // Compacting again with no newer checklist keeps the same one, once.
    let mut longer = first.history.clone();
    for i in 100..140 {
        longer.push(call(&format!("c{i}"), &format!("app/src/part{i}.rs")));
        longer.push(result(&format!("c{i}"), 2000));
    }
    longer.push(reply("Done again."));
    longer.push(prompt("Next step"));
    let second = compact(&longer, cfg, estimate_tokens(&longer), &mut |_| Ok("NOTES 2".into()), &mut |_| {}).unwrap();
    assert_eq!(kept_checklist(&second.history), [input(&late[0])]);

    // A newer one in the part replaced takes its place.
    let newest = checklist("plan3", 3);
    let mut again = second.history.clone();
    again.extend(newest.clone());
    for i in 200..240 {
        again.push(call(&format!("c{i}"), &format!("app/src/part{i}.rs")));
        again.push(result(&format!("c{i}"), 2000));
    }
    again.push(reply("Nearly there."));
    again.push(prompt("Keep going"));
    let third = compact(&again, cfg, estimate_tokens(&again), &mut |_| Ok("NOTES 3".into()), &mut |_| {}).unwrap();
    assert_eq!(kept_checklist(&third.history), [input(&newest[0])]);
    assert_shape(&third.history);
}

/// A checklist still in the kept tail isn't copied into the notes as well.
#[test]
fn a_checklist_in_the_kept_tail_is_not_repeated_in_the_notes() {
    let mut history = build(40);
    history.splice(2..2, checklist("plan1", 0));
    let n = history.len();
    // The last answer (kept with keep = 1) sets the checklist, before the person's last request.
    history.splice(n - 2..n - 1, checklist("plan2", 2));
    let cfg = Compaction { chunk_tokens: 4_000, keep: 1, effort: None };
    let out = compact(&history, cfg, estimate_tokens(&history), &mut |_| Ok("NOTES".into()), &mut |_| {}).unwrap();
    assert_shape(&out.history);
    assert!(kept_checklist(&out.history).is_empty());
    assert!(out.history.iter().any(|m| m.blocks.iter().any(|b| matches!(b, Block::ToolUse { id, .. } if id == "plan2"))));
}

#[test]
fn the_checklist_tools_exist() {
    let registry = craft_anything_engine::Registry::with_all_tools();
    assert!(registry.get(CHECKLIST_TOOLS[0]).is_some(), "build_checklist was renamed: update CHECKLIST_TOOLS");
}

#[test]
fn a_failed_or_empty_answer_is_an_error() {
    let history = build(20);
    let limit = estimate_tokens(&history);
    let cfg = Compaction { chunk_tokens: 4_000, keep: 1, effort: None };
    let err = compact(&history, cfg, limit, &mut |_| Err(ToolError::internal("server down")), &mut |_| {}).unwrap_err();
    assert!(matches!(&err, CompactError::Model(e) if e.message == "server down"));
    assert!(err.to_tool_error("GMK", limit).message.contains("server down"));
    let err = compact(&history, cfg, limit, &mut |_| Ok("  ".into()), &mut |_| {}).unwrap_err();
    assert!(matches!(err, CompactError::Model(_)));
}

#[test]
fn a_plan_keeps_each_call_with_its_results() {
    // prompt, call, result, call, result, reply, prompt
    let h = vec![prompt("go"), call("a", "x"), result("a", 10), call("b", "y"), result("b", 10), reply("done"), prompt("more")];
    let p = plan(&h, 1).unwrap();
    assert_eq!(p.head, 3, "the first answer is a call: its results stay with it");
    assert_eq!(p.tail, 5, "from the last answer on");
    let h = vec![prompt("go"), call("a", "x"), result("a", 10), call("b", "y"), result("b", 10)];
    assert_eq!(plan(&h, 1), None, "the first and the last answers leave nothing between");
    assert_eq!(plan(&h, 0), Some(Plan { head: 0, tail: 5 }));
}

#[test]
fn chunks_cover_the_text_overlap_and_never_split_a_character() {
    let text = "é".repeat(500) + &"line\n".repeat(200);
    let parts = chunks(&text, 101);
    assert!(parts.len() > 10);
    assert!(parts.first().unwrap().starts_with('é') && text.ends_with(parts.last().unwrap()));
    // Each piece is a slice of the text: where it starts is where its bytes are.
    let mut covered = 0usize;
    for (i, p) in parts.iter().enumerate() {
        let at = p.as_ptr() as usize - text.as_ptr() as usize;
        assert!(at <= covered, "no gap before piece {i}");
        if i > 0 {
            assert!(at < covered, "piece {i} starts inside the one before");
        }
        covered = at + p.len();
    }
    assert_eq!(covered, text.len());
    assert_eq!(chunks("", 10), Vec::<&str>::new());
}

#[test]
fn the_options_turn_it_on_with_defaults() {
    assert_eq!(Compaction::from_options(&BackendOptions::default()), None);
    let on = BackendOptions { auto_compact: Some(true), ..Default::default() };
    assert_eq!(Compaction::from_options(&on), Some(Compaction { chunk_tokens: DEFAULT_CHUNK_TOKENS, keep: DEFAULT_KEEP, effort: None }));
    let set = BackendOptions { auto_compact: Some(true), compact_chunk_tokens: Some(10), compact_keep: Some(0), ..Default::default() };
    assert_eq!(Compaction::from_options(&set), Some(Compaction { chunk_tokens: MIN_CHUNK_TOKENS, keep: 0, effort: None }));
}

/// The xv6 build resumed with no checklist in memory, so the long-step reminder couldn't start
/// counting until the builder updated it, perhaps an hour later. The kept conversation has it: in
/// its last checklist call (direct or through call_tool), or in a compaction's notes.
#[test]
fn a_resumed_conversation_gives_back_its_latest_checklist() {
    let todo = |c: &str, s: &str| json!({"content": c, "status": s});
    let checklist = |name: &str, input: Value| Msg { role: Speaker::Assistant, blocks: vec![Block::ToolUse { id: "c".into(), name: name.into(), input }] };
    let old = checklist("build_checklist", json!({"todos": [todo("Write the kernel", "in_progress")]}));
    let newer = checklist(
        "call_tool",
        json!({"tool": "build_checklist", "arguments": {"todos": [todo("Write the kernel", "completed"), todo("Boot to the shell", "in_progress")]}}),
    );
    let got = checklist_of(&[prompt("build it"), old.clone(), reply("ok"), newer]);
    assert_eq!(got, [("Write the kernel".to_string(), "completed".to_string()), ("Boot to the shell".into(), "in_progress".into())]);
    assert_eq!(checklist_of(&[old])[0].1, "in_progress");
    // After a compaction the checklist is in the notes, word for word.
    let notes = format!("Notes so far.\n{CHECKLIST_OPEN}\n{}\n{CHECKLIST_CLOSE}\nCarry on.", json!({"todos": [todo("Run the commands", "in_progress")]}));
    assert_eq!(checklist_of(&[Msg::user_text(notes), reply("ok")]), [("Run the commands".to_string(), "in_progress".to_string())]);
    assert!(checklist_of(&[prompt("build it"), reply("ok")]).is_empty());
    assert!(checklist_of(&[Msg::user_text(format!("{CHECKLIST_OPEN} not json {CHECKLIST_CLOSE}"))]).is_empty());
}

/// Too much kept word for word no longer stops a run: it keeps less, and the advice for when
/// nothing fits still names the setting.
#[test]
fn keeping_too_much_word_for_word_keeps_less_rather_than_stopping() {
    let history = build(40);
    // The last ten answers and their results are more than a quarter of a limit this small.
    let limit = estimate_tokens(&history) / 2;
    let mut asked = 0;
    let out = compact(
        &history,
        Compaction { chunk_tokens: 4_000, keep: 10, effort: None },
        limit,
        &mut |_| {
            asked += 1;
            Ok("Goal: notes app.".into())
        },
        &mut |_| {},
    )
    .unwrap();
    assert!(asked > 0);
    assert_shape(&out.history);
    assert!(out.after <= limit / 4, "{} of {}", out.after, limit / 4);
    assert_eq!(out.before, estimate_tokens(&history), "measured on the conversation as it was");
    let shown = CompactError::Preserved { kept: 9_000, target: 5_000, keep: 10 }.to_tool_error("GMK", 20_000);
    assert!(shown.message.contains("compact_keep = 10"), "{}", shown.message);
    assert!(shown.remediation.unwrap().contains("set it to 0"));
}

/// The xv6 revision: the newest result (a 15 KB standards file, a page of lint findings) is in
/// the tail kept word for word and alone fills the quarter; it's cut to its start, with how to
/// get the rest, and the run goes on.
#[test]
fn a_long_result_kept_word_for_word_is_cut_to_fit_before_anything_else() {
    let mut history = build(10);
    history.push(call("s1", "CODE-STANDARDS.md"));
    history.push(result("s1", 60_000));
    let limit = 40_000;
    let out = compact(&history, Compaction { chunk_tokens: 4_000, keep: 2, effort: None }, limit, &mut |_| Ok("Goal: notes app.".into()), &mut |_| {}).unwrap();
    assert_shape(&out.history);
    assert!(out.after <= limit / 4);
    let kept = out.history.iter().flat_map(|m| &m.blocks).find_map(|b| match b {
        Block::ToolResult { tool_use_id, content, .. } if tool_use_id == "s1" => Some(content.clone()),
        _ => None,
    });
    let kept = kept.expect("the newest result stays in the conversation");
    assert!(kept.starts_with(&"r".repeat(SHORT_RESULT_CHARS)) && kept.contains("cut from 60000 characters") && kept.contains("for the rest"), "{kept:.80}");
    // Results under the cut are left as they were.
    assert_eq!(shorten_results(&build(2), SHORT_RESULT_CHARS), build(2));
}
