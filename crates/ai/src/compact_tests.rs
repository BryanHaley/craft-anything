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
    assert!(out.after <= limit / TARGET_DIVISOR, "{} of {limit}", out.after);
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

/// The loop's reminders ride beside tool results (and its asks to carry on come as messages of
/// their own); kept as "the person's requests" they pushed the System 6 person's own requests out
/// of the notes, and the builder read its reminders back as what the person asked. Only the
/// person's words are kept: their requests and the notes they added during a step.
#[test]
fn the_loops_reminders_are_not_kept_as_the_persons_requests() {
    let reminders = [
        // As the loop sends them now, and as it sent them before they were marked.
        format!("{}{}", crate::agent::REMINDER_START, crate::agent::study_nudge_text("app/")),
        "It's been 62 minutes since you last updated your checklist. Update it with build_checklist (what's done, what's next), or, if it's still right, say in one line where you are on it. Then resume where you left off.".to_string(),
        "That's 40 tool calls in a row without writing anything in app/. Write what you've learned and the questions still open to scratch/FACTS.md.".to_string(),
    ];
    let mut history = build(40);
    let person_note = crate::rebuild::notes::context(&["Make it work like the original, not only look like it".into()]).unwrap();
    for (i, m) in history.iter_mut().enumerate() {
        if has_results(m) {
            m.blocks.push(Block::Text { text: reminders[i % 3].clone() });
            if i == 31 {
                m.blocks.push(Block::Text { text: person_note.clone() });
            }
            // Pictures the builder looked at, each named before it.
            if (33..=41).contains(&i) {
                m.blocks.push(Block::Text { text: format!("bin/shot{i}.png:") });
                m.blocks.push(Block::Image { media_type: "image/png".into(), name: format!("bin/shot{i}.png"), data: String::new() });
            }
        }
    }
    // The oldest picture becomes a line naming it.
    assert_eq!(crate::context::keep_recent_pictures(&mut history), 1);
    // A cut-off answer and the loop's ask to carry on, after the second request's answer.
    let at = history.iter().position(|m| m.text() == "Adding the dark theme.").unwrap() + 1;
    history.insert(at, prompt(crate::agent::CUT_OFF_NOTE));
    history.insert(at + 1, reply("Carrying on."));
    let cfg = Compaction { chunk_tokens: 4_000, keep: 3, effort: None };
    let not_a_reminder = |kept: &[String]| {
        for r in kept {
            assert!(
                !r.contains("tool calls in a row") && !r.contains("since you last updated") && r != crate::agent::CUT_OFF_NOTE,
                "a reminder kept as a request: {r}"
            );
            assert!(!r.contains(".png"), "a picture's name kept as a request: {r}");
        }
    };
    let out = compact(&history, cfg, estimate_tokens(&history), &mut |_| Ok("Goal: notes app.".into()), &mut |_| {}).unwrap();
    let notes = out.history.iter().map(Msg::text).find(|t| t.contains(NOTES_OPEN)).unwrap();
    let kept = read_notes(&notes).1.requests;
    assert!(kept.iter().any(|r| r == "Also add a dark theme"), "{kept:?}");
    assert!(kept.iter().any(|r| r.contains("Make it work like the original")), "the person's note from a step: {kept:?}");
    not_a_reminder(&kept);
    assert_shape(&out.history);

    // Notes made before reminders were told apart hold them as requests: the next compaction
    // drops them, and a request of the person's that happens to start like one stays.
    // (as the System 6 notes held them, with two pictures' names)
    let mut old_requests = reminders[1..].to_vec();
    old_requests.push("bin/tb8.png:[The picture bin/tb8.png was shown here; read it again to look at it.]".into());
    old_requests.push("bin/vbar2.png:".into());
    let old = notes_text("Goal: notes app.", &Verbatim { requests: old_requests, checklist: None, recall: None });
    let mut again = vec![prompt("Build a notes app in Rust"), reply("Starting."), prompt(&old), reply("Carrying on.")];
    again.extend(build(40).into_iter().skip(2));
    again.insert(40, prompt("That's great, now add tags"));
    again.insert(41, reply("Adding tags."));
    let out = compact(&again, cfg, estimate_tokens(&again), &mut |_| Ok("Goal: notes app.".into()), &mut |_| {}).unwrap();
    let notes = out.history.iter().map(Msg::text).find(|t| t.contains(NOTES_OPEN)).unwrap();
    let kept = read_notes(&notes).1.requests;
    not_a_reminder(&kept);
    assert!(kept.iter().any(|r| r == "That's great, now add tags"), "{kept:?}");
}

/// The reminders the loop adds say they're its own, so a builder doesn't read them as the person.
/// Each restart sends the same "carry on" message; in the System 6 notes its two copies took both
/// places kept for the latest requests, and the person's own request before them was lost.
#[test]
fn the_same_request_twice_is_kept_once_and_leaves_room_for_another() {
    let resume = "Your last run stopped before it finished. Pick up where you left off.";
    let mut history = build(40);
    // build(40): the dark theme request sits at 42; restarts at 70 and 60, then one before it at 20.
    history.insert(70, prompt(resume));
    history.insert(71, reply("Carrying on."));
    history.insert(60, prompt(resume));
    history.insert(61, reply("Carrying on."));
    history.insert(20, prompt(resume));
    history.insert(21, reply("Carrying on."));
    let cfg = Compaction { chunk_tokens: 4_000, keep: 2, effort: None };
    let out = compact(&history, cfg, estimate_tokens(&history), &mut |_| Ok("Goal: notes app.".into()), &mut |_| {}).unwrap();
    let notes = out.history.iter().map(Msg::text).find(|t| t.contains(NOTES_OPEN)).unwrap();
    let kept = read_notes(&notes).1.requests;
    assert_eq!(kept.iter().filter(|r| r.as_str() == resume).count(), 1, "{kept:?}");
    assert!(kept.iter().any(|r| r == "Also add a dark theme"), "{kept:?}");
}

/// Notes from before a restart's words were checked hold them twice in one request; they count as
/// the same request said once.
#[test]
fn a_request_repeated_inside_itself_is_kept_once() {
    let resume = "Your last run stopped before it finished. Pick up where you left off.";
    assert_eq!(once(resume.repeat(2)), resume);
    assert_eq!(once(resume.to_string()), resume);
    assert_eq!(once("aab".into()), "aab");
    assert_eq!(once("éé".into()), "é");
    assert_eq!(once(String::new()), "");
    let old = notes_text("Goal: notes app.", &Verbatim { requests: vec![resume.repeat(2), resume.into()], checklist: None, recall: None });
    let mut history = vec![prompt("Build a notes app in Rust"), reply("Starting."), prompt(&old), reply("Carrying on.")];
    history.extend(build(40).into_iter().skip(2));
    let cfg = Compaction { chunk_tokens: 4_000, keep: 3, effort: None };
    let out = compact(&history, cfg, estimate_tokens(&history), &mut |_| Ok("Goal: notes app.".into()), &mut |_| {}).unwrap();
    let notes = out.history.iter().map(Msg::text).find(|t| t.contains(NOTES_OPEN)).unwrap();
    let kept = read_notes(&notes).1.requests;
    assert_eq!(kept.iter().filter(|r| r.contains("Your last run stopped")).count(), 1, "{kept:?}");
    assert!(kept.iter().all(|r| r.matches("Your last run stopped").count() <= 1), "{kept:?}");
}

#[test]
fn every_reminder_the_loop_sends_is_marked_as_its_own() {
    for text in [
        crate::agent::study_nudge_text("app/"),
        crate::agent::facts_reminder(None, crate::compact::REFERENCE_LIMIT),
        crate::agent::facts_reminder(Some(crate::agent::LARGE_FACTS_CHARS), crate::compact::REFERENCE_LIMIT),
    ] {
        let marked = format!("{}{text}", crate::agent::REMINDER_START);
        assert!(crate::agent::is_loop_text(&marked));
        assert!(crate::agent::is_loop_text(&text), "a reminder from before the mark: {text}");
    }
    for note in crate::agent::LOOP_NOTES {
        assert!(crate::agent::is_loop_text(note));
    }
    assert!(!crate::agent::is_loop_text("That's great, now add tags"));
    // A picture's name and the line it became are the loop's; what the person says about one isn't.
    assert!(crate::context::is_picture_line("bin/vbar2.png:"));
    assert!(crate::context::is_picture_line("bin/tb8.png:[The picture bin/tb8.png was shown here; read it again to look at it.]"));
    assert!(!crate::context::is_picture_line("Look at bin/tb8.png:"));
    assert!(!crate::context::is_picture_line("Note:"));
    assert!(!crate::agent::is_loop_text(&crate::rebuild::notes::context(&["Make it work".into()]).unwrap()));
}

#[test]
fn notes_too_long_for_a_third_get_a_second_pass() {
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
    assert!(out.after <= limit / TARGET_DIVISOR);
    assert_shape(&out.history);
}

/// The System 6 builder's numbers: a 120,000-token limit, about 30,000 characters kept beside the
/// notes (the facts, hypotheses and checklist) and 53,000 characters of notes, which its model
/// can't shorten. Within a quarter of the limit they never fit and every compaction merged them,
/// 4-13 minutes each; within a third, a new part's notes are added with no merge.
#[test]
fn a_local_models_long_notes_fit_beside_what_is_kept_with_no_merge() {
    let cfg = Compaction { chunk_tokens: 64_000, keep: 2, effort: None };
    let recall = format!("Your facts: {}", "f".repeat(30_000));
    let earlier = format!("NOTES {}", "n".repeat(53_000));
    let first = compact_with(&build(40), cfg, 1_000_000, Some(&recall), &mut |_| Ok(earlier.clone()), &mut |_| {}).unwrap();
    let mut longer = grown(&first, 100);
    // The last answer read 15 files of 2,000 characters each (under the cut): kept word for word.
    let ids: Vec<String> = (0..15).map(|i| format!("t{i}")).collect();
    longer.push(Msg {
        role: Speaker::Assistant,
        blocks: ids
            .iter()
            .map(|id| Block::ToolUse { id: id.clone(), name: "build_file_read".into(), input: json!({"path": format!("src/{id}.rs")}) })
            .collect(),
    });
    longer.push(Msg {
        role: Speaker::User,
        blocks: ids.iter().map(|id| Block::ToolResult { tool_use_id: id.clone(), content: "r".repeat(2_000), is_error: false }).collect(),
    });
    let mut merges = 0;
    let out = compact_with(
        &longer,
        cfg,
        120_000,
        Some(&recall),
        &mut |a| {
            merges += usize::from(a.prompt.contains("too long"));
            Ok(format!("NEW {}", "m".repeat(5_000)))
        },
        &mut |_| {},
    )
    .unwrap();
    assert_eq!((merges, out.passes), (0, 1));
    let all: String = out.history.iter().map(Msg::text).collect();
    assert!(all.contains("NOTES") && all.contains("NEW"));
}

#[test]
fn notes_still_too_long_after_two_passes_are_refused() {
    let history = build(40);
    let limit = estimate_tokens(&history);
    let mut shortenings = 0;
    let err = compact(
        &history,
        Compaction { chunk_tokens: 4_000, keep: 1, effort: None },
        limit,
        &mut |a| {
            shortenings += usize::from(a.prompt.contains("too long"));
            Ok("word ".repeat(20_000))
        },
        &mut |_| {},
    )
    .unwrap_err();
    assert!(matches!(err, CompactError::StillTooLarge { .. }), "{err:?}");
    // The System 6 builder's two shortenings each came back 17,000 tokens, no shorter: one that
    // didn't shorten isn't asked for again: one an attempt (as it is, with long texts cut, and
    // keeping none), and keeping one message isn't tried twice.
    assert_eq!(shortenings, 3);
}

/// The System 6 builder's new notes came to 4,479 tokens for a budget of 3,000, just too long to
/// fit, and it merged (2.5 minutes, longer than before) and then started again with the results
/// cut. When cutting the long results kept at the end makes them fit, that's done instead, in the
/// same attempt, with no merge.
#[test]
fn new_notes_over_their_budget_fit_by_cutting_the_kept_results_not_by_merging() {
    let cfg = Compaction { chunk_tokens: 4_000, keep: 1, effort: None };
    let mut longer = build(40);
    longer.push(call("big", "scratch/mathblock.txt"));
    longer.push(result("big", 60_000));
    let overshoot = format!("NEW NOTES {}", "y".repeat(4 * (MAX_NEW_NOTES_TOKENS as usize) * 3));
    let run = |limit: u64, asked: &mut Vec<String>| {
        compact_with(
            &longer,
            cfg,
            limit,
            None,
            &mut |a| {
                asked.push(a.prompt.to_string());
                Ok(if a.prompt.contains("too long") { "MERGED".into() } else { overshoot.clone() })
            },
            &mut |_| {},
        )
    };
    // A limit where the notes fit only once the result is cut, and room was thought to be there.
    let limit = (20_000..400_000)
        .step_by(250)
        .find(|&l| {
            let mut asked = Vec::new();
            room_for_new_notes(&longer, cfg, l, None) == Some(true)
                && run(l, &mut asked).is_ok_and(|o| o.history.iter().any(|m| m.text().contains("NEW NOTES")))
        })
        .expect("such a limit");
    let mut asked = Vec::new();
    let out = run(limit, &mut asked).unwrap();
    assert_eq!(out.passes, 1, "no merge");
    assert!(asked.iter().all(|p| !p.contains("too long")), "no merge was asked for");
    assert_eq!(asked.len(), out.chunks, "each part asked once");
    let kept = out.history.iter().flat_map(|m| &m.blocks).find_map(|b| match b {
        Block::ToolResult { tool_use_id, content, .. } if tool_use_id == "big" => Some(content.clone()),
        _ => None,
    });
    assert!(kept.unwrap().contains("cut from 60000 characters"));
}

/// The notes a shortening request was given, as a model that can't shorten them answers.
fn same_notes(prompt: &str) -> String {
    prompt.split(NOTES_OPEN).nth(1).and_then(|s| s.split(NOTES_CLOSE).next()).unwrap_or_default().trim().to_string()
}

/// The System 6 builder's merges came back longer than the notes they merged, so notes that are
/// only added to would one day not fit and stop the build. When a merge doesn't shorten them, the
/// notes stay as they were and their oldest later sections move to the archive (the replaced
/// messages) until the rest fits; the first set and the newest section stay.
#[test]
fn when_a_merge_cannot_shorten_the_notes_the_oldest_sections_move_out() {
    let cfg = Compaction { chunk_tokens: 4_000, keep: 1, effort: None };
    let history = build(40);
    let filler = |n: usize| "x".repeat(n);
    let roomy = estimate_tokens(&history) * 8;
    let mut current = compact(&history, cfg, roomy, &mut |_| Ok(format!("BASE {}", filler(2_000))), &mut |_| {}).unwrap();
    for n in 1..=2 {
        let longer = grown(&current, 100 * n);
        current = compact(&longer, cfg, roomy, &mut |_| Ok(format!("SECTION {n} {}", filler(4_000))), &mut |_| {}).unwrap();
    }
    let longer = grown(&current, 300);
    let mut ask = |a: Ask<'_>| -> Result<String, ToolError> {
        Ok(if a.prompt.contains("too long") { same_notes(a.prompt) } else { format!("NEWEST {}", filler(4_000)) })
    };
    // A limit that holds the first set and the newest section, and not every section.
    let found = (2_000..200_000).step_by(250).find_map(|l| match compact(&longer, cfg, l, &mut ask, &mut |_| {}) {
        Ok(out) if out.passes == 2 && out.replaced.iter().any(|m| m.text().contains("SECTION 1")) => Some((l, out)),
        _ => None,
    });
    let (limit, out) = found.expect("a limit where the oldest section has to move");
    // The next compaction that doesn't fit moves a section out at once: the System 6 builder paid
    // 2.75 minutes a compaction for merges that came back longer.
    let mut merges = 0;
    let next = compact(
        &grown(&out, 400),
        cfg,
        limit,
        &mut |a| {
            merges += usize::from(a.prompt.contains("too long"));
            Ok(if a.prompt.contains("too long") { same_notes(a.prompt) } else { format!("NEWER {}", filler(4_000)) })
        },
        &mut |_| {},
    )
    .unwrap();
    assert_eq!((merges, next.passes), (0, 1), "no merge asked for again");
    let all_next: String = next.history.iter().map(Msg::text).collect();
    assert!(all_next.contains("BASE") && all_next.contains("NEWER") && !all_next.contains("NEWEST"), "{all_next:.400}");
    assert!(next.replaced.iter().any(|m| m.text().contains("NEWEST")), "moved to the archive");
    let all: String = out.history.iter().map(Msg::text).collect();
    assert!(all.contains("BASE") && all.contains("NEWEST") && !all.contains("SECTION 1"), "{all:.400}");
    assert!(all.contains("older section(s) of these notes were moved out"), "{all:.400}");
    let moved: String = out.replaced.iter().map(Msg::text).collect();
    assert!(moved.contains("SECTION 1") && !moved.contains("BASE") && !moved.contains("NEWEST"), "{moved:.300}");
    assert_shape(&out.history);
    // Notes with no later sections can't be helped this way.
    assert_eq!(without_oldest_sections("ONE SET", |_| true), None);
    assert_eq!(without_oldest_sections(&format!("A\n\n{LATER_NOTES}\nB"), |_| true), None, "the newest section always stays");
}

/// The System 6 builder's compaction wrote its notes, then two shortened sets that came back no
/// shorter, and only then cut the long results it kept and started again: 8 minutes. When the
/// earlier notes and a new part's can't fit beside what's kept, the results are cut first, before
/// the model is asked anything.
#[test]
fn long_results_are_cut_first_when_the_notes_cannot_fit_beside_them() {
    let cfg = Compaction { chunk_tokens: 4_000, keep: 1, effort: None };
    let history = build(40);
    let earlier = format!("EARLIER {}", "detail ".repeat(4_000));
    let first = compact(&history, cfg, estimate_tokens(&history) * 4, &mut |_| Ok(earlier.clone()), &mut |_| {}).unwrap();
    let mut longer = grown(&first, 100);
    longer.push(call("big", "scratch/fltdis10.txt"));
    longer.push(result("big", 60_000));
    let shortened = shorten_results(&longer, SHORT_RESULT_CHARS);
    // A limit with room once the result is cut, and not before.
    let limit = (20_000..400_000)
        .step_by(500)
        .find(|&l| room_for_new_notes(&longer, cfg, l, None) == Some(false) && room_for_new_notes(&shortened, cfg, l, None) == Some(true))
        .expect("such a limit");
    let mut asked = Vec::new();
    let out = compact_with(
        &longer,
        cfg,
        limit,
        None,
        &mut |a| {
            asked.push(a.prompt.to_string());
            Ok("NEW NOTES".into())
        },
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(out.passes, 1, "no shortening pass");
    assert_eq!(asked.len(), out.chunks, "each part asked once: {}", asked.len());
    let kept = out.history.iter().flat_map(|m| &m.blocks).find_map(|b| match b {
        Block::ToolResult { tool_use_id, content, .. } if tool_use_id == "big" => Some(content.clone()),
        _ => None,
    });
    assert!(kept.expect("the newest result stays").contains("cut from 60000 characters"));
    assert_eq!(out.before, estimate_tokens(&longer));
    let all: String = out.history.iter().map(Msg::text).collect();
    assert!(all.contains("EARLIER") && all.contains("NEW NOTES"));
    // With room, nothing is cut.
    let roomy = compact_with(&longer, cfg, limit * 4, None, &mut |_| Ok("NEW NOTES".into()), &mut |_| {}).unwrap();
    assert!(
        roomy
            .history
            .iter()
            .flat_map(|m| &m.blocks)
            .any(|b| matches!(b, Block::ToolResult { tool_use_id, content, .. } if tool_use_id == "big" && content.len() == 60_000))
    );
}

/// `history` after `first` compacted it, grown by 40 more writes.
fn grown(first: &Compacted, from: usize) -> Vec<Msg> {
    let mut longer = first.history.clone();
    for i in from..from + 40 {
        longer.push(call(&format!("c{i}"), &format!("app/src/part{i}.rs")));
        longer.push(result(&format!("c{i}"), 2000));
    }
    longer.push(reply("Done again."));
    longer.push(prompt("Next step"));
    longer
}

/// The System 6 builder's local model rewrote all its notes at every compaction, 22,000-25,000
/// tokens each, 6-10 minutes, most of it notes it already had. The earlier notes now stay as they
/// are, word for word; the model is shown them and writes notes on the new part only, which go
/// after them, in one notes message.
#[test]
fn compacting_again_keeps_the_earlier_notes_and_adds_notes_on_the_new_part() {
    let history = build(40);
    let limit = estimate_tokens(&history);
    let cfg = Compaction { chunk_tokens: 4_000, keep: 1, effort: None };
    let first = compact(&history, cfg, limit, &mut |_| Ok("FIRST NOTES app/src/part3.rs".into()), &mut |_| {}).unwrap();
    let longer = grown(&first, 100);
    let mut seen = Vec::new();
    let second = compact(
        &longer,
        cfg,
        estimate_tokens(&longer),
        &mut |a| {
            seen.push(format!("{}\n---\n{}", a.system, a.prompt));
            Ok("SECOND NOTES".into())
        },
        &mut |_| {},
    )
    .unwrap();
    assert!(seen.iter().all(|r| r.contains("FIRST NOTES app/src/part3.rs")), "the earlier notes are shown");
    assert!(seen.iter().all(|r| r.contains("notes on the next part of the conversation only") && r.contains("don't repeat")), "{seen:?}");
    assert!(seen.iter().all(|r| !r.contains("complete updated notes")), "no rewrite is asked for");
    let all: String = second.history.iter().map(Msg::text).collect();
    let (first_at, later_at, second_at) =
        (all.find("FIRST NOTES app/src/part3.rs").unwrap(), all.find(LATER_NOTES).unwrap(), all.find("SECOND NOTES").unwrap());
    assert!(first_at < later_at && later_at < second_at, "{all}");
    assert_eq!(all.matches(NOTES_OPEN).count(), 1);
    assert_eq!(second.passes, 1);
    assert_shape(&second.history);
    // A third time: both earlier sets stay, in order.
    let third = compact(&grown(&second, 200), cfg, estimate_tokens(&grown(&second, 200)), &mut |_| Ok("THIRD NOTES".into()), &mut |_| {}).unwrap();
    let all: String = third.history.iter().map(Msg::text).collect();
    let order: Vec<usize> = ["FIRST NOTES", "SECOND NOTES", "THIRD NOTES"].iter().map(|n| all.find(n).unwrap()).collect();
    assert!(order.windows(2).all(|w| w[0] < w[1]) && all.matches(LATER_NOTES).count() == 2, "{all}");
}

/// After [`MERGE_AFTER`] compactions have added to the notes they're merged into one set, newest
/// winning. The System 6 builder's merge came back longer than asked (34,500 characters for
/// 22,000); a long merge isn't merged again at the next compaction, as a size cap alone would.
#[test]
fn notes_added_to_four_times_are_merged_into_one_set_and_a_long_merge_stays() {
    let history = build(40);
    let cfg = Compaction { chunk_tokens: 4_000, keep: 1, effort: None };
    // A limit with room for long notes, so only the count asks for the merge.
    let limit = estimate_tokens(&history) * 8;
    let long_merge = format!("MERGED NOTES {}", "detail ".repeat(5_000));
    let mut current = compact(&history, cfg, limit, &mut |_| Ok("NOTES 0".into()), &mut |_| {}).unwrap();
    let mut prompts: Vec<String> = Vec::new();
    for n in 1..=MERGE_AFTER + 1 {
        let longer = grown(&current, 100 * n);
        current = compact(
            &longer,
            cfg,
            limit,
            &mut |a| {
                prompts.push(a.prompt.to_string());
                Ok(if a.prompt.contains("too long") { long_merge.clone() } else { format!("NOTES {n}") })
            },
            &mut |_| {},
        )
        .unwrap();
        let all: String = current.history.iter().map(Msg::text).collect();
        if n < MERGE_AFTER {
            assert_eq!((current.passes, all.matches(LATER_NOTES).count()), (1, n), "added to, not merged: {all:.200}");
        } else if n == MERGE_AFTER {
            assert_eq!(current.passes, 2, "merged");
            let merge = prompts.last().unwrap();
            assert!(merge.contains("Rewrite them as one set") && merge.contains("NOTES 0") && merge.contains(&format!("NOTES {n}")), "{merge:.300}");
            assert!(merge.contains("Where a later section disagrees with an earlier one, keep the later"));
            assert!(all.contains("MERGED NOTES") && !all.contains("NOTES 0") && !all.contains(LATER_NOTES), "{all:.300}");
        } else {
            assert!(long_merge.len() > 32_000);
            assert_eq!(current.passes, 1, "a merge longer than asked isn't merged again at once");
            assert!(all.contains("MERGED NOTES") && all.matches(LATER_NOTES).count() == 1, "{all:.200}");
        }
    }
    // Past the size cap, the notes are merged sooner.
    let huge = format!("HUGE {}", "detail ".repeat(for_limit(MAX_NOTES_CHARS, limit * 4) / 7 + 10));
    let first = compact(&history, cfg, limit * 4, &mut |_| Ok(huge.clone()), &mut |_| {});
    let first = first.unwrap();
    let again =
        compact(&grown(&first, 100), cfg, limit * 4, &mut |a| Ok(if a.prompt.contains("too long") { "SHORT".into() } else { "NEW".into() }), &mut |_| {})
            .unwrap();
    assert_eq!(again.passes, 2);
}

/// A third of the System 6 notes copied what comes back word for word anyway (the facts file, the
/// hypotheses, the checklist). Every request shows it as kept and says not to repeat it.
#[test]
fn what_is_kept_word_for_word_is_shown_to_the_summariser_as_kept() {
    let mut history = build(40);
    history.splice(4..4, checklist("plan1", 1));
    let cfg = Compaction { chunk_tokens: 4_000, keep: 1, effort: None };
    let recall = Some("Your facts: the ROM checksum is at 0x0.");
    let mut seen = Vec::new();
    compact_with(
        &history,
        cfg,
        estimate_tokens(&history),
        recall,
        &mut |a| {
            seen.push(format!("{}\n---\n{}", a.system, a.prompt));
            Ok("NOTES".into())
        },
        &mut |_| {},
    )
    .unwrap();
    for r in &seen {
        let kept = r.split("<<<kept>>>").nth(1).and_then(|s| s.split("<<<end of kept>>>").next()).expect("a kept block");
        assert!(kept.contains("the ROM checksum is at 0x0") && kept.contains("Convert the pictures"), "{kept}");
        assert!(r.contains("don't repeat any of it in the notes") && r.contains("the facts and hypotheses files"), "{r:.400}");
    }
    // With nothing kept beside the notes, no block.
    let mut plain = Vec::new();
    compact(
        &build(40),
        cfg,
        estimate_tokens(&build(40)),
        &mut |a| {
            plain.push(a.prompt.to_string());
            Ok("NOTES".into())
        },
        &mut |_| {},
    )
    .unwrap();
    assert!(plain.iter().all(|p| !p.contains("<<<kept>>>")));
}

/// The files worked on, newest first, each once, through call_tool too; the facts and hypotheses
/// files (which come back whole) and anything but file tools are left out.
#[test]
fn the_files_worked_on_are_listed_newest_first_once_each() {
    let use_ = |name: &str, input: Value| Msg { role: Speaker::Assistant, blocks: vec![Block::ToolUse { id: "u".into(), name: name.into(), input }] };
    let h = vec![
        prompt("go"),
        use_("build_file_read", json!({"path": "rebuild/build.sh"})),
        use_("build_files_edit", json!({"edits": [{"path": "rebuild/host/src/main.rs", "old": "a", "new": "b"}, {"path": "rebuild\\build.sh"}]})),
        use_("build_file_write", json!({"path": FACTS_FILE, "content": "x"})),
        use_("build_command_run", json!({"command": "cat other.txt", "path": "not/a/file/tool"})),
        use_("call_tool", json!({"tool": "build_file_read", "arguments": {"path": "rebuild/accuracy/routines.json"}})),
        use_("build_file_read", json!({"path": HYPOTHESES_FILE})),
    ];
    assert_eq!(files_worked_on(&h), ["rebuild/accuracy/routines.json", "rebuild/host/src/main.rs", "rebuild/build.sh"]);
    let many: Vec<Msg> = (0..30).map(|i| use_("build_file_read", json!({"path": format!("f{i}.rs")}))).collect();
    let got = files_worked_on(&many);
    assert_eq!(got.len(), MAX_WORKING_FILES);
    assert_eq!(got[0], "f29.rs");
}

#[test]
fn an_outline_shows_where_things_are_in_a_file() {
    let rs = "use std::fs;\n\npub fn translate() {}\n    fn inner() {}\npub(crate) struct Fixed;\nimpl Fixed {\n    let x = 1;\n}\nconst A: u8 = 1;\n";
    assert_eq!(outline("src/fixpoint.rs", rs), ["L3: pub fn translate() {}", "L4: fn inner() {}", "L5: pub(crate) struct Fixed;", "L6: impl Fixed {"]);
    assert_eq!(outline("fit.py", "import re\ndef fit(x):\n    return x\nclass Case:\n"), ["L2: def fit(x):", "L4: class Case:"]);
    assert_eq!(outline("NOTES.md", "# Title\ntext\n## Part\n"), ["L1: # Title", "L3: ## Part"]);
    assert_eq!(outline("bit_entry.s", "BitAnd_entry:\n    move.l (sp)+,a0\n.Lloop:\n  inner: nop\n"), ["L1: BitAnd_entry:", "L3: .Lloop:"]);
    assert_eq!(outline("probe.c", "#include <x.h>\nstatic int f(int a)\n{\n    g(a);\n}\nint g(int);\n"), ["L2: static int f(int a)"]);
    let mut keys = outline("routines.json", r#"{"version": 1, "routines": [1, 2, 3], "map": {"a": 1}}"#);
    keys.sort();
    assert_eq!(keys, ["\"map\": 1 keys", "\"routines\": 3 entries", "\"version\": 1"]);
    assert!(outline("data.bin", "anything").is_empty() && outline("broken.json", "{").is_empty());
    let long = (0..100).map(|i| format!("fn f{i}() {{}}")).collect::<Vec<_>>().join("\n");
    assert_eq!(outline("many.rs", &long).len(), 30);
}

/// The list stays within its size: past it, files are named without their outline, then left out.
#[test]
fn the_list_of_files_stays_within_its_size() {
    assert_eq!(working_set_block(&[]), None);
    let text = (0..30).map(|i| format!("pub fn function_number_{i}_with_a_long_name() {{}}")).collect::<Vec<_>>().join("\n");
    let files: Vec<(String, Option<(String, usize)>)> = (0..10).map(|i| (format!("src/f{i}.rs"), Some((text.clone(), 30)))).collect();
    let block = working_set_block(&files).unwrap();
    assert!(block.len() <= MAX_WORKING_SET_CHARS, "{}", block.len());
    assert!(block.contains("- src/f0.rs (30 lines)\n  L1: pub fn function_number_0"), "{block:.300}");
    assert!(block.contains("- src/f9.rs (30 lines)"), "later files by name: {block}");
    let gone = working_set_block(&[("gone.rs".into(), None)]).unwrap();
    assert!(gone.contains("- gone.rs (couldn't be read now)"));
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
    // The last ten answers and their results are more than a third of a limit this small.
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
    assert!(out.after <= limit / TARGET_DIVISOR, "{} of {}", out.after, limit / TARGET_DIVISOR);
    assert_eq!(out.before, estimate_tokens(&history), "measured on the conversation as it was");
    let shown = CompactError::Preserved { kept: 9_000, target: 5_000, keep: 10 }.to_tool_error("GMK", 20_000);
    assert!(shown.message.contains("compact_keep = 10"), "{}", shown.message);
    assert!(shown.remediation.unwrap().contains("set it to 0"));
}

/// The xv6 revision: the newest result (a 15 KB standards file, a page of lint findings) is in
/// the tail kept word for word and alone fills the third; it's cut to its start, with how to
/// get the rest, and the run goes on.
#[test]
fn a_long_result_kept_word_for_word_is_cut_to_fit_before_anything_else() {
    let mut history = build(10);
    history.push(call("s1", "CODE-STANDARDS.md"));
    history.push(result("s1", 60_000));
    let limit = 40_000;
    let out = compact(&history, Compaction { chunk_tokens: 4_000, keep: 2, effort: None }, limit, &mut |_| Ok("Goal: notes app.".into()), &mut |_| {}).unwrap();
    assert_shape(&out.history);
    assert!(out.after <= limit / TARGET_DIVISOR);
    let kept = out.history.iter().flat_map(|m| &m.blocks).find_map(|b| match b {
        Block::ToolResult { tool_use_id, content, .. } if tool_use_id == "s1" => Some(content.clone()),
        _ => None,
    });
    let kept = kept.expect("the newest result stays in the conversation");
    assert!(kept.starts_with(&"r".repeat(SHORT_RESULT_CHARS)) && kept.contains("cut from 60000 characters") && kept.contains("for the rest"), "{kept:.80}");
    // Results and call texts under the cut are left as they were.
    assert_eq!(shorten_results(&build(2), 5_000), build(2));
    // A file written whole in the kept messages (the System 6 builder rewrote its 330 KB facts
    // file) is cut too: what was written is on disk.
    let write = |id: &str, path: &str| Msg {
        role: Speaker::Assistant,
        blocks: vec![Block::ToolUse { id: id.into(), name: "build_file_write".into(), input: json!({"path": path, "content": "f".repeat(60_000)}) }],
    };
    let cut = shorten_results(&[write("w", "scratch/FACTS.md"), result("w", 10), write("p", "scratch/bmprobe.c"), result("p", 10)], SHORT_RESULT_CHARS);
    let Block::ToolUse { input, .. } = &cut[0].blocks[0] else { panic!("{cut:?}") };
    assert_eq!(input["path"], "scratch/FACTS.md");
    let content = input["content"].as_str().unwrap();
    assert!(content.starts_with(&"f".repeat(SHORT_RESULT_CHARS)) && content.len() < 2_300, "{content:.80}");
    // The note says the file is whole: the System 6 builder read a cut copy as a write gone wrong.
    assert!(
        content.contains("only this copy in the conversation was shortened, from 60000 characters") && content.contains("on disk complete"),
        "{content:.300}"
    );
    // The newest answer's calls (the work in hand) stay whole.
    let Block::ToolUse { input, .. } = &cut[2].blocks[0] else { panic!("{cut:?}") };
    assert_eq!(input["content"].as_str().unwrap().len(), 60_000, "the newest write is kept whole");
}

/// The new notes are asked for at the end of the conversation as it was sent, so a server that
/// keeps its cache reads only the request for them: the messages up to the first kept reply, word
/// for word, earlier notes included, and nothing read in chunks.
#[test]
fn the_new_notes_are_asked_for_at_the_end_of_the_conversation_as_it_was_sent() {
    let history = build(40);
    let limit = estimate_tokens(&history);
    let cfg = Compaction { chunk_tokens: 4_000, keep: 1, effort: None };
    // A first compaction leaves earlier notes in the conversation; more work follows them.
    let first = compact(&history, cfg, limit, &mut |_| Ok("Goal: a notes app. Files: app/src/part0.rs".into()), &mut |_| {}).unwrap();
    let mut again = first.history.clone();
    again.extend(build(40).into_iter().skip(1));
    let limit = estimate_tokens(&again);
    let mut chunked = 0;
    let mut asked: Vec<(Vec<Msg>, String, u32)> = Vec::new();
    let mut in_place = |p: InPlace<'_>| -> Result<Option<String>, ToolError> {
        asked.push((p.messages.to_vec(), p.instructions.to_string(), p.max_tokens));
        Ok(Some("Where things stand: the window is next. Files: app/src/part39.rs".into()))
    };
    let mut progress = Vec::new();
    let out = compact_in_place(
        &again,
        cfg,
        limit,
        None,
        &mut |_| {
            chunked += 1;
            Ok("unused".into())
        },
        Some(&mut in_place),
        &mut |p| progress.push((p.pass, p.index, p.count)),
    )
    .unwrap();
    assert_eq!(chunked, 0, "nothing read in chunks");
    assert_eq!((out.chunks, progress), (1, vec![(1, 1, 1)]));
    let [(messages, instructions, max_tokens)] = asked.as_slice() else { panic!("one request: {}", asked.len()) };
    // Word for word as sent, up to the first reply that stays.
    assert_eq!(messages.as_slice(), &again[..messages.len()]);
    assert_eq!(messages.last().map(|m| m.role), Some(Speaker::User));
    assert_eq!(again[messages.len()].text(), "The app builds.", "the last reply (keep = 1) is kept, not covered");
    assert!(messages.iter().any(|m| m.text().contains(NOTES_PREFIX)), "the earlier notes are in it as they were sent");
    for words in [
        "(From Craft Anything, not the person.)",
        "starts \"(Earlier messages were\"",
        "Don't call any tools",
        "Where things stand",
        "Findings about the original",
        FACTS_FILE,
    ] {
        assert!(instructions.contains(words), "{words}: {instructions}");
    }
    assert!(*max_tokens >= 4_096);
    // The answer is added after the earlier notes, as the chunked notes are.
    let notes = out.history.iter().map(Msg::text).find(|t| t.contains(NOTES_OPEN)).unwrap();
    assert!(notes.contains("Goal: a notes app.") && notes.contains(LATER_NOTES) && notes.contains("app/src/part39.rs"), "{notes}");
    assert_shape(&out.history);
    // Without earlier notes, the request says which part is replaced.
    let mut said = String::new();
    compact_in_place(
        &history,
        Compaction { keep: 2, ..cfg },
        estimate_tokens(&history),
        None,
        &mut |_| Ok("unused".into()),
        Some(&mut |p: InPlace<'_>| {
            said = p.instructions.to_string();
            Ok(Some("Goal: a notes app.".into()))
        }),
        &mut |_| {},
    )
    .unwrap();
    assert!(said.contains("everything after the person's first message and your first 2 replies"), "{said}");
}

/// When the notes can't be asked for that way (the request wouldn't fit, the model called a tool,
/// the request failed, or it answered nothing), the rendered conversation is read in chunks as
/// before; a stop is a stop.
#[test]
fn notes_not_asked_at_the_end_of_the_conversation_are_written_from_its_chunks() {
    let history = build(40);
    let limit = estimate_tokens(&history);
    let cfg = Compaction { chunk_tokens: 4_000, keep: 1, effort: None };
    type Answer = fn() -> Result<Option<String>, ToolError>;
    let answers: [Answer; 3] = [|| Ok(None), || Ok(Some("  \n".into())), || Err(ToolError::internal("the server said no"))];
    for answer in answers {
        let mut model = Notes { seen: Vec::new(), words: 10 };
        let out = compact_in_place(&history, cfg, limit, None, &mut |a| model.ask(a), Some(&mut |_: InPlace<'_>| answer()), &mut |_| {}).unwrap();
        assert!(out.chunks > 1 && model.seen.len() == out.chunks, "read in chunks: {}", model.seen.len());
        assert!(out.history.iter().any(|m| m.text().contains("app/src/part39.rs")));
    }
    let stopped =
        compact_in_place(&history, cfg, limit, None, &mut |_| Ok("unused".into()), Some(&mut |_: InPlace<'_>| Err(ToolError::cancelled())), &mut |_| {});
    assert!(matches!(stopped, Err(CompactError::Model(e)) if e.code == craft_anything_evidence::ErrorCode::Cancelled));
}

/// The summariser reads less of what's still on disk or comes back anyway: a file read's start, a
/// hypothesis note's first line, other results' start and end; a failure up to the usual cap.
#[test]
fn the_summariser_reads_less_of_results_that_are_on_disk_or_kept() {
    let call = |id: &str, name: &str| Msg {
        role: Speaker::Assistant,
        blocks: vec![Block::ToolUse { id: id.into(), name: name.into(), input: json!({"path": "app/src/a.rs"}) }],
    };
    let res =
        |id: &str, content: String, is_error: bool| Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: id.into(), content, is_error }] };
    let long = |c: char| format!("START{}END", c.to_string().repeat(20_000));
    let text = render_all(&[
        call("r", "build_file_read"),
        res("r", long('f'), false),
        call("h", craft_anything_engine::tools::build_edits::HYPOTHESIS_TOOL),
        res("h", long('h'), false),
        Msg {
            role: Speaker::Assistant,
            blocks: vec![Block::ToolUse {
                id: "c".into(),
                name: craft_anything_engine::tool_selection::CALL_TOOL.into(),
                input: json!({"tool": "build_command_run", "arguments": {"command": "probe"}}),
            }],
        },
        res("c", long('c'), false),
        call("e", "build_command_run"),
        res("e", long('e'), true),
    ]);
    let line = |label: &str, c: char| {
        text.lines().find(|l| l.starts_with(label) && l.contains(&c.to_string().repeat(10))).unwrap_or_else(|| panic!("{label} {c}: {text:.2000}")).to_string()
    };
    let read = line("TOOL RESULT", 'f');
    assert!(read.starts_with("TOOL RESULT: START") && read.chars().count() < 1_100 && read.contains("19008 more characters not shown here"), "{read:.200}");
    let note = line("TOOL RESULT", 'h');
    assert!(note.chars().count() < 400, "{}", note.len());
    // A command's output: its start and its end, where a probe often prints what it found.
    let ran = text.split("TOOL RESULT: START").nth(3).unwrap_or_else(|| panic!("{text:.3000}"));
    let ran = ran.split("\nAGENT CALLED").next().unwrap();
    assert!(ran.contains("characters not shown here") && ran.trim_end().ends_with("END"), "{ran:.200}");
    assert!(ran.len() < 4_200, "{}", ran.len());
    // A failure: why it failed is the lesson, read up to the usual cap.
    let failed = text.split("TOOL FAILED: ").nth(1).unwrap();
    assert!(failed.starts_with("START") && failed.len() > 7_900 && failed.len() < 8_100, "{}", failed.len());
    // A result shorter than its cap is read whole.
    let short = render_all(&[call("r", "build_file_read"), res("r", "a short file".into(), false)]);
    assert!(short.contains("TOOL RESULT: a short file\n"), "{short}");
}

/// What compaction keeps grows with the limit, so the same code serves a 120,000-token window, a
/// 256,000-token one and a 1,000,000-token one; below the size it was measured at it stays as it was.
#[test]
fn what_compaction_keeps_grows_with_the_limit() {
    assert_eq!(for_limit(MAX_FACTS_CHARS, REFERENCE_LIMIT), MAX_FACTS_CHARS);
    assert_eq!(for_limit(MAX_FACTS_CHARS, 32_000), MAX_FACTS_CHARS, "never below the floor");
    assert_eq!(for_limit(MAX_FACTS_CHARS, 256_000), MAX_FACTS_CHARS * 256 / 120);
    assert_eq!(for_limit(MAX_NOTES_CHARS, 1_000_000), MAX_NOTES_CHARS * 100 / 12);
    assert_eq!(for_limit(usize::MAX, u64::MAX), usize::MAX, "no overflow");
    let facts = "x".repeat(MAX_FACTS_CHARS * 2);
    assert!(facts_block(&facts, None, REFERENCE_LIMIT).contains("It goes on"));
    assert!(!facts_block(&facts, None, 256_000).contains("It goes on"), "a 256K window carries twice the facts");
    assert!(crate::agent::facts_reminder(Some(1_300_000), 256_000).contains(&format!("only its first {} characters", MAX_FACTS_CHARS * 256 / 120)));
    // The new notes may run longer for a larger window: the request for them says so.
    let asked_for = |limit: u64| {
        let mut history = build(40);
        let scale = usize::try_from(limit / REFERENCE_LIMIT).unwrap().max(1);
        for m in &mut history {
            for b in &mut m.blocks {
                if let Block::ToolResult { content, .. } = b {
                    *content = content.repeat(scale);
                }
            }
        }
        let mut max = 0;
        let cfg = Compaction { chunk_tokens: 200_000, keep: 1, effort: None };
        compact_in_place(
            &history,
            cfg,
            limit,
            None,
            &mut |_| Ok("unused".into()),
            Some(&mut |p: InPlace<'_>| {
                max = p.max_tokens;
                Ok(Some("Goal: a notes app.".into()))
            }),
            &mut |_| {},
        )
        .unwrap();
        max
    };
    assert!(asked_for(1_000_000) > asked_for(REFERENCE_LIMIT) * 4, "{} vs {}", asked_for(1_000_000), asked_for(REFERENCE_LIMIT));
}

/// A builder adds what it learns at the end of its facts file: past what fits, a compaction brings
/// back the file's newest part and where its latest parts start, with offsets in the whole file.
#[test]
fn a_long_facts_file_brings_back_its_newest_part_and_where_its_parts_start() {
    let body = "y".repeat(80);
    let file: String = std::iter::once("# FACTS\nStart here: the commands.\n".to_string())
        .chain((0..300).map(|i| format!("## (i{i}) part {i}\n{body}\n{body}\nthe end of part {i}\n")))
        .collect();
    let newest_line = file.lines().position(|l| l == "## (i299) part 299").unwrap();
    // The first page was all of it; or a second read got only the end, from a later line.
    let tail_at = newest_line - 50;
    let tail: String = file.lines().skip(tail_at).map(|l| format!("{l}\n")).collect();
    for end in [(file.as_str(), 0), (tail.as_str(), tail_at)] {
        let block = facts_block(&file, Some(end), REFERENCE_LIMIT);
        assert!(block.contains("Start here: the commands."), "the start still comes back");
        assert!(block.contains("the end of part 299"), "the newest part comes back word for word");
        assert!(block.contains(&format!("- offset {newest_line}: ## (i299) part 299")), "where it starts, in the whole file");
        assert!(block.len() < MAX_FACTS_CHARS + MAX_FACTS_INDEX * 200, "still cut to its room: {}", block.len());
    }
    let all = facts_block(&file, Some((&file, 0)), REFERENCE_LIMIT);
    assert!(all.contains("(i290) part 290") && !all.contains("offset 1: ## (i0)"), "only the latest parts are listed");
}

/// The state block is what Craft Anything's own results said, not what the builder wrote: each
/// command's newest outcome once, and only the latest check round.
#[test]
fn the_state_block_says_what_the_tools_returned() {
    let run = |id: &str, args: &[&str]| Msg {
        role: Speaker::Assistant,
        blocks: vec![Block::ToolUse { id: id.into(), name: "build_command_run".into(), input: json!({"program": "cargo", "args": args}) }],
    };
    let result = |id: &str, content: Value, is_error: bool| Msg {
        role: Speaker::User,
        blocks: vec![Block::ToolResult { tool_use_id: id.into(), content: content.to_string(), is_error }],
    };
    let history = vec![
        Msg::user_text("Rebuild it."),
        run("a", &["test", "-p", "s6"]),
        result("a", json!({"exit_code": 101, "succeeded": false}), false),
        Msg {
            role: Speaker::Assistant,
            blocks: vec![Block::ToolUse {
                id: "b".into(),
                name: craft_anything_engine::tool_selection::CALL_TOOL.into(),
                input: json!({"tool": "build_command_run", "arguments": {"program": "python", "args": ["check it.py"]}}),
            }],
        },
        result("b", json!({"result": {"timed_out": true, "exit_code": null}}), false),
        run("c", &["test", "-p", "s6"]),
        result("c", json!({"exit_code": 0, "succeeded": true}), false),
        run("d", &["clippy"]),
        result("d", json!("No such program."), true),
    ];
    let seen = commands_seen(&history);
    assert_eq!(seen.iter().filter(|(c, _)| c == "cargo test -p s6").count(), 1, "{seen:?}");
    assert!(seen.contains(&("cargo test -p s6".to_string(), "exited 0".to_string())), "the newest outcome: {seen:?}");
    assert!(seen.contains(&("python \"check it.py\"".to_string(), "timed out".to_string())), "{seen:?}");
    assert!(seen.first().is_some_and(|(c, o)| c == "cargo clippy" && o.contains("error")), "newest first: {seen:?}");
    let craft = json!({"checks": [
        {"round": 2, "check": "screenshot", "passed": false, "note": "Screen 11 differs by 46,331 px.\nMore detail."},
        {"round": 2, "check": "project-check", "passed": true},
        {"round": 1, "check": "audit", "passed": false, "note": "An old failure."},
    ]});
    let round = last_check_round(&craft.to_string()).unwrap();
    assert!(round.contains("round 2") && round.contains("screenshot failed: Screen 11 differs by 46,331 px."), "{round}");
    assert!(round.contains("project-check passed") && !round.contains("old failure") && !round.contains("More detail"), "{round}");
    let block = state_block(Some(&round), &seen).unwrap();
    assert!(block.contains("`cargo test -p s6` exited 0") && block.contains("screenshot failed"), "{block}");
}
