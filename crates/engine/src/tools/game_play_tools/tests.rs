use super::*;
use crate::inbox::InboxDir;
use crate::workspace::{TargetRef, Workspace};
use crate::{CallOptions, Caller, Consent, Engine};

fn step(v: Value) -> Step {
    serde_json::from_value(v).unwrap()
}

#[test]
fn pictures_kept_for_comparing_are_only_as_big_as_their_pair() {
    let big = Image { width: 1920, height: 1080, rgba: vec![9; 1920 * 1080 * 4] };
    let kept = for_pairs(big);
    assert_eq!((kept.width, kept.height, kept.rgba.len()), (640, 360, 640 * 360 * 4));
    let small = Image { width: 320, height: 240, rgba: vec![9; 320 * 240 * 4] };
    let small = for_pairs(small);
    assert_eq!((small.width, small.height), (320, 240), "a small picture is kept as it is");
}

#[test]
fn key_names_become_virtual_keys() {
    assert_eq!(key_code("a"), Some((0x41, false)));
    assert_eq!(key_code(" Z "), Some((0x5A, false)));
    assert_eq!(key_code("7"), Some((0x37, false)));
    assert_eq!(key_code("F1"), Some((0x70, false)));
    assert_eq!(key_code("f12"), Some((0x7B, false)));
    assert_eq!(key_code("Left"), Some((0x25, true)), "arrows are extended keys");
    assert_eq!(key_code("ArrowUp"), Some((0x26, true)));
    assert_eq!(key_code("Esc"), key_code("Escape"));
    assert_eq!(key_code("Numpad5"), Some((0x65, false)));
    for bad in ["", "F0", "F25", "Numpad10", "ab", "Hyper", "é"] {
        assert_eq!(key_code(bad), None, "{bad}");
    }
}

#[test]
fn steps_are_checked_and_planned_with_their_pictures() {
    let steps = vec![
        step(json!({"key": "Right", "hold_ms": 300})),
        step(json!({"keys": ["Ctrl", "S"], "look": true})),
        step(json!({"click": [10, 20], "button": "right", "count": 2})),
        step(json!({"move": [0, 0]})),
        step(json!({"text": "hi"})),
        step(json!({"wait_ms": 500, "look": true})),
    ];
    let (planned, looks) = plan(&steps, 640, 480).unwrap();
    assert_eq!(looks, vec![1, 5]);
    assert_eq!(planned[0], json!({"kind": "key", "keys": [{"vk": 0x27, "ext": true}], "hold_ms": 300}));
    assert_eq!(planned[1]["keys"], json!([{"vk": 0x11, "ext": false}, {"vk": 0x53, "ext": false}]));
    assert_eq!(planned[2], json!({"kind": "click", "x": 10, "y": 20, "button": "right", "count": 2, "hold_ms": 60}));
    assert_eq!(planned[5], json!({"kind": "wait", "ms": 500}));
    let bad = |v: Value| plan(&[step(v)], 640, 480).unwrap_err().message;
    assert!(bad(json!({})).contains("step 1: give exactly one"));
    assert!(bad(json!({"key": "Left", "wait_ms": 4})).contains("exactly one"));
    assert!(bad(json!({"key": "Hyper"})).contains("isn't a key name"));
    assert!(bad(json!({"click": [640, 10]})).contains("outside the game's 640×480 picture"));
    assert!(bad(json!({"click": [-1, 10]})).contains("outside"));
    assert!(bad(json!({"click": [1, 1], "button": "side"})).contains("button"));
    assert!(bad(json!({"key": "a", "hold_ms": 60000})).contains("hold_ms"));
    assert!(bad(json!({"wait_ms": 61000})).contains("wait_ms"));
    assert!(bad(json!({"text": ""})).contains("text"));
    assert!(bad(json!({"keys": []})).contains("1 to 4"));
    let long = vec![step(json!({"wait_ms": 60000})); 31];
    assert!(plan(&long, 640, 480).unwrap_err().message.contains("at most 1800 s"));
    assert!(serde_json::from_value::<Step>(json!({"key": "a", "shell": "x"})).is_err(), "unknown fields are refused");
}

#[test]
fn pictures_side_by_side_and_their_likeness() {
    let solid = |w: u32, h: u32, c: [u8; 4]| Image { width: w, height: h, rgba: c.repeat((w * h) as usize) };
    let red = solid(64, 48, [255, 0, 0, 255]);
    assert_eq!(likeness(&red, &red), 100.0);
    assert_eq!(likeness(&red, &solid(320, 240, [255, 0, 0, 255])), 100.0, "the size doesn't matter");
    assert!((likeness(&red, &solid(64, 48, [0, 0, 0, 255])) - 66.7).abs() < 0.1, "one channel of three differs fully");
    assert!(mostly_dark(&solid(64, 48, [0, 0, 0, 255])) && !mostly_dark(&red), "a black frame is flagged, a red one isn't");
    let pair = side_by_side(&red, &solid(100, 50, [0, 255, 0, 255]), 100);
    assert_eq!(pair.height, 116);
    assert_eq!(pair.width, 133 + 200 + 24, "each kept its shape at the same height");
    let s = sheet(&[solid(9, 9, [1, 1, 1, 255]), solid(9, 9, [1, 1, 1, 255]), solid(9, 9, [1, 1, 1, 255]), solid(9, 9, [1, 1, 1, 255])], 3, 120);
    assert_eq!((s.width, s.height), (3 * 120 + 4 * 6, 2 * 120 + 3 * 6), "square pictures get square cells");
    assert_eq!(sheet(&[], 3, 120).height, 90 + 12, "an empty sheet is one empty row");
    // 12 side-by-side pairs made a 972 × 8718 px sheet; cells now take their shape, in columns.
    let pairs: Vec<Image> = (0..12).map(|_| solid(200, 100, [5, 5, 5, 255])).collect();
    let (cols, cell) = overview_layout(pairs.len());
    let o = sheet(&pairs, cols, cell);
    assert!(o.height <= 2 * o.width, "{}×{}", o.width, o.height);
    assert_eq!(overview_layout(2), (1, 960));
    // Odd sizes never panic.
    let tiny = solid(1, 1, [9, 9, 9, 255]);
    let _ = side_by_side(&tiny, &Image { width: 0, height: 0, rgba: Vec::new() }, 1);
    let _ = scaled(&Image { width: 3, height: 3, rgba: vec![1, 2] }, 5, 5);
}

#[test]
fn starting_needs_consent_and_a_real_game() {
    let e = Engine::new(crate::testing::session());
    let missing = json!({"game": {"program": std::env::temp_dir().join("no-such-game.exe")}});
    assert_eq!(e.call("runtime_game_start", missing.clone(), CallOptions::new(Caller::Mcp)).unwrap_err().code, ErrorCode::ConsentRequired);
    let ok = || CallOptions::new(Caller::Mcp).with_consent(Consent::Granted);
    assert!(e.call("runtime_game_start", missing, ok()).unwrap_err().message.contains("isn't a program file"));
    let exe = std::env::current_exe().unwrap();
    let both = json!({"game": {"program": exe, "build": true}});
    assert!(e.call("runtime_game_start", both, ok()).unwrap_err().message.contains("not both"));
    assert!(e.call("runtime_game_start", json!({"game": {}}), ok()).unwrap_err().message.contains("build: true"));
    assert_eq!(e.call("runtime_game_start", json!({"game": {"build": true}}), ok()).unwrap_err().code, ErrorCode::FeatureMissing, "no project here");
    // Outside a project the pictures need a place.
    assert!(e.call("runtime_game_start", json!({"game": {"program": exe}}), ok()).unwrap_err().message.contains("frames_dir"));
    // A game that isn't running.
    let err = e.call("runtime_game_input_send", json!({"session": "g9", "steps": [{"key": "a"}]}), ok()).unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);
    assert!(err.remediation.unwrap_or_default().contains("runtime_game_start"));
    assert_eq!(e.call("runtime_game_stop", json!({"session": "g9"}), ok()).unwrap_err().code, ErrorCode::NotFound);
    assert_eq!(e.call("runtime_game_frames_capture", json!({"session": "g9"}), ok()).unwrap_err().code, ErrorCode::NotFound);
}

/// A program that shows no window and ends at once (this test binary listing its tests) is
/// reported as such, and nothing is left running or registered.
#[test]
fn a_game_that_closes_without_a_window_is_reported() {
    if !craft_anything_platform::window::SUPPORTED {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let ws = Workspace::create(d.path(), "game", "A game", TargetRef::None).unwrap();
    let e = Engine::new(crate::testing::session());
    e.session().ext.insert(std::sync::Arc::new(InboxDir(ws.inbox_dir())));
    let exe = std::env::current_exe().unwrap();
    let p = json!({"game": {"program": exe, "args": ["--list"]}, "wait_secs": 5});
    let err = e.call("runtime_game_start", p, CallOptions::new(Caller::Mcp).with_consent(Consent::Granted)).unwrap_err();
    assert!(err.message.contains("closed before showing a window") || err.code == ErrorCode::NotFound, "{err:?}");
    let err = e.call("runtime_game_stop", json!({"session": "g1"}), CallOptions::new(Caller::Mcp)).unwrap_err();
    assert!(err.remediation.unwrap_or_default().contains("No game is running"), "nothing registered");
}

#[test]
fn comparing_checks_both_games_before_starting_either() {
    let e = Engine::new(crate::testing::session());
    let ok = || CallOptions::new(Caller::Mcp).with_consent(Consent::Granted);
    let exe = std::env::current_exe().unwrap();
    let p = json!({"original": {"program": exe}, "rebuild": {"program": std::env::temp_dir().join("nope.exe")}, "steps": []});
    assert!(e.call("runtime_games_compare", p, ok()).unwrap_err().message.contains("isn't a program file"));
    let steps: Vec<Value> = (0..101).map(|_| json!({"wait_ms": 10, "look": true})).collect();
    let p = json!({"original": {"program": exe}, "rebuild": {"program": exe}, "steps": steps});
    let err = e.call("runtime_games_compare", p, ok()).unwrap_err().message;
    assert!(err.contains("at most 100 steps with look: true; these steps have 101"), "{err}");
    let p = json!({"original": {"program": exe}, "rebuild": {"program": exe}, "steps": [{"key": "Hyper"}]});
    assert!(e.call("runtime_games_compare", p, ok()).unwrap_err().message.contains("isn't a key name"));
}

/// A live game: set CRAFT_ANYTHING_LIVE_GAME (its program) and CRAFT_ANYTHING_LIVE_FRAMES (a
/// folder), optionally CRAFT_ANYTHING_LIVE_REBUILD (a second program to compare with), then run
/// with --ignored on a desktop you aren't using: it takes over the keyboard and mouse. It also
/// pictures a held key halfway through (`look_while_held`) and waits for the picture to settle
/// (`still_ms`).
#[test]
#[ignore = "live: starts a real game and plays it"]
fn live_play_a_game() {
    let (Ok(game), Ok(frames)) = (std::env::var("CRAFT_ANYTHING_LIVE_GAME"), std::env::var("CRAFT_ANYTHING_LIVE_FRAMES")) else { return };
    let e = Engine::new(crate::testing::session());
    let ok = || CallOptions::new(Caller::Mcp).with_consent(Consent::Granted);
    let call = |id: &str, p: Value| e.call(id, p, ok()).map(|o| o.to_json());
    let started = call("runtime_game_start", json!({"game": {"program": game}, "frames_dir": frames, "wait_secs": 60})).unwrap();
    eprintln!("start: {started}");
    let id = started["result"]["session"].as_str().unwrap().to_string();
    std::thread::sleep(Duration::from_secs(5));
    let played = call(
        "runtime_game_input_send",
        json!({"session": id, "steps": [{"key": "Enter"}, {"wait_ms": 1500, "look": true}, {"key": "Space"}, {"wait_ms": 1500}, {"key": "Right", "hold_ms": 1200, "look_while_held": true}, {"still_ms": 3000}]}),
    );
    eprintln!("input: {played:?}");
    let watched = call("runtime_game_frames_capture", json!({"session": id, "count": 4, "interval_ms": 400})).unwrap();
    eprintln!("frames: {watched}");
    let stopped = call("runtime_game_stop", json!({"session": id})).unwrap();
    eprintln!("stop: {stopped}");
    if let Ok(rebuild) = std::env::var("CRAFT_ANYTHING_LIVE_REBUILD") {
        let p = json!({
            "original": {"program": std::env::var("CRAFT_ANYTHING_LIVE_GAME").unwrap()},
            "rebuild": {"program": rebuild},
            "steps": [{"key": "Enter", "look": true, "label": "after Enter"}, {"wait_ms": 2000, "look": true, "label": "two seconds on"}],
            "settle_ms": 6000,
            "wait_secs": 60,
            "frames_dir": std::path::Path::new(&frames).join("compare"),
        });
        let r = call("runtime_games_compare", p).unwrap();
        eprintln!("compare: {}", r["result"]);
    }
}

#[test]
fn an_old_games_compatibility_settings_are_kept_without_elevation() {
    let listing = concat!(
        "\r\n",
        r"HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
        "\r\n",
        r"    C:\Apps\SCZ\SCZ.exe    REG_SZ    ~ RUNASADMIN DWM8And16BitMitigation 640X480 16BITCOLOR WINXPSP2",
        "\r\n",
        r"    C:\Other\x.exe    REG_SZ    ~ WIN7RTM",
        "\r\n"
    );
    let got = layers_for(listing, Path::new(r"c:\apps\scz\SCZ.exe"));
    assert_eq!(got, vec!["DWM8And16BitMitigation", "640X480", "16BITCOLOR", "WINXPSP2"], "markers and elevation left out, case of the path ignored");
    assert!(layers_for(listing, Path::new(r"C:\Apps\SCZ\other.exe")).is_empty());
    assert!(layers_for(r"    C:\a.exe    REG_SZ    ~ BAD;LAYER", Path::new(r"C:\a.exe")).is_empty(), "only plain names reach the environment");
    // A game Windows would only run as administrator is refused, naming the mode that asks for it.
    let e = elevation_refused(Path::new(r"C:\Apps\SCZ\SCZ.exe"), &got.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert_eq!(e.code, ErrorCode::NoPermission);
    assert!(e.message.contains("compatibility mode (WINXPSP2)") && e.message.contains("can't be played from here"), "{}", e.message);
    assert!(e.remediation.unwrap_or_default().contains("Properties → Compatibility"));
    assert_eq!(e.details.unwrap()["reason"], craft_anything_platform::process::NEEDS_ELEVATION);
}

#[test]
fn a_stop_names_what_came_to_the_front() {
    let w = stopped_words("lost_focus|\"Settings\" (SystemSettings.exe)");
    assert!(w.starts_with("Another window came to the front") && w.ends_with("In front then: \"Settings\" (SystemSettings.exe)."), "{w}");
    assert!(!stopped_words("person_moved_mouse").contains("In front"), "nothing named, nothing said");
}

/// A frames folder outside the project is shown with Windows paths: the rebuild's pictures were
/// renamed by the part after the last `/` and overwrote the original's.
#[test]
fn a_shown_path_gives_its_file_name_with_either_separator() {
    assert_eq!(file_name_of(r"C:\Users\x\frames\0003.png"), "0003.png");
    assert_eq!(file_name_of("checks/round-2/play/0003.png"), "0003.png");
    assert_eq!(file_name_of(r"C:\mixed/dir\0007.png"), "0007.png");
    assert_eq!(file_name_of("0001.png"), "0001.png");
}

/// A menu open only while SPACE is held was caught only on its way out. The picture kept is the
/// one nearest the middle of the hold, never one from before it began.
#[test]
fn the_held_picture_is_the_one_nearest_the_middle_of_the_hold() {
    let ended = Instant::now() + Duration::from_secs(5);
    let solid = |w: u32, h: u32, c: [u8; 4]| Image { width: w, height: h, rgba: c.repeat((w * h) as usize) };
    let frame = |ms_before_end: u64, shade: u8| (ended - Duration::from_millis(ms_before_end), solid(4, 4, [shade, 0, 0, 255]));
    let frames = vec![frame(1500, 1), frame(900, 2), frame(520, 3), frame(300, 4), frame(50, 5)];
    let got = pick_held(frames, ended, Duration::from_millis(1000)).unwrap();
    assert_eq!(got.rgba[0], 3, "500 ms before the end of a 1 s hold");
    assert!(pick_held(vec![frame(1500, 1)], ended, Duration::from_millis(1000)).is_none(), "taken before the hold began");
    assert!(pick_held(Vec::new(), ended, Duration::from_millis(1000)).is_none());
}

#[test]
fn held_looks_and_still_waits_are_planned_and_checked() {
    let step = |v: Value| serde_json::from_value::<Step>(v).unwrap();
    let (planned, looks) = plan(&[step(json!({"key": "Space", "hold_ms": 1200, "look_while_held": true})), step(json!({"still_ms": 4000}))], 640, 480).unwrap();
    assert_eq!(looks, [0], "the held step is a checkpoint");
    assert_eq!(planned[1], json!({"kind": "wait", "ms": 0}), "the helper has nothing to do for a still wait");
    assert!(plan(&[step(json!({"key": "Space", "hold_ms": 100, "look_while_held": true}))], 640, 480).is_err(), "too short to picture in");
    assert!(plan(&[step(json!({"wait_ms": 500, "look_while_held": true}))], 640, 480).is_err(), "nothing is held");
    assert!(plan(&[step(json!({"still_ms": 400, "key": "Space"}))], 640, 480).is_err(), "one action a step");
}
