//! `core_media_view`: look at a picture, a folder of pictures or a video, wherever it is in the
//! project (the person's pictures, a recorded walkthrough, frames, the build's screenshots) or, in
//! Deep mode, in the original's own folders. Whatever can't be opened as it is (a BMP, a video, a
//! folder) is turned into PNG pictures in the project's `view/` folder: a video into frames at the
//! times asked for (with FFmpeg), a folder into a contact sheet. The result names each picture's
//! path for the model to open (`build_file_read`, or the agent's own Read tool).

use super::game_play_tools::{scaled, sheet};
use super::web_common::{Image, decode_picture, encode_png};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use crate::tools::interaction_tools::{inbox, inside, resolve, workspace_of};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::process::Process;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The engine id FFmpeg is found by (Settings → Engines).
pub const FFMPEG: &str = "ffmpeg";
/// Frames or pictures in one call.
const MAX_COUNT: u32 = 24;
/// Longest side of a picture written for viewing.
const MAX_SIDE: u32 = 1600;
/// Largest picture file read.
const MAX_BYTES: u64 = 64 << 20;
/// Files listed from a folder.
const MAX_LISTED: usize = 300;

const PICTURES: &[&str] = &["png", "jpg", "jpeg", "webp", "gif", "bmp"];
const VIDEOS: &[&str] = &["mp4", "mkv", "webm", "mov", "avi", "wmv", "m4v", "mpg", "mpeg", "flv"];

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: "core_media_view",
        title: "Look at a picture or video",
        summary: "Look at a picture, a folder of pictures or a video: `path` is a full path or one relative to the project (frames/, reference/, capture/, app/…; in Deep mode also the original's folders). A picture the model can open as it is (PNG, JPEG, WebP, GIF inside the project) is named back; any other (a BMP, or one outside the project) is saved as a PNG in the project's view/ folder. A folder gives a contact sheet of up to `count` of its pictures (default 12, at most 24, spread evenly, in name order) and the list of its files. A video (MP4, MKV, WebM, MOV, AVI, WMV…; needs FFmpeg) gives its length and `count` frames spread evenly between `start` and `end` seconds (default the whole video), or the frames at `times` (seconds), each saved as a PNG with a contact sheet. Open the returned paths to look.",
        beginner: "Shows a picture, a folder of pictures, or frames from a video.",
        toolset: Toolset::Core,
        effects: Effects::WRITES_FILESYSTEM.union(Effects::LAUNCHES_PROCESS),
        requires: Requires::Nothing,
        input_schema: schema_of::<ViewParams>,
        run: core_media_view,
    }]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ViewParams {
    /// A picture, a folder or a video: a full path, or relative to the project.
    pub path: String,
    /// Pictures from a folder, or frames from a video (default 12, at most 24).
    #[serde(default)]
    pub count: Option<u32>,
    /// A video: exact times to take frames at, in seconds (at most 24); instead of count.
    #[serde(default)]
    pub times: Vec<f64>,
    /// A video: where the evenly spread frames start, in seconds (default 0).
    #[serde(default)]
    pub start: Option<f64>,
    /// A video: where they end, in seconds (default its end).
    #[serde(default)]
    pub end: Option<f64>,
}

fn ext_of(p: &Path) -> String {
    p.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).unwrap_or_default()
}

/// The file or folder `path` names: full, or relative to the project. In Clean room only inside the
/// project: the original's own files stay closed.
fn locate(ctx: &Ctx<'_>, root: &Path, path: &str) -> Result<PathBuf, ToolError> {
    let given = path.trim().trim_matches('"');
    let p = if Path::new(given).is_absolute() { PathBuf::from(given) } else { resolve(root, given).unwrap_or_else(|| root.join(given)) };
    if !p.exists() {
        return Err(ToolError::new(ErrorCode::NotFound, format!("There's nothing at {given:?}."))
            .with_remediation("Give a full path, or one relative to the project folder."));
    }
    if ctx.session.clean_room() && !inside(root, &p) {
        return Err(ToolError::new(ErrorCode::NoPermission, "Clean room: only files inside the project can be looked at, not the original's own.")
            .with_remediation("Look at the person's pictures and recordings in the project, or turn on Deep mode."));
    }
    Ok(p)
}

/// A path as results show it: relative to the project (forward slashes) when inside it.
fn shown(root: &Path, p: &Path) -> String {
    p.strip_prefix(root).map_or_else(|_| p.display().to_string(), |r| r.display().to_string().replace('\\', "/"))
}

/// `img` no larger than `MAX_SIDE` on its longest side.
fn small(img: Image) -> Image {
    let longest = img.width.max(img.height);
    if longest <= MAX_SIDE {
        return img;
    }
    let w = (u64::from(img.width) * u64::from(MAX_SIDE) / u64::from(longest)).max(1) as u32;
    let h = (u64::from(img.height) * u64::from(MAX_SIDE) / u64::from(longest)).max(1) as u32;
    scaled(&img, w, h)
}

/// A file name for a viewed copy: letters, digits, `-` and `_` only.
fn safe_name(p: &Path) -> String {
    let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let name: String = stem.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).take(60).collect();
    if name.is_empty() { "picture".into() } else { name }
}

fn read_picture(p: &Path) -> Result<Image, ToolError> {
    let len = std::fs::metadata(p).map_err(|e| ToolError::io(p.display(), e))?.len();
    if len > MAX_BYTES {
        return Err(ToolError::new(ErrorCode::OverLimit, format!("{} is over {} MB.", p.display(), MAX_BYTES >> 20)));
    }
    decode_picture(&std::fs::read(p).map_err(|e| ToolError::io(p.display(), e))?)
}

fn core_media_view(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ViewParams = parse_params(params)?;
    let ws = inbox(ctx).and_then(|i| workspace_of(&i)).ok_or_else(|| {
        ToolError::new(ErrorCode::FeatureMissing, "Pictures and videos are looked at inside a Craft Anything project.")
            .with_remediation("Open a project first.")
    })?;
    let root = ws.root.clone();
    let path = locate(ctx, &root, &p.path)?;
    let count = p.count.unwrap_or(12).clamp(1, MAX_COUNT);
    let view = root.join("view");
    if path.is_dir() {
        return folder(&root, &view, &path, count);
    }
    let ext = ext_of(&path);
    if VIDEOS.contains(&ext.as_str()) {
        return video(ctx, &root, &view, &path, &p, count);
    }
    if !PICTURES.contains(&ext.as_str()) {
        return Err(ToolError::invalid(format!("{} isn't a picture or a video this can read.", path.display())).with_remediation(format!(
            "Pictures: {}. Videos: {}.",
            PICTURES.join(", "),
            VIDEOS.join(", ")
        )));
    }
    // Already openable as it is.
    if inside(&root, &path) && matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp" | "gif") && std::fs::metadata(&path).is_ok_and(|m| m.len() <= 20 << 20) {
        let img = read_picture(&path)?;
        return Ok(ToolOutput::Value(json!({"picture": shown(&root, &path), "width": img.width, "height": img.height, "note": "Open the picture to look."})));
    }
    let img = read_picture(&path)?;
    let (w, h) = (img.width, img.height);
    let out = view.join(format!("{}.png", safe_name(&path)));
    crate::project::write_atomic(&out, &encode_png(&small(img))?)?;
    Ok(ToolOutput::Value(
        json!({"picture": shown(&root, &out), "from": path.display().to_string(), "width": w, "height": h, "note": "Open the picture to look."}),
    ))
}

fn folder(root: &Path, view: &Path, dir: &Path, count: u32) -> Result<ToolOutput, ToolError> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir).map_err(|e| ToolError::io(dir.display(), e))?.flatten().map(|e| e.path()).collect();
    files.sort();
    let pictures: Vec<&PathBuf> = files.iter().filter(|f| f.is_file() && PICTURES.contains(&ext_of(f).as_str())).collect();
    let videos: Vec<String> = files.iter().filter(|f| f.is_file() && VIDEOS.contains(&ext_of(f).as_str())).map(|f| shown(root, f)).collect();
    let folders: Vec<String> = files.iter().filter(|f| f.is_dir()).map(|f| shown(root, f)).take(MAX_LISTED).collect();
    // Spread evenly over the folder, first and last included.
    let n = pictures.len();
    let take = (count as usize).min(n);
    let picked: Vec<&PathBuf> = (0..take).filter_map(|i| pictures.get(if take <= 1 { 0 } else { i * (n - 1) / (take - 1) }).copied()).collect();
    let mut images = Vec::new();
    let mut used = Vec::new();
    for f in &picked {
        if let Ok(img) = read_picture(f) {
            images.push(img);
            used.push(shown(root, f));
        }
    }
    let mut out = json!({
        "folder": shown(root, dir),
        "pictures": n,
        "videos": videos,
        "folders": folders,
        "files": files.iter().filter(|f| f.is_file()).take(MAX_LISTED).map(|f| shown(root, f)).collect::<Vec<_>>(),
    });
    if !images.is_empty() {
        let file = view.join(format!("{}-sheet.png", safe_name(dir)));
        crate::project::write_atomic(&file, &encode_png(&sheet(&images, 4, 360))?)?;
        out["sheet"] = json!(shown(root, &file));
        out["sheet_shows"] = json!(used);
        out["note"] = json!("The sheet shows the pictures in sheet_shows, left to right and top to bottom. Open it, or one picture, to look.");
    }
    Ok(ToolOutput::Value(out))
}

/// A video's length in seconds, from what FFmpeg says about it (`Duration: 00:12:34.56`).
pub fn duration_of(ffmpeg_says: &str) -> Option<f64> {
    let after = ffmpeg_says.split("Duration:").nth(1)?.trim_start();
    let stamp = after.split(',').next()?.trim();
    let mut parts = stamp.split(':');
    let (h, m, s) = (parts.next()?.parse::<f64>().ok()?, parts.next()?.parse::<f64>().ok()?, parts.next()?.parse::<f64>().ok()?);
    let total = h * 3600.0 + m * 60.0 + s;
    (total.is_finite() && total >= 0.0).then_some(total)
}

/// The times to take frames at: those asked for, else `count` spread evenly from `start` to `end`.
pub fn frame_times(length: f64, p: &ViewParams, count: u32) -> Result<Vec<f64>, ToolError> {
    if !p.times.is_empty() {
        if p.times.len() > MAX_COUNT as usize {
            return Err(ToolError::invalid(format!("at most {MAX_COUNT} times")));
        }
        if let Some(t) = p.times.iter().find(|t| !t.is_finite() || **t < 0.0 || **t > length) {
            return Err(ToolError::invalid(format!("{t} s is outside the video (0 to {length:.1} s)")));
        }
        return Ok(p.times.clone());
    }
    let start = p.start.unwrap_or(0.0);
    let end = p.end.unwrap_or(length);
    if !(start.is_finite() && end.is_finite() && 0.0 <= start && start < end && end <= length + 0.5) {
        return Err(ToolError::invalid(format!("start and end must be within the video (0 to {length:.1} s), start before end")));
    }
    let span = (end - start).max(0.0);
    // Each frame in the middle of its share, so the very end (often black) isn't one.
    Ok((0..count).map(|i| start + span * (f64::from(i) + 0.5) / f64::from(count)).collect())
}

fn ffmpeg(ctx: &Ctx<'_>, exe: &Path, args: &[std::ffi::OsString]) -> Result<craft_anything_platform::process::Output, ToolError> {
    let cancel = ctx.cancel.clone();
    Process::new(exe)
        .args(args)
        .timeout(Duration::from_secs(120))
        .idle_timeout(Duration::from_secs(60))
        .stdout_cap(1 << 20)
        .stderr_cap(1 << 20)
        .cancel_when(move || cancel.is_cancelled())
        .label("FFmpeg")
        .run()
}

fn video(ctx: &mut Ctx<'_>, root: &Path, view: &Path, path: &Path, p: &ViewParams, count: u32) -> Result<ToolOutput, ToolError> {
    let exe = ctx.session.settings.engine_path(FFMPEG).ok_or_else(|| {
        ToolError::unavailable("FFmpeg is not installed, so videos can't be read.")
            .with_remediation("Install FFmpeg and set its path in Settings → Engines (any ffmpeg executable works).")
    })?;
    let native = craft_anything_platform::process::native_path(path);
    // `ffmpeg -i <video>` exits 1 (no output named) after describing the video, which is all we want.
    let info = ffmpeg(ctx, &exe, &["-hide_banner".into(), "-i".into(), native.clone()])?;
    let length = duration_of(&info.stderr_text()).ok_or_else(|| {
        ToolError::new(ErrorCode::GarbledOutput, format!("FFmpeg couldn't read {} as a video.", path.display()))
            .with_details(json!({"ffmpeg": craft_anything_platform::process::output_excerpt(&info.stderr_text())}))
    })?;
    let times = frame_times(length, p, count)?;
    let dir = view.join(safe_name(path));
    std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
    let mut frames = Vec::new();
    let mut images = Vec::new();
    for t in &times {
        if ctx.cancel.is_cancelled() {
            return Err(ToolError::cancelled());
        }
        ctx.report(None, format!("Taking the frame at {t:.1} s…"));
        let out = dir.join(format!("t{:08.2}.png", t).replace('.', "_").replace("_png", ".png"));
        let args: Vec<std::ffi::OsString> = vec![
            "-hide_banner".into(),
            "-loglevel".into(),
            "error".into(),
            "-y".into(),
            "-ss".into(),
            format!("{t:.3}").into(),
            "-i".into(),
            native.clone(),
            "-frames:v".into(),
            "1".into(),
            "-vf".into(),
            format!("scale='min({MAX_SIDE},iw)':-2").into(),
            craft_anything_platform::process::native_path(&out),
        ];
        let ran = ffmpeg(ctx, &exe, &args)?;
        if ran.code != Some(0) || !out.is_file() {
            return Err(craft_anything_platform::process::nonzero_error("FFmpeg", &ran));
        }
        if let Ok(img) = read_picture(&out) {
            images.push(img);
        }
        frames.push(json!({"at_secs": (t * 100.0).round() / 100.0, "picture": shown(root, &out)}));
    }
    let sheet_file = dir.join("sheet.png");
    if !images.is_empty() {
        crate::project::write_atomic(&sheet_file, &encode_png(&sheet(&images, 4, 360))?)?;
    }
    Ok(ToolOutput::Value(json!({
        "video": shown(root, path),
        "length_secs": (length * 10.0).round() / 10.0,
        "frames": frames,
        "sheet": (!images.is_empty()).then(|| shown(root, &sheet_file)),
        "note": "The sheet shows the frames in order, left to right and top to bottom. Open it, or a frame, to look; ask for times or a start and end to look closer.",
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inbox::InboxDir;
    use crate::workspace::{TargetRef, Workspace};

    #[test]
    fn video_lengths_and_frame_times() {
        let said = "Input #0, mov,mp4 from 'x.mp4':\n  Duration: 01:02:03.50, start: 0.000000, bitrate: 900 kb/s";
        assert_eq!(duration_of(said), Some(3723.5));
        assert_eq!(duration_of("no such thing"), None);
        assert_eq!(duration_of("Duration: N/A, start"), None);
        let p = |times: Vec<f64>, start: Option<f64>, end: Option<f64>| ViewParams { path: String::new(), count: None, times, start, end };
        assert_eq!(frame_times(100.0, &p(vec![], None, None), 4).unwrap(), vec![12.5, 37.5, 62.5, 87.5]);
        assert_eq!(frame_times(100.0, &p(vec![], Some(10.0), Some(20.0)), 2).unwrap(), vec![12.5, 17.5]);
        assert_eq!(frame_times(100.0, &p(vec![1.0, 99.0], None, None), 4).unwrap(), vec![1.0, 99.0]);
        assert!(frame_times(100.0, &p(vec![101.0], None, None), 4).is_err());
        assert!(frame_times(100.0, &p(vec![], Some(50.0), Some(40.0)), 4).is_err());
        assert!(frame_times(100.0, &p(vec![f64::NAN], None, None), 4).is_err());
    }

    /// A project with a BMP, a PNG and a folder of pictures; viewed through the tool.
    #[test]
    fn pictures_and_folders_are_shown_and_clean_room_keeps_to_the_project() {
        let d = tempfile::tempdir().unwrap();
        let ws = Workspace::create(d.path(), "game", "A game", TargetRef::None).unwrap();
        let frames = ws.root.join("frames");
        std::fs::create_dir_all(&frames).unwrap();
        let img = image::RgbaImage::from_fn(40, 30, |x, _| if x < 20 { image::Rgba([200, 0, 0, 255]) } else { image::Rgba([0, 0, 200, 255]) });
        for i in 0..5 {
            img.save(frames.join(format!("frame_{i:03}.png"))).unwrap();
        }
        image::DynamicImage::ImageRgba8(img.clone()).into_rgb8().save(ws.root.join("tile.bmp")).unwrap();
        let outside = tempfile::tempdir().unwrap();
        img.save(outside.path().join("theirs.png")).unwrap();
        let mut s = crate::testing::session();
        s.settings.deep_mode = false;
        let e = crate::Engine::new(s);
        e.session().ext.insert(std::sync::Arc::new(InboxDir(ws.inbox_dir())));
        let call = |p: Value| e.call("core_media_view", p, crate::CallOptions::new(crate::Caller::Mcp)).map(|o| o.to_json()["result"].clone());
        // A PNG in the project is named back as it is.
        let r = call(json!({"path": "frames/frame_000.png"})).unwrap();
        assert_eq!((r["picture"].as_str(), r["width"].as_u64()), (Some("frames/frame_000.png"), Some(40)), "{r}");
        // A BMP becomes a PNG in view/.
        let r = call(json!({"path": ws.root.join("tile.bmp").display().to_string()})).unwrap();
        assert_eq!(r["picture"], "view/tile.png", "{r}");
        assert!(ws.root.join("view/tile.png").is_file());
        // A folder: a sheet of pictures spread over it, first and last included.
        let r = call(json!({"path": "frames", "count": 3})).unwrap();
        assert_eq!(r["pictures"], 5);
        assert_eq!(r["sheet_shows"], json!(["frames/frame_000.png", "frames/frame_002.png", "frames/frame_004.png"]), "{r}");
        assert!(ws.root.join(r["sheet"].as_str().unwrap()).is_file());
        // Clean room: nothing outside the project.
        let err = call(json!({"path": outside.path().join("theirs.png").display().to_string()})).unwrap_err();
        assert_eq!(err.code, ErrorCode::NoPermission);
        // In Deep mode the original's own pictures can be looked at too (copied into view/).
        e.session().settings.deep_mode = true;
        assert_eq!(call(json!({"path": outside.path().join("theirs.png").display().to_string()})).unwrap()["picture"], "view/theirs.png");
        assert_eq!(call(json!({"path": "missing.png"})).unwrap_err().code, ErrorCode::NotFound);
        assert!(call(json!({"path": "tile.bmp", "count": 3})).is_ok());
    }

    /// Real pictures, folders and videos: set CRAFT_ANYTHING_LIVE_MEDIA to paths separated by `|`,
    /// CRAFT_ANYTHING_LIVE_FFMPEG to an ffmpeg program for videos, and CRAFT_ANYTHING_LIVE_MEDIA_OUT
    /// to a folder for the results, then run with --ignored. Deep mode, so paths may be anywhere.
    #[test]
    #[ignore = "live: needs real pictures, folders and videos"]
    fn live_view_real_media() {
        let (Ok(paths), Ok(out)) = (std::env::var("CRAFT_ANYTHING_LIVE_MEDIA"), std::env::var("CRAFT_ANYTHING_LIVE_MEDIA_OUT")) else { return };
        let ws = Workspace::create(Path::new(&out), "view", "Live media", TargetRef::None).unwrap();
        let mut s = crate::testing::session();
        s.settings.engines.only_configured = false;
        if let Ok(ff) = std::env::var("CRAFT_ANYTHING_LIVE_FFMPEG") {
            s.settings.engines.tools.ffmpeg = Some(PathBuf::from(ff));
        }
        s.settings.deep_mode = true;
        let e = crate::Engine::new(s);
        e.session().ext.insert(std::sync::Arc::new(InboxDir(ws.inbox_dir())));
        for path in paths.split('|') {
            let started = std::time::Instant::now();
            let r = e
                .call("core_media_view", json!({"path": path, "count": 8}), crate::CallOptions::new(crate::Caller::Mcp))
                .map(|o| o.to_json()["result"].clone());
            match r {
                Ok(v) => eprintln!("{path} ({:.1} s): {}", started.elapsed().as_secs_f64(), v.to_string().chars().take(900).collect::<String>()),
                Err(err) => panic!("{path}: {err:?}"),
            }
        }
        eprintln!("results in {}", ws.root.display());
    }
}
