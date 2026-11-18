//! `assets_image_edit`: finish a picture in the project with ImageMagick: resize, crop, trim,
//! pad, make a colour transparent (chroma key), rotate or flip, and save it as a PNG or an icon
//! (.ico). Generated pictures rarely come out at the size or shape a game needs (an icon is a
//! small square with a transparent background), so the builder asks for a plain background and
//! cuts it out here. The steps are typed and checked; nothing the caller writes reaches
//! ImageMagick as an option of its own, so it can't read or write anything else.

use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use crate::tools::interaction_tools::{inbox, inside, resolve, workspace_of};
use crate::workspace::Workspace;
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::process::Process;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The engine id ImageMagick is found by (Settings → Engines).
pub const ENGINE: &str = "imagemagick";
/// The largest side a step may ask for.
const MAX_SIDE: u32 = 8192;
/// At most this many steps in one call.
const MAX_STEPS: usize = 16;

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: "assets_image_edit",
        title: "Edit a picture",
        summary: "Finish a picture in the project with ImageMagick (free, nothing leaves the computer): `image` is a picture inside app/ (as assets_image_generate saved it) or the project (reference/…); `save_as` is where to write it inside app/, ending in .png, or .ico for a Windows icon (16 to 256 px sizes made from it). `steps` run in order, each an object with `op`: resize {width, height?, fit: contain (default, keeps the shape inside the box) | cover (fills the box, cropping the rest) | stretch}; crop {x, y, width, height}; trim {fuzz?} (cut away a plain border); remove_background {fuzz?} (make the background transparent: the corner's colour, from the edges in and in any holes; default fuzz 25, raise it for a fringe, lower it if the subject loses parts); pad {width, height, background?} (centre it on a canvas, transparent by default); chroma_key {color, fuzz?} (make a colour transparent, e.g. #00FF00 with fuzz 20 for a green background; use it before resize); rotate {degrees}; flip {direction: horizontal | vertical}. fuzz is a percentage (0-100, default 10). For an icon: generate it on a plain, solid background unlike the subject (the colour may come out slightly different), then remove_background, trim, pad to a square and resize. Returns where it was saved and its size.",
        beginner: "Resizes, crops or cuts out the background of a picture for your game.",
        toolset: Toolset::Core,
        effects: Effects::WRITES_FILESYSTEM,
        requires: Requires::Engine(ENGINE),
        input_schema: schema_of::<EditParams>,
        run: assets_image_edit,
    }]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EditParams {
    /// The picture to start from: inside app/ (e.g. Assets/icon.png) or the project (reference/picture-1.png).
    pub image: String,
    /// Where to save the result inside app/, ending in .png or .ico. May be the same as `image`.
    pub save_as: String,
    /// What to do, in order.
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Fit {
    /// Keep the shape, inside the box.
    #[default]
    Contain,
    /// Fill the box, cropping what's outside it.
    Cover,
    /// Exactly the box, changing the shape.
    Stretch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Horizontal,
    Vertical,
}

/// One edit.
#[derive(Debug, Clone, PartialEq, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    Resize {
        width: u32,
        /// Same as width when left out.
        #[serde(default)]
        height: Option<u32>,
        #[serde(default)]
        fit: Fit,
    },
    Crop {
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    },
    Trim {
        #[serde(default)]
        fuzz: Option<f64>,
    },
    Pad {
        width: u32,
        height: u32,
        /// A colour (#RRGGBB, #RRGGBBAA or a name such as white); transparent when left out.
        #[serde(default)]
        background: Option<String>,
    },
    ChromaKey {
        /// The colour to make transparent: #RRGGBB or a name such as lime.
        color: String,
        #[serde(default)]
        fuzz: Option<f64>,
    },
    /// Cut away the background: the colour at the picture's corner, flooded in from all four
    /// corners (so shadows on it go too) and then wherever else it shows (holes in the subject).
    RemoveBackground {
        #[serde(default)]
        fuzz: Option<f64>,
    },
    Rotate {
        degrees: f64,
    },
    Flip {
        direction: Direction,
    },
}

fn side(name: &str, v: u32) -> Result<u32, ToolError> {
    if (1..=MAX_SIDE).contains(&v) { Ok(v) } else { Err(ToolError::invalid(format!("{name} must be 1 to {MAX_SIDE}"))) }
}

fn fuzz(f: Option<f64>) -> Result<String, ToolError> {
    let f = f.unwrap_or(10.0);
    if f.is_finite() && (0.0..=100.0).contains(&f) { Ok(format!("{f}%")) } else { Err(ToolError::invalid("fuzz must be 0 to 100")) }
}

/// A colour ImageMagick reads as nothing but a colour: `#RGB`/`#RRGGBB`/`#RRGGBBAA`, or a plain name.
fn colour(c: &str) -> Result<String, ToolError> {
    let c = c.trim();
    let hex = c.strip_prefix('#').is_some_and(|h| matches!(h.len(), 3 | 6 | 8) && h.chars().all(|ch| ch.is_ascii_hexdigit()));
    let name = !c.is_empty() && c.len() <= 32 && c.chars().all(|ch| ch.is_ascii_alphabetic());
    if hex || name { Ok(c.to_string()) } else { Err(ToolError::invalid(format!("{c:?} isn't a colour: use #RRGGBB or a name such as white"))) }
}

/// ImageMagick's options for the steps, in order. `corner` is the source picture's corner colour,
/// which `remove_background` keys out (read first with [`corner_colour`]).
pub fn step_args(steps: &[Step], corner: Option<&str>) -> Result<Vec<String>, ToolError> {
    if steps.is_empty() || steps.len() > MAX_STEPS {
        return Err(ToolError::invalid(format!("give 1 to {MAX_STEPS} steps")));
    }
    let mut a: Vec<String> = Vec::new();
    let mut push = |items: &[&str]| a.extend(items.iter().map(|s| s.to_string()));
    for step in steps {
        match step {
            Step::Resize { width, height, fit } => {
                let (w, h) = (side("width", *width)?, side("height", height.unwrap_or(*width))?);
                let box_ = format!("{w}x{h}");
                match fit {
                    Fit::Contain => push(&["-resize", &box_]),
                    Fit::Stretch => push(&["-resize", &format!("{box_}!")]),
                    Fit::Cover => push(&["-resize", &format!("{box_}^"), "-gravity", "center", "-extent", &box_, "+gravity"]),
                }
            }
            Step::Crop { x, y, width, height } => {
                let (w, h) = (side("width", *width)?, side("height", *height)?);
                if *x > MAX_SIDE || *y > MAX_SIDE {
                    return Err(ToolError::invalid(format!("x and y must be 0 to {MAX_SIDE}")));
                }
                push(&["-crop", &format!("{w}x{h}+{x}+{y}"), "+repage"]);
            }
            Step::Trim { fuzz: f } => push(&["-fuzz", &fuzz(*f)?, "-trim", "+repage"]),
            Step::Pad { width, height, background } => {
                let (w, h) = (side("width", *width)?, side("height", *height)?);
                let bg = background.as_deref().map(colour).transpose()?.unwrap_or_else(|| "none".into());
                push(&["-background", &bg, "-gravity", "center", "-extent", &format!("{w}x{h}"), "+gravity"]);
            }
            Step::ChromaKey { color, fuzz: f } => push(&["-alpha", "set", "-fuzz", &fuzz(*f)?, "-transparent", &colour(color)?]),
            Step::RemoveBackground { fuzz: f } => {
                let f = f.unwrap_or(25.0);
                let flood = fuzz(Some(f))?;
                // Elsewhere less loosely, so the subject's own colours near the background stay.
                let rest = fuzz(Some(f * 0.7))?;
                let corner = corner.ok_or_else(|| ToolError::internal("the background colour wasn't read"))?;
                push(&["-alpha", "set", "-fill", "none", "-fuzz", &flood]);
                for at in ["0,0", "%[fx:w-1],0", "0,%[fx:h-1]", "%[fx:w-1],%[fx:h-1]"] {
                    push(&["-draw", &format!("alpha {at} floodfill")]);
                }
                push(&["-fuzz", &rest, "-transparent", corner]);
            }
            Step::Rotate { degrees } => {
                if !degrees.is_finite() || degrees.abs() > 360.0 {
                    return Err(ToolError::invalid("degrees must be -360 to 360"));
                }
                push(&["-background", "none", "-rotate", &format!("{degrees}"), "+repage"]);
            }
            Step::Flip { direction } => push(&[if *direction == Direction::Vertical { "-flip" } else { "-flop" }]),
        }
    }
    Ok(a)
}

/// The picture to start from: inside app/ first (where generated pictures are), then the project.
fn source(ws: &Workspace, image: &str) -> Result<PathBuf, ToolError> {
    let rel = image.trim().trim_start_matches("./");
    let app = ws.app_dir();
    let candidates = [
        resolve(&app, rel.trim_start_matches("app/").trim_start_matches("app\\")).filter(|p| inside(&app, p)),
        resolve(&ws.root, rel).filter(|p| inside(&ws.root, p)),
    ];
    let path = candidates.into_iter().flatten().find(|p| p.is_file()).ok_or_else(|| {
        ToolError::new(ErrorCode::NotFound, format!("There's no picture at {image:?} in the project."))
            .with_remediation("Give a path inside app/ or the project, as the tool that made it returned it.")
    })?;
    let ext = path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    if !matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp") {
        return Err(ToolError::invalid("image must be a PNG, JPEG, WebP, GIF or BMP picture"));
    }
    let size = std::fs::metadata(&path).map_err(|e| ToolError::io(path.display(), e))?.len();
    if size > 50 << 20 {
        return Err(ToolError::invalid("that picture is over 50 MB"));
    }
    Ok(path)
}

/// Where to save inside app/: (full path, path relative to app/, is an icon).
fn target(ws: &Workspace, save_as: &str) -> Result<(PathBuf, String, bool), ToolError> {
    let app = ws.app_dir();
    let rel = save_as.trim().trim_start_matches("./").trim_start_matches("app/").trim_start_matches("app\\");
    let path = resolve(&app, rel).filter(|p| inside(&app, p) && *p != app).ok_or_else(|| ToolError::invalid("save_as must be a file path inside app/"))?;
    let ext = path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    let icon = match ext.as_str() {
        "png" => false,
        "ico" => true,
        _ => return Err(ToolError::invalid("save_as must end in .png or .ico")),
    };
    let shown = path.strip_prefix(&app).unwrap_or(&path).display().to_string().replace('\\', "/");
    Ok((path, shown, icon))
}

fn assets_image_edit(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: EditParams = parse_params(params)?;
    // Checked before anything runs; the background colour is read once the picture is found.
    step_args(&p.steps, Some("white"))?;
    let not_project = || ToolError::new(ErrorCode::FeatureMissing, "Pictures can only be edited inside a Craft Anything project.");
    let ws = inbox(ctx).and_then(|i| workspace_of(&i)).ok_or_else(not_project)?;
    let input = source(&ws, &p.image)?;
    let (output, shown, icon) = target(&ws, &p.save_as)?;
    let magick = ctx.session.settings.engine_path(ENGINE).ok_or_else(|| {
        ToolError::unavailable("ImageMagick is not installed.").with_remediation(
            "Install ImageMagick 7 (the `magick` program) and set its path in Settings → Engines, or make the picture the right size when generating it.",
        )
    })?;
    let corner = if p.steps.iter().any(|s| matches!(s, Step::RemoveBackground { .. })) { Some(corner_colour(ctx, &magick, &input)?) } else { None };
    let ops = step_args(&p.steps, corner.as_deref())?;
    if let Some(parent) = output.parent() {
        std::fs::create_dir_all(parent).map_err(|e| ToolError::io(parent.display(), e))?;
    }
    // Written beside the result first, so a failed edit leaves the original (and `image` may be `save_as`).
    let ext = if icon { "ico" } else { "png" };
    let scratch = output.with_file_name(format!(".edit-{}.{ext}", std::process::id()));
    let mut args: Vec<OsString> = vec![native(&input)];
    args.extend(ops.into_iter().map(OsString::from));
    if icon {
        args.extend(["-background", "none", "-define", "icon:auto-resize=256,128,64,48,32,16"].map(OsString::from));
    }
    // PNG32 keeps the transparency a key or a pad made, whatever the source was.
    let mut out_arg = OsString::from(if icon { "ICO:" } else { "PNG32:" });
    out_arg.push(native(&scratch));
    args.push(out_arg);
    ctx.report(None, "Editing the picture…");
    let out = magick_run(ctx, &magick, &args);
    let ok = matches!(&out, Ok(o) if o.code == Some(0)) && scratch.is_file();
    if !ok {
        let _ = std::fs::remove_file(&scratch);
        return Err(match out {
            Ok(o) => craft_anything_platform::process::nonzero_error("ImageMagick", &o),
            Err(e) => e,
        });
    }
    let bytes = std::fs::read(&scratch).map_err(|e| ToolError::io(scratch.display(), e));
    let _ = std::fs::remove_file(&scratch);
    let bytes = bytes?;
    crate::project::write_atomic(&output, &bytes)?;
    let mut result = json!({"saved": shown, "bytes": bytes.len()});
    if !icon && let Ok((w, h)) = crate::tools::web_common::png_dimensions(&bytes) {
        result["width"] = json!(w);
        result["height"] = json!(h);
    }
    Ok(ToolOutput::Value(result))
}

fn magick_run(ctx: &Ctx<'_>, magick: &Path, args: &[OsString]) -> Result<craft_anything_platform::process::Output, ToolError> {
    let cancel = ctx.cancel.clone();
    Process::new(magick)
        .args(args)
        // Never ImageMagick's own settings or anything it might find beside the picture.
        .env("MAGICK_CONFIGURE_PATH", "")
        .timeout(Duration::from_secs(120))
        .idle_timeout(Duration::from_secs(120))
        .stdout_cap(1 << 20)
        .stderr_cap(1 << 20)
        .cancel_when(move || cancel.is_cancelled())
        .label("ImageMagick")
        .run()
}

/// The colour just inside the picture's top-left corner (`srgb(64,180,76)`), as ImageMagick names it.
fn corner_colour(ctx: &Ctx<'_>, magick: &Path, input: &Path) -> Result<String, ToolError> {
    let args = [native(input), "-format".into(), "%[pixel:p{2,2}]".into(), "info:".into()];
    let out = magick_run(ctx, magick, &args)?;
    if out.code != Some(0) {
        return Err(craft_anything_platform::process::nonzero_error("ImageMagick", &out));
    }
    let c = String::from_utf8_lossy(&out.stdout).trim().to_string();
    // Only a colour goes back in as an argument.
    let ok = !c.is_empty() && c.len() <= 64 && c.chars().all(|ch| ch.is_ascii_alphanumeric() || "(),.%# ".contains(ch));
    if ok { Ok(c) } else { Err(ToolError::new(ErrorCode::GarbledOutput, format!("ImageMagick named the background colour {c:?}"))) }
}

/// A path as the system's programs read it (`\` on Windows).
fn native(p: &Path) -> OsString {
    craft_anything_platform::process::native_path(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn steps(v: Value) -> Result<Vec<String>, ToolError> {
        let s: Vec<Step> = serde_json::from_value(v).map_err(|e| ToolError::invalid(e.to_string()))?;
        step_args(&s, Some("srgb(64,180,76)"))
    }

    #[test]
    fn steps_become_imagemagick_options_and_bad_ones_are_refused() {
        let a = steps(json!([
            {"op": "chroma_key", "color": "#00FF00", "fuzz": 20},
            {"op": "trim"},
            {"op": "pad", "width": 300, "height": 300},
            {"op": "resize", "width": 64},
            {"op": "resize", "width": 100, "height": 50, "fit": "cover"},
            {"op": "crop", "x": 1, "y": 2, "width": 3, "height": 4},
            {"op": "flip", "direction": "vertical"},
        ]))
        .unwrap();
        let bg = steps(json!([{"op": "remove_background"}])).unwrap().join(" ");
        assert!(bg.contains("-fuzz 25% -draw alpha 0,0 floodfill") && bg.ends_with("-fuzz 17.5% -transparent srgb(64,180,76)"), "{bg}");
        assert_eq!(
            a.join(" "),
            "-alpha set -fuzz 20% -transparent #00FF00 -fuzz 10% -trim +repage -background none -gravity center -extent 300x300 +gravity -resize 64x64 -resize 100x50^ -gravity center -extent 100x50 +gravity -crop 3x4+1+2 +repage -flip"
        );
        for bad in [
            json!([]),
            json!([{"op": "resize", "width": 0}]),
            json!([{"op": "resize", "width": 9000}]),
            json!([{"op": "chroma_key", "color": "@/etc/passwd"}]),
            json!([{"op": "chroma_key", "color": "red; rm"}]),
            json!([{"op": "pad", "width": 2, "height": 2, "background": "-write x.png"}]),
            json!([{"op": "trim", "fuzz": 101}]),
            json!([{"op": "rotate", "degrees": 1e9}]),
            json!([{"op": "resize", "width": 4, "extra": "-write"}]),
            json!([{"op": "shell"}]),
        ] {
            assert!(steps(bad.clone()).is_err(), "{bad}");
        }
        assert_eq!(colour(" white ").unwrap(), "white");
        assert!(colour("#abc").is_ok() && colour("#11223344").is_ok() && colour("#12345").is_err());
    }

    #[test]
    fn pictures_come_from_the_project_and_go_inside_app() {
        let d = tempfile::tempdir().unwrap();
        let ws = Workspace::create(d.path(), "game", "A game", crate::workspace::TargetRef::None).unwrap();
        std::fs::create_dir_all(ws.app_dir().join("Assets")).unwrap();
        std::fs::write(ws.app_dir().join("Assets/icon.png"), b"x").unwrap();
        assert_eq!(source(&ws, "Assets/icon.png").unwrap(), ws.app_dir().join("Assets/icon.png"));
        assert_eq!(source(&ws, "app/Assets/icon.png").unwrap(), ws.app_dir().join("Assets/icon.png"));
        assert_eq!(source(&ws, "../../x.png").unwrap_err().code, ErrorCode::NotFound);
        std::fs::write(ws.app_dir().join("notes.txt"), b"x").unwrap();
        assert!(source(&ws, "notes.txt").is_err(), "pictures only");
        assert_eq!(target(&ws, "Assets/icon.ico").unwrap().1, "Assets/icon.ico");
        assert!(target(&ws, "Assets/icon.ico").unwrap().2);
        assert!(target(&ws, "../outside.png").is_err() && target(&ws, "icon.svg").is_err());
    }

    /// A real run when ImageMagick is installed (skipped otherwise): a green-backed square becomes
    /// a transparent 64×64 icon and an .ico.
    #[test]
    fn a_green_background_is_cut_out_with_the_installed_imagemagick() {
        let mut s = crate::testing::session();
        s.settings.engines.only_configured = false;
        let Some(_) = s.settings.engine_path(ENGINE) else { return };
        let d = tempfile::tempdir().unwrap();
        let ws = Workspace::create(d.path(), "game", "A game", crate::workspace::TargetRef::None).unwrap();
        // 40×40 pure green with a red 10×20 block in the middle.
        let mut rgba = Vec::new();
        for y in 0..40u32 {
            for x in 0..40u32 {
                let red = (15..25).contains(&x) && (10..30).contains(&y);
                rgba.extend_from_slice(if red { &[220, 20, 20, 255] } else { &[0, 255, 0, 255] });
            }
        }
        let png = crate::tools::web_common::encode_png(&crate::tools::web_common::Image { width: 40, height: 40, rgba }).unwrap();
        std::fs::create_dir_all(ws.app_dir()).unwrap();
        std::fs::write(ws.app_dir().join("raw.png"), png).unwrap();
        let e = crate::Engine::new(s);
        e.session().ext.insert(std::sync::Arc::new(crate::inbox::InboxDir(ws.inbox_dir())));
        let call = |p: Value| e.call("assets_image_edit", p, crate::CallOptions::new(crate::Caller::Mcp)).map(|o| o.to_json()["result"].clone());
        let steps = json!([{"op": "remove_background"}, {"op": "trim"}, {"op": "pad", "width": 20, "height": 20}, {"op": "resize", "width": 64}]);
        let r = call(json!({"image": "raw.png", "save_as": "Assets/icon.png", "steps": steps})).unwrap();
        assert_eq!((r["saved"].as_str(), r["width"].as_u64(), r["height"].as_u64()), (Some("Assets/icon.png"), Some(64), Some(64)), "{r}");
        let img = crate::tools::web_common::decode_png(&std::fs::read(ws.app_dir().join("Assets/icon.png")).unwrap()).unwrap();
        let px = |x: u32, y: u32| img.rgba.get(((y * img.width + x) * 4) as usize..((y * img.width + x) * 4 + 4) as usize).unwrap().to_vec();
        assert_eq!(px(0, 0)[3], 0, "the corner is transparent");
        assert_eq!(px(32, 32)[3], 255, "the middle is the red block");
        assert!(px(32, 32)[0] > 150 && px(32, 32)[1] < 80);
        let r = call(json!({"image": "Assets/icon.png", "save_as": "icon.ico", "steps": [{"op": "resize", "width": 256}]})).unwrap();
        let ico = std::fs::read(ws.app_dir().join("icon.ico")).unwrap();
        assert!(ico.starts_with(&[0, 0, 1, 0]) && ico.get(4).copied().unwrap_or(0) >= 6, "an icon with several sizes: {r}");
        // A failed edit leaves nothing behind.
        assert!(
            call(json!({"image": "raw.png", "save_as": "x.png", "steps": [{"op": "crop", "x": 500, "y": 500, "width": 10, "height": 10}]})).is_ok()
                || !ws.app_dir().join("x.png").exists()
        );
        let leftovers: Vec<_> = std::fs::read_dir(ws.app_dir()).unwrap().flatten().filter(|f| f.file_name().to_string_lossy().starts_with(".edit-")).collect();
        assert!(leftovers.is_empty());
    }
}
