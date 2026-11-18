//! Pictures of a running program's window, for studying how an app or game looks while it runs
//! (and comparing a rebuild with it). Uses the operating system's own capture through `xcap`, on
//! Windows and macOS; elsewhere it says it isn't available yet.

use craft_anything_evidence::{ErrorCode, ToolError};

/// Whether this system can picture a window: Windows and macOS for now (ROADMAP R2.4).
pub const SUPPORTED: bool = cfg!(any(windows, target_os = "macos"));

/// Why it can't, where it can't.
pub fn unsupported() -> ToolError {
    ToolError::new(ErrorCode::FeatureMissing, "Picturing a program's window works on Windows and macOS, not on this system yet.")
        .with_remediation("Add pictures of the original yourself (screenshots) instead.")
}

/// A window's picture: 8-bit RGBA, row by row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowShot {
    pub title: String,
    pub app: String,
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// Whether this app may see other programs' windows. Without Screen Recording, macOS hides window
/// names and the capture library skips those windows, so a program that opened one looks as if it
/// hadn't. Ask before starting a program: nothing can be pictured, and starting it can have effects.
pub fn check_can_see_windows() -> Result<(), ToolError> {
    #[cfg(target_os = "macos")]
    return permission_result(objc2_core_graphics::CGPreflightScreenCaptureAccess());
    #[cfg(not(target_os = "macos"))]
    Ok(())
}

#[cfg(target_os = "macos")]
fn permission_result(allowed: bool) -> Result<(), ToolError> {
    if allowed {
        return Ok(());
    }
    Err(ToolError::new(ErrorCode::NoPermission, "The program wasn't started: this app can't see windows without Screen Recording permission.")
        .with_remediation(
            "Allow the app running Craft Anything in System Settings → Privacy & Security → Screen Recording, restart that app, then run this again.",
        ))
}

/// Whether a window's owner is the program called `want` (lowercase): the name on its own or as
/// whole words, so `win` never finds "Window Server". The system's own windows are never the
/// program's, whatever it's called.
#[cfg(any(windows, target_os = "macos"))]
fn is_named(owner: &str, want: &str) -> bool {
    let owner = owner.to_ascii_lowercase();
    if want.is_empty() || owner == "window server" {
        return false;
    }
    owner.match_indices(want).any(|(at, _)| {
        let before = owner[..at].chars().next_back();
        let after = owner[at + want.len()..].chars().next();
        !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric)
    })
}

/// Where a program's window is: its handle (`id`, an HWND on Windows), its owner, and its place and
/// size on the screen in pixels (the same frame its picture covers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowRef {
    pub id: u32,
    pub pid: u32,
    pub title: String,
    pub app: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[cfg(any(windows, target_os = "macos"))]
fn window_ref(w: &xcap::Window) -> WindowRef {
    WindowRef {
        id: w.id().unwrap_or(0),
        pid: w.pid().unwrap_or(0),
        title: w.title().unwrap_or_default(),
        app: w.app_name().unwrap_or_default(),
        x: w.x().unwrap_or(0),
        y: w.y().unwrap_or(0),
        width: w.width().unwrap_or(0),
        height: w.height().unwrap_or(0),
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn all_windows() -> Result<Vec<xcap::Window>, ToolError> {
    xcap::Window::all().map_err(|e| ToolError::new(ErrorCode::FeatureMissing, format!("Can't list windows on this computer: {e}")))
}

#[cfg(any(windows, target_os = "macos"))]
fn usable(w: &xcap::Window) -> bool {
    !w.is_minimized().unwrap_or(true) && w.width().unwrap_or(0) > 32 && w.height().unwrap_or(0) > 32
}

/// The largest visible window that belongs to `pid`, or (when none does, as with a launcher that
/// starts the real program) to a process whose name matches `app_name`.
#[cfg(any(windows, target_os = "macos"))]
fn choose(windows: &[xcap::Window], pid: u32, app_name: Option<&str>) -> Option<usize> {
    let area = |w: &xcap::Window| u64::from(w.width().unwrap_or(0)) * u64::from(w.height().unwrap_or(0));
    let pick = |ok: &dyn Fn(&xcap::Window) -> bool| windows.iter().enumerate().filter(|(_, w)| usable(w) && ok(w)).max_by_key(|(_, w)| area(w)).map(|(i, _)| i);
    pick(&|w| w.pid().ok() == Some(pid)).or_else(|| {
        let want = app_name?.to_ascii_lowercase();
        pick(&|w| w.app_name().is_ok_and(|n| is_named(&n, &want)))
    })
}

#[cfg(any(windows, target_os = "macos"))]
fn no_window() -> ToolError {
    ToolError::new(ErrorCode::NotFound, "The program didn't show a window to picture.")
        .with_remediation("Give it longer to start (wait_secs), or check that it opens a window.")
}

#[cfg(any(windows, target_os = "macos"))]
fn shot_of(w: &xcap::Window) -> Result<WindowShot, ToolError> {
    let img = w.capture_image().map_err(|e| ToolError::new(ErrorCode::ProgramFailed, format!("Couldn't picture the window: {e}")))?;
    Ok(WindowShot {
        title: w.title().unwrap_or_default(),
        app: w.app_name().unwrap_or_default(),
        width: img.width(),
        height: img.height(),
        rgba: img.into_raw(),
    })
}

/// Picture the largest visible window that belongs to `pid`, or (when none does, as with a
/// launcher that starts the real program) to a process whose name matches `app_name`.
#[cfg(any(windows, target_os = "macos"))]
pub fn capture_window(pid: u32, app_name: Option<&str>) -> Result<WindowShot, ToolError> {
    let windows = all_windows()?;
    let i = choose(&windows, pid, app_name).ok_or_else(no_window)?;
    windows.get(i).ok_or_else(no_window).and_then(shot_of)
}

/// Find the window [`capture_window`] would picture, without picturing it.
#[cfg(any(windows, target_os = "macos"))]
pub fn find_window(pid: u32, app_name: Option<&str>) -> Result<WindowRef, ToolError> {
    let windows = all_windows()?;
    choose(&windows, pid, app_name).and_then(|i| windows.get(i)).map(window_ref).ok_or_else(no_window)
}

/// Picture the screen where `w` is: what's shown there, copied from the screen. Unlike
/// [`capture_window`] it doesn't ask the program to draw a copy, so a busy or paused game can't make
/// it wait (asking a busy game took 40 s a picture), but a window on top of it would be in the
/// picture too. `NotFound` when the window is off every screen.
#[cfg(any(windows, target_os = "macos"))]
pub fn capture_screen_area(w: &WindowRef) -> Result<WindowShot, ToolError> {
    let (x, y, width, height) = (i64::from(w.x), i64::from(w.y), i64::from(w.width), i64::from(w.height));
    let centre = |a: i64, len: i64| i32::try_from(a.saturating_add(len / 2)).unwrap_or(0);
    let failed = |e: xcap::XCapError| ToolError::new(ErrorCode::ProgramFailed, format!("Couldn't picture the screen: {e}"));
    let m = xcap::Monitor::from_point(centre(x, width), centre(y, height)).map_err(failed)?;
    let (mx, my) = (i64::from(m.x().map_err(failed)?), i64::from(m.y().map_err(failed)?));
    let (mw, mh) = (i64::from(m.width().map_err(failed)?), i64::from(m.height().map_err(failed)?));
    // The part of the window on this screen, relative to the screen.
    let (left, top) = (x.max(mx), y.max(my));
    let (right, bottom) = (x.saturating_add(width).min(mx.saturating_add(mw)), y.saturating_add(height).min(my.saturating_add(mh)));
    if right <= left || bottom <= top {
        return Err(ToolError::new(ErrorCode::NotFound, "The window is off screen."));
    }
    let to_u32 = |v: i64| u32::try_from(v).unwrap_or(0);
    let img = m.capture_region(to_u32(left - mx), to_u32(top - my), to_u32(right - left), to_u32(bottom - top)).map_err(failed)?;
    Ok(WindowShot { title: w.title.clone(), app: w.app.clone(), width: img.width(), height: img.height(), rgba: img.into_raw() })
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn capture_screen_area(_w: &WindowRef) -> Result<WindowShot, ToolError> {
    Err(unsupported())
}

/// Where the window with handle `id` is now; `NotFound` once it's closed or minimised.
#[cfg(any(windows, target_os = "macos"))]
pub fn locate_window(id: u32) -> Result<WindowRef, ToolError> {
    all_windows()?
        .iter()
        .find(|w| w.id().ok() == Some(id) && usable(w))
        .map(window_ref)
        .ok_or_else(|| ToolError::new(ErrorCode::NotFound, "The window is gone (closed or minimised).").with_remediation("Start the game again."))
}

/// The window with handle `id` as it is now (it may have moved), with its picture; `NotFound` once
/// it's closed or minimised.
#[cfg(any(windows, target_os = "macos"))]
pub fn capture_window_id(id: u32) -> Result<(WindowRef, WindowShot), ToolError> {
    let windows = all_windows()?;
    let w = windows
        .iter()
        .find(|w| w.id().ok() == Some(id) && usable(w))
        .ok_or_else(|| ToolError::new(ErrorCode::NotFound, "The window is gone (closed or minimised).").with_remediation("Start the game again."))?;
    Ok((window_ref(w), shot_of(w)?))
}

/// Linux and the BSDs: not built in yet (ROADMAP R2.4).
#[cfg(not(any(windows, target_os = "macos")))]
pub fn capture_window(_pid: u32, _app_name: Option<&str>) -> Result<WindowShot, ToolError> {
    Err(unsupported())
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn find_window(_pid: u32, _app_name: Option<&str>) -> Result<WindowRef, ToolError> {
    Err(unsupported())
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn locate_window(_id: u32) -> Result<WindowRef, ToolError> {
    Err(unsupported())
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn capture_window_id(_id: u32) -> Result<(WindowRef, WindowShot), ToolError> {
    Err(unsupported())
}

#[cfg(all(test, any(windows, target_os = "macos")))]
mod tests {
    use super::*;

    #[test]
    fn a_name_matches_whole_words_and_never_the_system() {
        assert!(is_named("Game", "game"));
        assert!(is_named("Game Launcher", "game"));
        assert!(is_named("game.exe", "game"));
        assert!(is_named("My Game Client", "my game"));
        assert!(!is_named("Window Server", "win"), "the menu bar was pictured as a program called win");
        assert!(!is_named("Window Server", "window"));
        assert!(!is_named("Trunk", "run"));
        assert!(!is_named("Game", ""));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_missing_permission_says_where_to_allow_it() {
        assert!(permission_result(true).is_ok());
        let e = permission_result(false).unwrap_err();
        assert_eq!(e.code, ErrorCode::NoPermission);
        assert!(e.message.contains("wasn't started"));
        assert!(e.remediation.as_deref().is_some_and(|r| r.contains("Screen Recording")), "{e:?}");
    }
}
