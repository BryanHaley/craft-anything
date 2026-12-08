//! The external engine table: one typed entry per optional program Craft Anything can use.
//!
//! Everything about an engine lives in its entry: the id, the name people see, the executables to
//! look for on each OS, standard install folders, what it is needed for, and how it gets installed
//! (by hand, a pinned download, or a guided setup). [`crate::locate`], the Settings → Engines page,
//! the `ToolPaths` overrides (checked against this table by a test in the engine crate), the doctor
//! and [`crate::install`] all read it. Adding an engine is one entry here, plus a pin if it is managed.
//!
//! The table is a `const` array rather than a data file: the strings are `'static` (no parsing, no
//! fallback path), a typo in a field is a compile error, and the SHA-256 pins can't be lost to a
//! file that failed to load.

/// The archive container of a pinned download.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveFormat {
    Zip,
    /// A gzip-compressed tar.
    TarGz,
    /// An xz-compressed tar.
    TarXz,
    /// Not an archive: the download itself, saved as `name` (a single `.jar`). [`crate::locate`]
    /// finds it in the engine's store folder by that name.
    File {
        name: &'static str,
    },
}

/// A pinned download for one engine on one host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pin {
    /// Host OS as in `std::env::consts::OS` (`linux`, `macos`, `windows`); `None` = any.
    pub os: Option<&'static str>,
    /// Host architecture as in `std::env::consts::ARCH` (`x86_64`, `aarch64`); `None` = any.
    pub arch: Option<&'static str>,
    /// The exact, versioned download URL (never a moving "latest" link).
    pub url: &'static str,
    /// The SHA-256 of that file (lowercase hex), checked against the publisher's own checksum.
    pub sha256: &'static str,
    pub format: ArchiveFormat,
    /// A leading archive folder to strip (platform-tools zips wrap everything in `platform-tools/`).
    pub strip_prefix: Option<&'static str>,
}

impl Pin {
    pub fn matches(&self, os: &str, arch: &str) -> bool {
        self.os.is_none_or(|o| o == os) && self.arch.is_none_or(|a| a == arch)
    }
}

/// How an engine gets onto the computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Install {
    /// The person installs it; we only find it.
    Manual,
    /// [`crate::install::install`] downloads, verifies and unpacks one of these pins.
    Pinned(&'static [Pin]),
    /// A dedicated setup flow uses these pins (Ghidra and the Java it runs on); `how` says where.
    /// `folder` is where that flow unpacks it in the engine store, which is where it's found.
    Guided { pins: &'static [Pin], how: &'static str, folder: &'static str },
}

/// Where a standard install folder starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base {
    /// An environment variable naming a folder (`ProgramFiles`, `LOCALAPPDATA`, `HOME`).
    Env(&'static str),
    /// A fixed folder (`/Applications`).
    Dir(&'static str),
}

/// A standard install location for a program that doesn't put itself on PATH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownPath {
    /// Host OS as in `std::env::consts::OS`.
    pub os: &'static str,
    pub base: Base,
    /// The executable, relative to `base`.
    pub rel: &'static str,
}

/// A folder that may hold an unpacked install: any sub-folder named after the engine (`ghidra_12.1.4_PUBLIC`,
/// `ghidra/11.4/…`) is searched, down to `depth` levels. Where people unzip a release, or where a
/// package manager unpacks one, when it isn't on PATH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownRoot {
    /// Host OS as in `std::env::consts::OS`.
    pub os: &'static str,
    pub base: Base,
    /// Folder relative to `base` (`""` for `base` itself, `"Downloads"`).
    pub rel: &'static str,
    /// How many folder levels below the root to look (1: the root's own sub-folders).
    pub depth: usize,
}

/// One optional external engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalEngine {
    /// Stable id: settings keys, `Requires::Engine`, the engine store folder.
    pub id: &'static str,
    /// The name people see ("Install {name} from Settings → Engines").
    pub name: &'static str,
    /// What Craft Anything uses it for, in a few plain words.
    pub needed_for: &'static str,
    /// Executable names on macOS and Linux, preferred first.
    pub exes: &'static [&'static str],
    /// Executable names on Windows, preferred first.
    pub exes_windows: &'static [&'static str],
    /// Standard install locations, searched after PATH.
    pub known_paths: &'static [KnownPath],
    /// Folders searched for an unpacked install of this engine, after the standard install locations.
    pub known_roots: &'static [KnownRoot],
    /// Whether Settings → Engines has a path override for it (`ToolPaths`). Ghidra has its own folder setting.
    pub path_setting: bool,
    pub install: Install,
    /// A file that makes a folder set as this engine's path the engine itself: a source checkout
    /// run by its own launcher (qvm's `python -m qvm`), with no executable inside to find.
    pub checkout: Option<&'static str>,
}

impl ExternalEngine {
    /// The same engine, also found as a source checkout: a folder holding `marker`.
    const fn with_checkout(self, marker: &'static str) -> ExternalEngine {
        ExternalEngine { checkout: Some(marker), ..self }
    }

    /// The executable names to look for on this computer.
    pub fn host_exes(&self) -> &'static [&'static str] {
        if cfg!(windows) { self.exes_windows } else { self.exes }
    }

    /// Its folder in the engine store: named after its id, unless a guided setup unpacks it
    /// elsewhere (the Java Ghidra's setup brings goes in `jdk`).
    pub fn store_folder(&self) -> &'static str {
        match self.install {
            Install::Guided { folder, .. } => folder,
            Install::Manual | Install::Pinned(_) => self.id,
        }
    }

    /// The pins for this engine, whether a generic or a guided install uses them.
    pub fn pins(&self) -> &'static [Pin] {
        match self.install {
            Install::Manual => &[],
            Install::Pinned(p) | Install::Guided { pins: p, .. } => p,
        }
    }

    /// The pin for a host OS and architecture, if there is one.
    pub fn pin_for(&self, os: &str, arch: &str) -> Option<&'static Pin> {
        self.pins().iter().find(|p| p.matches(os, arch))
    }

    /// The pin for this computer, if there is one.
    pub fn host_pin(&self) -> Option<&'static Pin> {
        self.pin_for(std::env::consts::OS, std::env::consts::ARCH)
    }

    /// Standard install locations on this computer, most common first (they may not exist).
    pub fn known_install_paths(&self) -> Vec<std::path::PathBuf> {
        let os = std::env::consts::OS;
        self.known_paths
            .iter()
            .filter(|k| k.os == os)
            .filter_map(|k| match k.base {
                Base::Env(var) => std::env::var_os(var).map(|v| std::path::Path::new(&v).join(k.rel)),
                Base::Dir(dir) => Some(std::path::Path::new(dir).join(k.rel)),
            })
            .collect()
    }

    /// The folders to search for an unpacked install on this OS, with how many levels down to look.
    pub fn known_root_folders(&self) -> Vec<(std::path::PathBuf, usize)> {
        let os = std::env::consts::OS;
        self.known_roots
            .iter()
            .filter(|k| k.os == os)
            .filter_map(|k| {
                let base = match k.base {
                    Base::Env(var) => std::path::PathBuf::from(std::env::var_os(var)?),
                    Base::Dir(dir) => std::path::PathBuf::from(dir),
                };
                Some((base.join(k.rel), k.depth))
            })
            .collect()
    }
}

const fn win(base: &'static str, rel: &'static str) -> KnownPath {
    KnownPath { os: "windows", base: Base::Env(base), rel }
}

const fn mac(base: Base, rel: &'static str) -> KnownPath {
    KnownPath { os: "macos", base, rel }
}

const fn linux(dir: &'static str, rel: &'static str) -> KnownPath {
    KnownPath { os: "linux", base: Base::Dir(dir), rel }
}

const fn linux_home(rel: &'static str) -> KnownPath {
    KnownPath { os: "linux", base: Base::Env("HOME"), rel }
}

const NO_PATHS: &[KnownPath] = &[];

/// Linux packages put Ghidra in a folder of its own and only a start script on PATH (`/usr/bin/ghidra`):
/// Arch and its derivatives in `/opt/ghidra`, Debian and Kali in `/usr/share/ghidra` (#85).
const GHIDRA_PATHS: &[KnownPath] = &[linux("/opt/ghidra", "support/analyzeHeadless"), linux("/usr/share/ghidra", "support/analyzeHeadless")];

const NO_ROOTS: &[KnownRoot] = &[];

const fn root(os: &'static str, base: Base, rel: &'static str, depth: usize) -> KnownRoot {
    KnownRoot { os, base, rel, depth }
}

/// Ghidra is unzipped by hand almost anywhere (#740): Program Files, the home folder, Downloads and
/// Desktop, and `/Applications`. Homebrew's cask unpacks to `Caskroom/ghidra/<version>/ghidra_…`, two
/// levels down. Linux packages and the Arch/Debian folders sit under the system's share and library
/// folders, one level down.
const GHIDRA_ROOTS: &[KnownRoot] = &[
    root("windows", Base::Env("ProgramFiles"), "", 1),
    root("windows", Base::Env("ProgramFiles(x86)"), "", 1),
    root("windows", Base::Env("USERPROFILE"), "", 1),
    root("windows", Base::Env("USERPROFILE"), "Downloads", 1),
    root("windows", Base::Env("USERPROFILE"), "Desktop", 1),
    root("macos", Base::Dir("/Applications"), "", 1),
    root("macos", Base::Env("HOME"), "", 1),
    root("macos", Base::Env("HOME"), "Downloads", 1),
    root("macos", Base::Env("HOME"), "Desktop", 1),
    root("macos", Base::Dir("/opt/homebrew/Caskroom/ghidra"), "", 2),
    root("macos", Base::Dir("/usr/local/Caskroom/ghidra"), "", 2),
    root("linux", Base::Dir("/opt"), "", 1),
    root("linux", Base::Dir("/usr/share"), "", 1),
    root("linux", Base::Dir("/usr/lib"), "", 1),
    root("linux", Base::Dir("/usr/local/share"), "", 1),
    root("linux", Base::Dir("/usr/local/lib"), "", 1),
    root("linux", Base::Env("HOME"), "", 1),
    root("linux", Base::Env("HOME"), "Downloads", 1),
    root("linux", Base::Env("HOME"), "Desktop", 1),
];

/// Browsers on Windows and macOS rarely put themselves on PATH.
const CHROMIUM_PATHS: &[KnownPath] = &[
    win("ProgramFiles", "Google/Chrome/Application/chrome.exe"),
    win("ProgramFiles(x86)", "Google/Chrome/Application/chrome.exe"),
    win("LOCALAPPDATA", "Google/Chrome/Application/chrome.exe"),
    win("ProgramFiles", "Microsoft/Edge/Application/msedge.exe"),
    win("ProgramFiles(x86)", "Microsoft/Edge/Application/msedge.exe"),
    win("LOCALAPPDATA", "Microsoft/Edge/Application/msedge.exe"),
    win("ProgramFiles", "BraveSoftware/Brave-Browser/Application/brave.exe"),
    win("ProgramFiles(x86)", "BraveSoftware/Brave-Browser/Application/brave.exe"),
    win("LOCALAPPDATA", "BraveSoftware/Brave-Browser/Application/brave.exe"),
    win("ProgramFiles", "Chromium/Application/chrome.exe"),
    win("ProgramFiles(x86)", "Chromium/Application/chrome.exe"),
    win("LOCALAPPDATA", "Chromium/Application/chrome.exe"),
    mac(Base::Dir("/Applications"), "Google Chrome.app/Contents/MacOS/Google Chrome"),
    mac(Base::Env("HOME"), "Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
    mac(Base::Dir("/Applications"), "Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
    mac(Base::Env("HOME"), "Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
    mac(Base::Dir("/Applications"), "Chromium.app/Contents/MacOS/Chromium"),
    mac(Base::Env("HOME"), "Applications/Chromium.app/Contents/MacOS/Chromium"),
    mac(Base::Dir("/Applications"), "Brave Browser.app/Contents/MacOS/Brave Browser"),
    mac(Base::Env("HOME"), "Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
    // Flatpak puts only a start script, named after the app, in its exports folder (#747).
    linux("/var/lib/flatpak/exports/bin", "com.google.Chrome"),
    linux("/var/lib/flatpak/exports/bin", "com.brave.Browser"),
    linux("/var/lib/flatpak/exports/bin", "org.chromium.Chromium"),
    linux("/var/lib/flatpak/exports/bin", "com.microsoft.Edge"),
    linux_home(".local/share/flatpak/exports/bin/com.google.Chrome"),
    linux_home(".local/share/flatpak/exports/bin/com.brave.Browser"),
    linux_home(".local/share/flatpak/exports/bin/org.chromium.Chromium"),
    linux_home(".local/share/flatpak/exports/bin/com.microsoft.Edge"),
];

/// Android platform-tools r37.0.1. SHA-256 computed from Google's files, whose size and SHA-1
/// match Google's SDK repository manifest (`dl.google.com/android/repository/repository2-3.xml`).
const ADB_PINS: &[Pin] = &[
    Pin {
        os: Some("linux"),
        arch: None,
        url: "https://dl.google.com/android/repository/platform-tools_r37.0.1-linux.zip",
        sha256: "d230f13842f60f782a8645f9c813f8f845bf36089ea7289f28c48f17979313f1",
        format: ArchiveFormat::Zip,
        strip_prefix: Some("platform-tools/"),
    },
    Pin {
        os: Some("macos"),
        arch: None,
        url: "https://dl.google.com/android/repository/platform-tools_r37.0.1-darwin.zip",
        sha256: "ee39ad5967e95c2a07f04dbcbde96b1a0c916ba376096db5d2f498b7727a5d1d",
        format: ArchiveFormat::Zip,
        strip_prefix: Some("platform-tools/"),
    },
    Pin {
        os: Some("windows"),
        arch: None,
        url: "https://dl.google.com/android/repository/platform-tools_r37.0.1-win.zip",
        sha256: "45f4d63113e895ebde0c90f194099a4676b6ac653bd28d54314a9e022bbc1a99",
        format: ArchiveFormat::Zip,
        strip_prefix: Some("platform-tools/"),
    },
];

/// Vineflower 1.12.0 (runs on Java; one .jar for every OS). SHA-256 as published on Maven Central
/// (`.jar.sha256`), the same as the GitHub release's asset digest.
const VINEFLOWER_PINS: &[Pin] = &[Pin {
    os: None,
    arch: None,
    url: "https://github.com/Vineflower/vineflower/releases/download/1.12.0/vineflower-1.12.0.jar",
    sha256: "1dfcfe974395734fa467ce620661c7623d05ba83670de0529b1fbd63ff548b9d",
    format: ArchiveFormat::File { name: "vineflower.jar" },
    strip_prefix: None,
}];

/// Rizin 0.9.1 for Windows x64 (the static build: one zip of 652 files, `rizin.exe` in its
/// `bin/`). SHA-256 as published in the GitHub release's asset digest. Other hosts install it by
/// hand: the Linux tar.xz unpacks to ~800 MB, more than an archive is unpacked in memory.
const RIZIN_PINS: &[Pin] = &[Pin {
    os: Some("windows"),
    arch: Some("x86_64"),
    url: "https://github.com/rizinorg/rizin/releases/download/v0.9.1/rizin-windows-static-v0.9.1.zip",
    sha256: "2d14e0a6ecba1196dcd742d63de83bbaffed2a7a78ef5a0a9b4e92a0f73d1d28",
    format: ArchiveFormat::Zip,
    strip_prefix: Some("rizin-win-installer-vs2019_static-64/"),
}];

/// Apktool 3.0.3 (runs on Java; one .jar for every OS). SHA-256 as published in the GitHub
/// release's asset digest.
const APKTOOL_PINS: &[Pin] = &[Pin {
    os: None,
    arch: None,
    url: "https://github.com/iBotPeaches/Apktool/releases/download/v3.0.3/apktool_3.0.3.jar",
    sha256: "dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423",
    format: ArchiveFormat::File { name: "apktool.jar" },
    strip_prefix: None,
}];

/// JADX 1.5.6 (runs on Java; one zip for every OS). SHA-256 as published in the GitHub release's
/// asset digest.
const JADX_PINS: &[Pin] = &[Pin {
    os: None,
    arch: None,
    url: "https://github.com/skylot/jadx/releases/download/v1.5.6/jadx-1.5.6.zip",
    sha256: "545ea2be9c242511bc145755cf4bda2485ade42966e096f8b4d3da2a230e8974",
    format: ArchiveFormat::Zip,
    strip_prefix: None,
}];

/// Ghidra 12.1.4 (any OS), as published in Ghidra's release notes. Installed by `ghidra::get`.
const GHIDRA_PINS: &[Pin] = &[Pin {
    os: None,
    arch: None,
    url: "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20260921.zip",
    sha256: "ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db",
    format: ArchiveFormat::Zip,
    strip_prefix: None,
}];

/// Temurin JDK 21 for Ghidra, as published in Adoptium's `.sha256.txt` (the same as the GitHub
/// asset digests). Installed by `ghidra::get` into `<store>/jdk/<one folder>/bin/java`: the archives
/// hold `jdk-21.0.12.1+1/`, and on macOS the JDK itself is in its `Contents/Home/`, so that part is
/// stripped down to `Home/`.
const JAVA_PINS: &[Pin] = &[
    Pin {
        os: Some("windows"),
        arch: Some("x86_64"),
        url: "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.12.1%2B1/OpenJDK21U-jdk_x64_windows_hotspot_21.0.12.1_1.zip",
        sha256: "f9d6e191ab098c0d416e7d588a24420a8621cd2f4720dab2459b8b7b2d2d8b4e",
        format: ArchiveFormat::Zip,
        strip_prefix: None,
    },
    Pin {
        os: Some("linux"),
        arch: Some("x86_64"),
        url: "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.12.1%2B1/OpenJDK21U-jdk_x64_linux_hotspot_21.0.12.1_1.tar.gz",
        sha256: "ce79869e1307ed8ee1e2baa86a412b1eb5b75d10a01006d788a6f968bcfaee94",
        format: ArchiveFormat::TarGz,
        strip_prefix: None,
    },
    Pin {
        os: Some("linux"),
        arch: Some("aarch64"),
        url: "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.12.1%2B1/OpenJDK21U-jdk_aarch64_linux_hotspot_21.0.12.1_1.tar.gz",
        sha256: "23e37e026f12f3e706f18938ff611db3032d075b09d0879a25d06718c773e223",
        format: ArchiveFormat::TarGz,
        strip_prefix: None,
    },
    Pin {
        os: Some("macos"),
        arch: Some("x86_64"),
        url: "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.12.1%2B1/OpenJDK21U-jdk_x64_mac_hotspot_21.0.12.1_1.tar.gz",
        sha256: "44db0f08196daf19a47f90d13388b0c943b67663cb537f998fe29e836fa842ce",
        format: ArchiveFormat::TarGz,
        strip_prefix: Some("jdk-21.0.12.1+1/Contents/"),
    },
    Pin {
        os: Some("macos"),
        arch: Some("aarch64"),
        url: "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.12.1%2B1/OpenJDK21U-jdk_aarch64_mac_hotspot_21.0.12.1_1.tar.gz",
        sha256: "3623232f33a9c3baadf304480b2535f9a3cba8a58d42ecbb438ba267315d9998",
        format: ArchiveFormat::TarGz,
        strip_prefix: Some("jdk-21.0.12.1+1/Contents/"),
    },
];

const GHIDRA_SETUP: &str = "Set up Ghidra from Settings → Engines (Deep mode); it brings its own Java.";

const fn manual(
    id: &'static str,
    name: &'static str,
    needed_for: &'static str,
    exes: &'static [&'static str],
    exes_windows: &'static [&'static str],
) -> ExternalEngine {
    ExternalEngine {
        id,
        name,
        needed_for,
        exes,
        exes_windows,
        known_paths: NO_PATHS,
        known_roots: NO_ROOTS,
        path_setting: true,
        install: Install::Manual,
        checkout: None,
    }
}

/// Every external engine. Ghidra first, then in the order of the Settings → Engines path list
/// (the `tool_paths!` list in the engine crate, which a test keeps identical to this order).
pub const ENGINES: &[ExternalEngine] = &[
    ExternalEngine {
        id: crate::ghidra::get::ID,
        name: "Ghidra",
        needed_for: "Deep mode: richer decompiled code",
        exes: &["analyzeHeadless"],
        exes_windows: &["analyzeHeadless.bat"],
        known_paths: GHIDRA_PATHS,
        known_roots: GHIDRA_ROOTS,
        path_setting: false,
        checkout: None,
        install: Install::Guided { pins: GHIDRA_PINS, how: GHIDRA_SETUP, folder: crate::ghidra::get::ID },
    },
    ExternalEngine {
        id: "adb",
        name: "Android platform tools (adb)",
        needed_for: "Android devices: apps, logs, screenshots",
        exes: &["adb"],
        exes_windows: &["adb.exe"],
        known_paths: NO_PATHS,
        known_roots: NO_ROOTS,
        path_setting: true,
        checkout: None,
        install: Install::Pinned(ADB_PINS),
    },
    ExternalEngine {
        id: "jadx",
        name: "JADX",
        needed_for: "Decompiling Android apps to Java (needs Java)",
        exes: &["jadx"],
        exes_windows: &["jadx.bat"],
        known_paths: NO_PATHS,
        known_roots: NO_ROOTS,
        path_setting: true,
        checkout: None,
        install: Install::Pinned(JADX_PINS),
    },
    ExternalEngine {
        id: "apktool",
        name: "Apktool",
        needed_for: "Decoding Android resources (needs Java)",
        exes: &["apktool"],
        exes_windows: &["apktool.bat"],
        known_paths: NO_PATHS,
        known_roots: NO_ROOTS,
        path_setting: true,
        checkout: None,
        install: Install::Pinned(APKTOOL_PINS),
    },
    ExternalEngine {
        id: "chromium",
        name: "a Chromium-based browser",
        needed_for: "Studying websites in a live browser",
        // Linux packages differ: Arch's Chrome is only google-chrome-stable, Debian's Brave only brave-browser (#841).
        exes: &[
            "chromium",
            "chromium-browser",
            "google-chrome",
            "google-chrome-stable",
            "chrome",
            "msedge",
            "microsoft-edge",
            "microsoft-edge-stable",
            "brave",
            "brave-browser",
            "brave-browser-stable",
        ],
        exes_windows: &["chrome.exe", "msedge.exe", "brave.exe"],
        known_paths: CHROMIUM_PATHS,
        known_roots: NO_ROOTS,
        path_setting: true,
        checkout: None,
        install: Install::Manual,
    },
    manual("frida", "Frida", "Tracing apps while they run", &["frida"], &["frida.exe"]),
    manual("gdb", "GDB", "Debugging native programs", &["gdb"], &["gdb.exe"]),
    manual("lldb", "LLDB", "Debugging Apple apps", &["lldb"], &["lldb.exe"]),
    manual("mitmdump", "mitmproxy (mitmdump)", "Recording an app's network traffic", &["mitmdump"], &["mitmdump.exe"]),
    manual("binwalk", "Binwalk", "Firmware carving (a second opinion)", &["binwalk"], &["binwalk.exe"]),
    manual("unblob", "Unblob", "Firmware unpacking (a second opinion)", &["unblob"], &[]),
    manual("ilspy", "ILSpy command line (ilspycmd)", ".NET decompiling (a second opinion)", &["ilspycmd"], &["ilspycmd.exe"]),
    ExternalEngine {
        id: "java",
        name: "Java runtime",
        needed_for: "Runs Ghidra, JADX and Apktool",
        exes: &["java"],
        exes_windows: &["java.exe"],
        known_paths: NO_PATHS,
        known_roots: NO_ROOTS,
        path_setting: true,
        checkout: None,
        install: Install::Guided { pins: JAVA_PINS, how: GHIDRA_SETUP, folder: crate::ghidra::get::JAVA_FOLDER },
    },
    manual("tshark", "Wireshark (tshark)", "Reading packet captures (a second opinion)", &["tshark"], &["tshark.exe"]),
    manual("objdump", "objdump (GNU binutils or LLVM)", "Disassembly (a second opinion)", &["objdump", "llvm-objdump"], &["objdump.exe", "llvm-objdump.exe"]),
    ExternalEngine {
        id: "rizin",
        name: "Rizin",
        needed_for: "Disassembly (a second opinion)",
        exes: &["rizin"],
        exes_windows: &["rizin.exe"],
        known_paths: NO_PATHS,
        known_roots: NO_ROOTS,
        path_setting: true,
        checkout: None,
        install: Install::Pinned(RIZIN_PINS),
    },
    manual("rtl433", "rtl_433", "Decoding radio recordings", &["rtl_433"], &["rtl_433.exe"]),
    ExternalEngine {
        id: "vineflower",
        name: "Vineflower",
        needed_for: "Decompiling Java classes and JARs (needs Java)",
        exes: &["vineflower"],
        exes_windows: &["vineflower.bat", "vineflower.cmd"],
        known_paths: NO_PATHS,
        known_roots: NO_ROOTS,
        path_setting: true,
        checkout: None,
        install: Install::Pinned(VINEFLOWER_PINS),
    },
    ExternalEngine {
        id: "imagemagick",
        name: "ImageMagick",
        needed_for: "Resizing, cropping and cutting out generated pictures",
        // ImageMagick 7's one program; never `convert`, which on Windows is a disk tool.
        exes: &["magick"],
        exes_windows: &["magick.exe"],
        known_paths: NO_PATHS,
        known_roots: IMAGEMAGICK_ROOTS,
        path_setting: true,
        checkout: None,
        install: Install::Manual,
    },
    // Reading videos (the original's walkthroughs). Often unpacked by hand or shipped inside another
    // tool under a longer name: set its path in Settings → Engines then.
    manual("ffmpeg", "FFmpeg", "Looking at videos frame by frame", &["ffmpeg"], &["ffmpeg.exe"]),
    manual("qemu", "QEMU (RISC-V)", "Booting operating systems and firmware", &["qemu-system-riscv64"], &["qemu-system-riscv64.exe"]),
    // A qvm checkout runs as `python -m qvm` in its folder: set the folder, or a `qvm` program.
    manual("qvm", "qvm (MAME Macs)", "Running classic Mac (68k) routines in an emulated Macintosh", &["qvm"], &["qvm.exe", "qvm.cmd"])
        .with_checkout("qvm/__main__.py"),
];

/// Windows installs ImageMagick in a versioned folder (`ImageMagick-7.1.1-Q16-HDRI`) under Program Files.
const IMAGEMAGICK_ROOTS: &[KnownRoot] = &[root("windows", Base::Env("ProgramFiles"), "", 1)];

/// llvm-mingw 20261104 (LLVM 23.1.5), the UCRT builds for Windows. SHA-256 as published in the
/// GitHub release's asset digests. Its clang targets every processor LLVM does, so it compiles for
/// Linux and the consoles' processors too (`--target=`), with `-c`.
const LLVM_MINGW_2315_PINS: &[Pin] = &[
    Pin {
        os: Some("windows"),
        arch: Some("x86_64"),
        url: "https://github.com/mstorsjo/llvm-mingw/releases/download/20261104/llvm-mingw-20261104-ucrt-x86_64.zip",
        sha256: "552191b5754c49a5a20723276a6fc56541ea1922c4c50b7b669022333fc1b40f",
        format: ArchiveFormat::Zip,
        strip_prefix: Some("llvm-mingw-20261104-ucrt-x86_64/"),
    },
    Pin {
        os: Some("windows"),
        arch: Some("aarch64"),
        url: "https://github.com/mstorsjo/llvm-mingw/releases/download/20261104/llvm-mingw-20261104-ucrt-aarch64.zip",
        sha256: "7d7f8387a8706639b0b47a629d6e23f8b3ef9acce67e9832b8cd4c5bb2816eab",
        format: ArchiveFormat::Zip,
        strip_prefix: Some("llvm-mingw-20261104-ucrt-aarch64/"),
    },
];

/// Compilers instruction matching can install (`formats::toolchain`'s catalogue names them in its
/// `[[get]]` entries). Kept apart from [`ENGINES`]: they have no row in Settings → Engines, and
/// each is one exact version, found in its own store folder.
pub const COMPILERS: &[ExternalEngine] = &[ExternalEngine {
    id: "llvmmingw2315",
    name: "Clang 23.1.5 (llvm-mingw 20261104)",
    needed_for: "Instruction matching: compiling with Clang 23.1.5",
    exes: &["clang"],
    exes_windows: &["clang.exe"],
    known_paths: NO_PATHS,
    known_roots: NO_ROOTS,
    path_setting: false,
    checkout: None,
    install: Install::Pinned(LLVM_MINGW_2315_PINS),
}];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn ids_are_unique_and_well_formed() {
        let mut seen = HashSet::new();
        for e in ENGINES.iter().chain(COMPILERS) {
            assert!(seen.insert(e.id), "duplicate engine id {}", e.id);
            assert!(!e.id.is_empty() && e.id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()), "bad id {}", e.id);
            assert!(!e.name.is_empty() && !e.needed_for.is_empty(), "{} needs a name and a purpose", e.id);
            assert!(!e.exes.is_empty() || !e.exes_windows.is_empty(), "{} has no executables", e.id);
            assert!(e.exes_windows.iter().all(|x| x.ends_with(".exe") || x.ends_with(".bat") || x.ends_with(".cmd")), "{}", e.id);
            assert!(e.exes.iter().all(|x| !x.contains('.')), "{}: unix names have no extension", e.id);
        }
        // Ghidra's folder is its own setting; every other engine has a path override.
        assert!(ENGINES.iter().all(|e| e.path_setting == (e.id != "ghidra")));
    }

    /// An install replaces its engine's store folder whole, so two engines sharing one (an engine
    /// named `jdk`, say, beside the Java in `jdk`) would delete each other's files.
    #[test]
    fn each_engine_has_its_own_store_folder() {
        let mut seen = HashSet::new();
        for e in ENGINES.iter().chain(COMPILERS) {
            assert!(seen.insert(e.store_folder()), "{} shares the store folder {}", e.id, e.store_folder());
        }
        assert_eq!(crate::engine("java").map(ExternalEngine::store_folder), Some(crate::ghidra::get::JAVA_FOLDER));
    }

    #[test]
    fn every_pin_is_versioned_https_with_a_sha256() {
        for e in ENGINES.iter().chain(COMPILERS) {
            if let Install::Pinned(p) | Install::Guided { pins: p, .. } = e.install {
                assert!(!p.is_empty(), "{} is managed but has no pins", e.id);
            }
            for p in e.pins() {
                assert!(p.url.starts_with("https://"), "{}: {}", e.id, p.url);
                assert!(!p.url.contains("latest"), "{}: moving link {}", e.id, p.url);
                assert_eq!(p.sha256.len(), 64, "{}: {}", e.id, p.url);
                assert!(p.sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{}: sha256 must be lowercase hex", e.id);
                assert!(p.os.is_none_or(|o| ["linux", "macos", "windows"].contains(&o)), "{}", e.id);
                assert!(p.arch.is_none_or(|a| ["x86_64", "aarch64"].contains(&a)), "{}", e.id);
            }
        }
    }

    #[test]
    fn a_single_file_pin_installs_and_is_found_by_its_name() {
        let vf = ENGINES.iter().find(|e| e.id == "vineflower").unwrap();
        let pin = vf.host_pin().unwrap();
        assert_eq!(pin.format, ArchiveFormat::File { name: "vineflower.jar" });
        let store = tempfile::tempdir().unwrap();
        let dir = store.path().join("vineflower");
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(crate::install::unpack(b"PK jar bytes", pin.format, &dir, None, None, &|_| {}).unwrap(), 1);
        assert_eq!(std::fs::read(dir.join("vineflower.jar")).unwrap(), b"PK jar bytes");
        assert!(crate::install::unpack(b"x", ArchiveFormat::File { name: "../evil.jar" }, &dir, None, None, &|_| {}).is_err());
        struct None_;
        impl crate::ToolPathLookup for None_ {
            fn override_for(&self, _: &str) -> Option<std::path::PathBuf> {
                None
            }
        }
        assert_eq!(crate::locate("vineflower", &None_, store.path()), Some(dir.join("vineflower.jar")));
    }

    #[test]
    fn pins_pick_the_host() {
        let adb = ENGINES.iter().find(|e| e.id == "adb").unwrap();
        for os in ["linux", "macos", "windows"] {
            assert!(adb.pin_for(os, "x86_64").is_some_and(|p| p.os == Some(os)));
        }
        assert!(adb.pin_for("freebsd", "x86_64").is_none());
        let java = ENGINES.iter().find(|e| e.id == "java").unwrap();
        assert!(java.pin_for("windows", "x86_64").is_some());
        assert!(java.pin_for("windows", "aarch64").is_none());
        let jadx = ENGINES.iter().find(|e| e.id == "jadx").unwrap();
        assert!(jadx.pin_for("freebsd", "riscv64").is_some());
        assert!(ENGINES.iter().find(|e| e.id == "gdb").unwrap().host_pin().is_none());
    }
}
