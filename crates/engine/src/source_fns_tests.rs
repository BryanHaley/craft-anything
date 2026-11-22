use super::*;

/// The functions an AST dump defines in `main`, as `name first-last`.
fn listed(dump: &str, main: &str) -> Vec<String> {
    let mut r = AstReader::new(main);
    for l in dump.lines() {
        r.line(l);
    }
    r.finish().into_iter().map(|(n, a, b)| format!("{n} {a}-{b}")).collect()
}

/// clang's dump of a C file with a header, a prototype, a global array, a comment naming a call,
/// a definition whose return type is on the line before its name (xv6's style), and a function
/// a macro from the header generates. Made with
/// `clang -std=gnu17 -fsyntax-only -w -fno-color-diagnostics -Xclang -ast-dump fixture.c`.
#[test]
fn c_functions_are_read_from_clangs_tree_with_their_lines() {
    let dump = include_str!("source_fns/fixtures/fixture.c.ast");
    assert_eq!(listed(dump, "fixture.c"), ["walk 6-10", "helper 11-11", "main 13-13"]);
    // A header's own function belongs to the header (as does one a macro of it generates).
    assert_eq!(listed(dump, "./fix.h"), ["header_fn 1-1", "get_level 2-2"]);
}

/// The C++ sample: an inline constructor and operator, a destructor, a member template used with
/// two types (instantiated twice, one function), a conversion operator, out-of-class definitions
/// of a constructor and a method, a lambda (its call operator isn't one of the file's functions),
/// implicit members and a prototype left out.
#[test]
fn cpp_methods_templates_and_out_of_class_definitions_are_read_once_each() {
    let dump = include_str!("source_fns/fixtures/fixture.cpp.ast");
    assert_eq!(
        listed(dump, "fixture.cpp"),
        ["Vec 2-2", "operator== 2-2", "~Player 6-6", "clamp 8-8", "operator bool 9-9", "Player 13-13", "score 14-17", "main 20-20"]
    );
}

#[test]
fn locations_carry_their_file_and_line_forward_and_read_paths_with_drives_and_spaces() {
    let mut r = AstReader::new(r"D:\My Projects\app\src\main.c");
    let dump = [
        r"TranslationUnitDecl 0x1 <<invalid sloc>> <invalid sloc>",
        r"|-FunctionDecl 0x2 <D:\My Projects\app\src\main.c:3:1, line:9:1> line:4:1 used walk 'int (void)'",
        r"| `-CompoundStmt 0x3 <line:5:1, line:9:1>",
        r"|-FunctionDecl 0x4 <C:\inc\x.h:1:1, col:20> col:5 in_header 'int (void)'",
        r"| `-CompoundStmt 0x5 <col:10, col:20>",
        r"|-FunctionDecl 0x6 <D:\My Projects\app\src\main.c:11:1, col:30> col:5 tiny 'int (void)' <Spelling=x>",
        r"| `-CompoundStmt 0x7 <col:20, col:30>",
        r"`-FunctionDecl 0x8 <line:12:1, col:20> col:5 proto 'int (void)'",
    ];
    for l in dump {
        r.line(l);
    }
    assert_eq!(r.finish(), [("walk".to_string(), 3, 9), ("tiny".to_string(), 11, 11)]);
}

#[test]
fn hostile_dump_lines_are_read_without_panicking() {
    let mut r = AstReader::new("a.c");
    for l in [
        "",
        "<",
        ">>>",
        "|-FunctionDecl",
        "|-FunctionDecl 0x1 <",
        "|-FunctionDecl 0x1 <a.c:x:y> col:",
        "`-CompoundStmt <<<<",
        "FunctionDecl <a.c:99999999999999999999:1>",
    ] {
        r.line(l);
    }
    assert!(r.finish().is_empty());
    assert_eq!(bracketed("<a<b>c> rest"), Some(("a<b>c", " rest")));
    assert_eq!(bracketed("<unclosed"), None);
    assert_eq!(split_top("a.c:1:1, line:2:3"), ["a.c:1:1", "line:2:3"]);
}

#[test]
fn a_compile_database_gives_each_files_flags_without_its_output() {
    let d = tempfile::tempdir().unwrap();
    let app = d.path();
    std::fs::create_dir_all(app.join("build")).unwrap();
    let main = app.join("src").join("main.c");
    let db = serde_json::json!([
        {"directory": app.join("build").display().to_string(), "file": main.display().to_string(),
         "arguments": ["gcc", "-DX=1", "-Iinc", "-c", "-o", "main.o", "-MD", "-MF", "main.d", main.display().to_string()]},
        {"directory": app.display().to_string(), "file": "src/other.c", "command": "cc -std=c11 \"-DNAME=a b\" -c src/other.c"}
    ]);
    std::fs::write(app.join("build/compile_commands.json"), db.to_string()).unwrap();
    let db = compile_db(app).expect("found in build/");
    let (dir, flags) = db.flags_for(&main).unwrap();
    assert_eq!(dir, app.join("build"));
    assert_eq!(flags, ["-DX=1", "-Iinc"]);
    let (_, other) = db.flags_for(&app.join("src/other.c")).unwrap();
    assert_eq!(other, ["-std=c11", "-DNAME=a b"]);
    assert!(db.flags_for(&app.join("src/none.c")).is_none());
}

#[test]
fn a_functions_lines_are_cut_from_its_file() {
    let text = "a\nint f(void)\n{\n  return 1;\n}\nb";
    assert_eq!(lines_of(text, 2, 5).as_deref(), Some("int f(void)\n{\n  return 1;\n}"));
    assert_eq!(lines_of(text, 0, 2), None);
    assert_eq!(lines_of(text, 5, 2), None);
    assert_eq!(lines_of(text, 6, 9), None);
}

/// Against the installed clang and .NET SDK: CRAFT_ANYTHING_SOURCE_DIR names a folder of C, C++
/// and C# files; prints what each reader found. The first C# run builds the reader, restoring
/// Roslyn from NuGet.
#[test]
#[ignore = "needs clang and the .NET SDK; set CRAFT_ANYTHING_SOURCE_DIR"]
fn live_source_read() {
    let dir = PathBuf::from(std::env::var("CRAFT_ANYTHING_SOURCE_DIR").expect("CRAFT_ANYTHING_SOURCE_DIR"));
    let files: Vec<PathBuf> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.path()).filter(|p| reads(p)).collect();
    let store = tempfile::tempdir().unwrap();
    let store_dir = std::env::var_os("CRAFT_ANYTHING_SOURCE_STORE").map_or_else(|| store.path().to_path_buf(), PathBuf::from);
    let found = read(&dir, &files, &store_dir, Duration::from_secs(900), Arc::new(|| false));
    for f in &found.functions {
        println!("{} {} {}-{}", f.file, f.name, f.first_line, f.last_line);
    }
    for (f, why) in &found.unread {
        println!("UNREAD {f}: {why}");
    }
    println!("{} functions, {} unread", found.functions.len(), found.unread.len());
}
