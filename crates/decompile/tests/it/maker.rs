use craft_anything_decompile::maker::{joined, of_each};

fn command(line: &str) -> Vec<Vec<String>> {
    vec![line.split(' ').map(str::to_string).collect()]
}

#[test]
fn only_commands_that_differ_in_their_files_are_joined() {
    let first = command("cl /c /O2 /Fou7.o u7.c");
    let whole = joined(&[first.clone(), command("cl /c /O2 /Fou8.o u8.c")], &[7, 8], false).unwrap_or_default();
    assert!(whole.contains(&"u7.c".to_string()) && whole.contains(&"u8.c".to_string()) && whole.contains(&"/O2".to_string()));
    assert!(!whole.iter().any(|a| a.starts_with("/Fo")));
    // Other flags, a compiler that names its object otherwise, and one that takes two steps.
    assert_eq!(joined(&[first.clone(), command("cl /c /O1 /Fou8.o u8.c")], &[7, 8], false), None);
    assert_eq!(joined(&[command("gcc -c -o u7.o u7.c")], &[7, 8], false), None);
    let many = joined(&[command("armcc -c -o u7.o u7.c"), command("armcc -c -o u8.o u8.c")], &[7, 8], true).unwrap_or_default();
    assert_eq!(many, ["armcc", "-c", "u7.c", "u8.c"], "each object is called after its source");
    assert_eq!(joined(&[[first.clone(), first].concat()], &[7, 8], false), None);
}

/// What's said of several files at once is known by whichever names it.
#[test]
fn what_is_said_of_each_file_is_told_apart() {
    let after = "Warning: old option\n\"own.cpp\", line 7: Error: no\nu3.cpp: 1 warning, 1 error, 0 serious errors\nu4.cpp: 0 warnings, 0 errors\n\"u5.cpp\", line 2: Error: that\nu5.cpp: 0 warnings, 1 error\n";
    let got = of_each(after);
    assert!(got[0].0 == 3 && got[0].1.contains("no") && got[1] == (4, String::new()) && got[2].0 == 5 && got[2].1.contains("that"), "{got:?}");
    // Each kind on a stream of its own.
    let got = of_each("u3.cpp: 0 warnings, 2 errors\nu4.cpp: 1 warning, 0 errors\n\"u3.cpp\", line 7: Error: no\n  of that\n\"u4.cpp\", line 1: Warning: so\n");
    assert!(got[0].1.contains("of that") && !got[1].1.contains("rror") && got[1].1.contains("so"), "{got:?}");
    let before = "u0.cpp\nu0.cpp(3) : error C2065: 'x'\nu1.cpp\nu2.cpp\nown.cpp(9) : error C1\n";
    let got = of_each(before);
    assert!(got[0].1.contains("C2065") && got[1].1.is_empty() && got[2].1.contains("C1"), "{got:?}");
}
