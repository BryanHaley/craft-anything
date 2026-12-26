use craft_anything_decompile::maker::joined;

fn command(line: &str) -> Vec<Vec<String>> {
    vec![line.split(' ').map(str::to_string).collect()]
}

#[test]
fn only_commands_that_differ_in_their_files_are_joined() {
    let first = command("cl /c /O2 /Fou7.o u7.c");
    let whole = joined(&[first.clone(), command("cl /c /O2 /Fou8.o u8.c")], 7).unwrap_or_default();
    assert!(whole.contains(&"u7.c".to_string()) && whole.contains(&"u8.c".to_string()) && whole.contains(&"/O2".to_string()));
    assert!(!whole.iter().any(|a| a.starts_with("/Fo")));
    // Other flags, a compiler that names its object otherwise, and one that takes two steps.
    assert_eq!(joined(&[first.clone(), command("cl /c /O1 /Fou8.o u8.c")], 7), None);
    assert_eq!(joined(&[command("gcc -c -o u7.o u7.c")], 7), None);
    assert_eq!(joined(&[[first.clone(), first].concat()], 7), None);
}
