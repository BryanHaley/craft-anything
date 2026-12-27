//! The declarations a split's functions share: matched.h, and the headers of the program's own that
//! it includes once the code is grouped into files. They are read as one text, and a declaration
//! that changes is changed in the header that has it, so there is always one of each.

use super::small_model::{HEADER, Item, Kind, items, merge_named};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// matched.h first, then the others in the order it includes them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shared {
    files: Vec<(PathBuf, String)>,
}

/// The type a declaration defines or names, whatever it is written with (`class`, `struct`).
fn tag(key: &str) -> Option<&str> {
    ["class ", "struct ", "union ", "enum "].iter().find_map(|w| key.strip_prefix(w))
}

fn same(a: &str, b: &str) -> bool {
    a == b || tag(a).is_some_and(|t| tag(b) == Some(t))
}

fn words(text: &str) -> BTreeSet<&str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).filter(|w| !w.is_empty()).collect()
}

/// What is included guards a header of the program's own under this name.
pub fn guard_of(name: &str) -> String {
    format!("CRAFT_{}", name.to_ascii_uppercase().replace(|c: char| !c.is_ascii_alphanumeric(), "_"))
}

impl Shared {
    pub fn open(folder: &Path) -> Shared {
        let read = |p: &Path| std::fs::read_to_string(folder.join(p)).unwrap_or_default();
        let first = PathBuf::from(HEADER);
        let text = read(&first);
        let mut files = vec![(first, text)];
        let mut at = 0;
        while at < files.len() {
            let found: Vec<PathBuf> = included(&files[at].1).into_iter().map(|n| Path::new("include").join(n)).collect();
            for p in found {
                if !files.iter().any(|(q, _)| *q == p) && folder.join(&p).is_file() && !p.ends_with("context.h") {
                    let text = read(&p);
                    files.push((p, text));
                }
            }
            at += 1;
        }
        Shared { files }
    }

    /// All of them as one text.
    pub fn text(&self) -> String {
        self.files.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>().join("\n")
    }

    /// Their paths in the split's folder and their texts.
    pub fn files(&self) -> &[(PathBuf, String)] {
        &self.files
    }

    /// Each one's text changed by `f`.
    pub(super) fn edit(&mut self, f: impl Fn(&str) -> String) {
        for (_, t) in &mut self.files {
            *t = f(t);
        }
    }

    /// `new` merged in: what a header of the program's own has is changed there, with what it now
    /// uses that is new, and the rest is matched.h's. Returns the names that changed.
    pub fn merge(&mut self, new: &[(String, String)]) -> Vec<String> {
        let mut owner: Vec<usize> = vec![0; new.len()];
        for (i, (_, text)) in self.files.iter().enumerate().skip(1) {
            let has: Vec<Item> = items(text).into_iter().filter(|d| d.kind == Kind::Declaration).collect();
            for (o, (key, _)) in owner.iter_mut().zip(new) {
                if *o == 0 && has.iter().any(|d| same(&d.key, key)) {
                    *o = i;
                }
            }
        }
        for i in 0..new.len() {
            let name = new[i].0.rsplit(' ').next().unwrap_or_default().to_string();
            if owner[i] == 0
                && let Some(user) = (0..new.len()).find(|j| owner[*j] > 0 && words(&new[*j].1).contains(name.as_str()))
            {
                owner[i] = owner[user];
            }
        }
        let mut changed = Vec::new();
        for (i, (path, text)) in self.files.iter_mut().enumerate() {
            let theirs: Vec<(String, String)> = new.iter().zip(&owner).filter(|(_, o)| **o == i).map(|(d, _)| d.clone()).collect();
            if i > 0 && theirs.is_empty() {
                continue;
            }
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let (now, what) = merge_named(text, &theirs, (i > 0).then(|| guard_of(&name)).as_deref());
            *text = now;
            changed.extend(what);
        }
        changed
    }

    /// Write them under `folder`, those that aren't there as they are.
    pub fn write(&self, folder: &Path) -> Result<(), String> {
        for (p, text) in &self.files {
            let at = folder.join(p);
            if std::fs::read_to_string(&at).is_ok_and(|t| t == *text) {
                continue;
            }
            if let Some(dir) = at.parent() {
                std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            }
            craft_anything_platform::fs::write_atomic(&at, text.as_bytes()).map_err(|e| e.message)?;
        }
        Ok(())
    }
}

/// The files `text` includes by a name in quotes.
fn included(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix('#')?.trim_start().strip_prefix("include")?.trim().strip_prefix('"')?.split('"').next().map(str::to_string))
        .collect()
}

/// Every shared declaration of the split at `folder`, as one text.
pub fn text(folder: &Path) -> String {
    Shared::open(folder).text()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_type_is_changed_in_the_header_that_has_it() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("include")).unwrap();
        std::fs::write(d.path().join(HEADER), "#include \"Fire.h\"\nint sub_1(void);\n").unwrap();
        std::fs::write(d.path().join("include/Fire.h"), "struct Fire { int heat; };\n").unwrap();
        let mut s = Shared::open(d.path());
        let new = [
            ("struct Fire".to_string(), "struct Fire { int heat; Smoke *smoke; };".to_string()),
            ("fwd struct Smoke".to_string(), "struct Smoke;".to_string()),
            ("decl sub_2".to_string(), "int sub_2(void);".to_string()),
        ];
        assert_eq!(s.merge(&new), ["struct Fire"]);
        s.write(d.path()).unwrap();
        let read = |n: &str| std::fs::read_to_string(d.path().join(n)).unwrap();
        let (first, fire) = (read(HEADER), read("include/Fire.h"));
        assert!(first.contains("sub_2") && !first.contains("smoke"), "{first}");
        assert!(fire.contains("Smoke *smoke") && fire.find("struct Smoke;").unwrap() < fire.find("struct Fire").unwrap(), "{fire}");
        assert_eq!(Shared::open(d.path()), s, "read back as written");
    }
}
