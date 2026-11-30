//! Issue #32: a fixture cannot change without its line in
//! `tests/fixtures/CHECKSUMS` changing too.
//!
//! There is no write path here, on purpose. See `tests/fixtures/README.md`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

/// Directories whose files are fixtures, relative to the repository root.
const COVERED: [&str; 2] = ["tests/fixtures", "docs/specifications"];

/// Only the normative example under `docs/specifications` is a fixture; the
/// rest of that directory is prose.
fn is_fixture(relative: &str) -> bool {
    if relative == "tests/fixtures/CHECKSUMS" || relative.ends_with(".md") {
        return false;
    }
    relative.starts_with("tests/fixtures/") || relative.ends_with(".example.json")
}

fn walk(dir: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, found);
        } else {
            found.push(path);
        }
    }
}

fn current() -> BTreeMap<String, String> {
    let root = root();
    let mut files = Vec::new();
    for dir in COVERED {
        walk(&root.join(dir), &mut files);
    }
    files
        .into_iter()
        .filter_map(|path| {
            let relative = path
                .strip_prefix(&root)
                .expect("under root")
                .to_string_lossy()
                .replace('\\', "/");
            is_fixture(&relative).then(|| {
                let digest = blake3::hash(&std::fs::read(&path).expect("readable"))
                    .to_hex()
                    .to_string();
                (relative, digest)
            })
        })
        .collect()
}

fn recorded() -> BTreeMap<String, String> {
    std::fs::read_to_string(root().join("tests/fixtures/CHECKSUMS"))
        .expect("tests/fixtures/CHECKSUMS exists")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let (digest, path) = line
                .split_once("  ")
                .unwrap_or_else(|| panic!("not '<digest>  <path>': {line}"));
            (path.to_string(), digest.to_string())
        })
        .collect()
}

#[test]
fn every_fixture_is_the_file_that_was_recorded() {
    let recorded = recorded();
    let current = current();
    let mut problems = Vec::new();
    for (path, digest) in &current {
        match recorded.get(path) {
            None => problems.push(format!("not recorded: {digest}  {path}")),
            Some(old) if old != digest => {
                problems.push(format!(
                    "changed: {path}\n  recorded {old}\n  now      {digest}"
                ));
            }
            Some(_) => {}
        }
    }
    for path in recorded.keys().filter(|p| !current.contains_key(*p)) {
        problems.push(format!("recorded but absent: {path}"));
    }
    assert!(
        problems.is_empty(),
        "fixtures differ from tests/fixtures/CHECKSUMS. If the change is \
         intended, update the line in the same commit and say why.\n{}",
        problems.join("\n")
    );
}
