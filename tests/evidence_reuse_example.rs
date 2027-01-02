//! The evidence reuse example must keep working, and must be able to fail.
//! No assertion depends on a duration.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

const AREAS: [&str; 4] = ["cwd", "tmp", "home", "keys"];

fn attest() -> PathBuf {
    assert_cmd::cargo::cargo_bin("attest")
}

fn demo(attest: &Path, area: &Path) -> Command {
    for name in AREAS {
        fs::create_dir(area.join(name)).unwrap();
    }
    let mut command = Command::new("python3");
    command
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/examples/evidence-reuse/demo.py"
        ))
        .arg(attest)
        .current_dir(area.join("cwd"))
        .env("TMPDIR", area.join("tmp"))
        .env("HOME", area.join("home"))
        .env("ATTEST_KEYS_DIR", area.join("keys"));
    command
}

fn assert_nothing_left(area: &Path) {
    for name in AREAS {
        let left: Vec<_> = fs::read_dir(area.join(name)).unwrap().collect();
        assert!(left.is_empty(), "the example left {left:?} in {name}");
    }
}

#[test]
fn the_example_shows_each_decision_and_leaves_nothing_behind() {
    let area = TempDir::new().unwrap();
    let output = demo(&attest(), area.path()).assert().success();
    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();
    let decisions: Vec<_> = stdout
        .lines()
        .filter_map(|line| line.strip_prefix("    "))
        .map(|line| {
            let (decision, rest) = line.split_once(", receipt ").unwrap();
            (decision, rest.split_once(", ").unwrap().1)
        })
        .collect();
    assert_eq!(
        decisions,
        [
            ("test: proven (evidence_matches)", "executions 0"),
            ("build: not_proven (output_missing)", "executions 1, exit 0"),
            ("build: proven (evidence_matches)", "executions 0"),
            ("build: proven (evidence_matches)", "executions 0"),
            ("build: not_proven (input_modified)", "executions 1, exit 0"),
            ("build: not_proven (input_modified)", "executions 1, exit 0"),
            ("test: not_proven (input_modified)", "executions 1, exit 7"),
            (
                "build: not_proven (command_mismatch)",
                "executions 1, exit 0"
            ),
            ("build: not_proven (input_modified)", "executions 1, exit 0"),
            (
                "build: not_proven (output_modified)",
                "executions 1, exit 0"
            ),
            ("test: not_proven (key_not_allowed)", "executions 1, exit 0"),
            ("test: error (operational)", "executions 0"),
            ("test: error (operational)", "executions 0"),
        ]
    );
    assert_nothing_left(area.path());
}

/// A checker that accepts everything must not get through: the example is
/// worth something only if it counts the executions itself.
#[test]
fn the_example_fails_if_an_unproven_step_is_skipped() {
    let area = TempDir::new().unwrap();
    let careless = area.path().join("careless-attest");
    fs::write(
        &careless,
        format!(
            "#!/bin/sh\n'{}' \"$@\"\ncode=$?\n\
             [ \"$1\" = check ] && exit 0\nexit $code\n",
            attest().display()
        ),
    )
    .unwrap();
    fs::set_permissions(&careless, fs::Permissions::from_mode(0o755)).unwrap();

    demo(&careless, area.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "expected 1 execution(s), counted 0",
        ));
    assert_nothing_left(area.path());
}

/// The timings themselves are never judged, only that each path is taken.
#[test]
fn the_measure_takes_the_three_paths() {
    let area = TempDir::new().unwrap();
    demo(&attest(), area.path())
        .args(["--measure", "1"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("ordinary: run the command")
                .and(predicate::str::contains("reuse: stage, check, skip"))
                .and(predicate::str::contains("fallback: check, run, receipt")),
        );
    assert_nothing_left(area.path());
}
