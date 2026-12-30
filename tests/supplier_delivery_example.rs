//! The supplier delivery example must keep working, and must be able to fail.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

fn attest() -> PathBuf {
    assert_cmd::cargo::cargo_bin("attest")
}

fn demo(attest: &Path, area: &Path) -> Command {
    for name in ["cwd", "tmp", "home", "keys"] {
        fs::create_dir(area.join(name)).unwrap();
    }
    let mut command = Command::new("python3");
    command
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/examples/supplier-delivery/demo.py"
        ))
        .arg(attest)
        .current_dir(area.join("cwd"))
        .env("TMPDIR", area.join("tmp"))
        .env("HOME", area.join("home"))
        .env("ATTEST_KEYS_DIR", area.join("keys"));
    command
}

fn assert_nothing_left(area: &Path) {
    for name in ["cwd", "tmp", "home", "keys"] {
        let left: Vec<_> = fs::read_dir(area.join(name)).unwrap().collect();
        assert!(left.is_empty(), "the example left {left:?} in {name}");
    }
}

#[test]
fn the_example_shows_each_outcome_and_leaves_nothing_behind() {
    let area = TempDir::new().unwrap();
    demo(&attest(), area.path())
        .assert()
        .success()
        .stdout(
            predicate::str::is_match(
                "(?s)exit 0 pass\n +signature +pass: .*\n +artifacts +pass: .*\
                 exit 1 fail\n +signature +pass: .*\n +artifacts +fail: artifact digest mismatch: dist/payment-service\n.*\
                 exit 2 error: cannot read archive .*\
                 All three outcomes are as documented",
            )
            .unwrap(),
        );
    assert_nothing_left(area.path());
}

/// `artifacts` also passes when only the archived copies were checked, so the
/// example is worth something only if it notices the delivered file was not
/// read.
#[test]
fn the_example_fails_if_the_delivered_file_is_not_checked() {
    let area = TempDir::new().unwrap();
    let careless = area.path().join("careless-attest");
    fs::write(
        &careless,
        format!(
            "#!/bin/sh\n\
             for arg do\n  \
               shift\n  \
               if [ -n \"$drop\" ]; then drop=; continue; fi\n  \
               if [ \"$arg\" = --artifact-root ]; then drop=1; continue; fi\n  \
               set -- \"$@\" \"$arg\"\n\
             done\n\
             exec '{}' \"$@\"\n",
            attest().display()
        ),
    )
    .unwrap();
    fs::set_permissions(&careless, fs::Permissions::from_mode(0o755)).unwrap();

    demo(&careless, area.path())
        .assert()
        .failure()
        .stdout(predicate::str::contains("exit 0 pass"))
        .stderr(predicate::str::contains(
            "attest evidence exited 0, expected 1",
        ));
    assert_nothing_left(area.path());
}
