//! `attest evidence restore`: the verified outputs of a package, or nothing.

#![cfg(unix)]

use std::path::Path;

use predicates::prelude::PredicateBooleanExt;
use predicates::str::contains;
use serde_json::Value;

#[path = "support/release.rs"]
mod release_fixture;
use release_fixture::{attest, Release};

/// What a refused or interrupted restoration must leave: no destination, and
/// no staging directory unless the process was killed.
fn left_nothing(release: &Release) {
    assert!(!release.recipient.path().join("restored").exists());
    assert_eq!(stagings(release), 0);
}

fn stagings(release: &Release) -> usize {
    std::fs::read_dir(release.recipient.path())
        .unwrap()
        .filter(|entry| {
            let name = entry.as_ref().unwrap().file_name();
            name.to_string_lossy().starts_with(".attest-restore-")
        })
        .count()
}

fn listing(root: &Path) -> Vec<String> {
    walkdir(root, root)
}

fn walkdir(root: &Path, directory: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(walkdir(root, &path));
        } else {
            let relative = path.strip_prefix(root).unwrap();
            found.push(relative.to_str().unwrap().to_string());
        }
    }
    found.sort();
    found
}

#[test]
fn verified_outputs_are_restored_and_nothing_else() {
    let release = Release::new(0);
    let output = release.restore("restored").output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["verdict"], "pass");
    let files = result["restored"]["files"].as_array().unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files[1]["path"], "dist/program");
    assert_eq!(files[1]["size"], 16);

    let restored = release.recipient.path().join("restored");
    assert_eq!(listing(&restored), ["dist/metadata", "dist/program"]);
    assert_eq!(
        std::fs::read(restored.join("dist/program")).unwrap(),
        b"release payload\n"
    );
    assert_eq!(stagings(&release), 0);
}

#[test]
fn text_output_names_the_destination_and_the_files() {
    let release = Release::new(0);
    attest()
        .current_dir(release.recipient.path())
        .args(["evidence", "restore"])
        .arg(&release.archive)
        .args(["--trust-store", ".attest/trust", "--destination", "out"])
        .assert()
        .success()
        .stdout(contains("restored 2 file(s) to ./out").and(contains("dist/program")));
}

#[test]
fn an_unaccepted_package_restores_nothing() {
    let failed_build = Release::new(7);
    failed_build.restore("restored").assert().code(1);
    left_nothing(&failed_build);

    let release = Release::new(0);
    release.mutate_archive(|entries| {
        entries.retain(|entry| entry.path != "artifacts/dist/metadata");
    });
    release
        .restore("restored")
        .assert()
        .code(1)
        .stdout(contains("\"restored\":null"));
    left_nothing(&release);
}

#[test]
fn a_stricter_recipient_policy_applies() {
    let release = Release::new(0);
    release
        .restore("restored")
        .args(["--require", "timestamp"])
        .assert()
        .code(1);
    left_nothing(&release);
    // Asking for less does not drop what a handoff always requires.
    let untrusted = release.recipient.path().join("empty-trust");
    std::fs::create_dir(&untrusted).unwrap();
    attest()
        .current_dir(release.recipient.path())
        .args(["evidence", "restore"])
        .arg(&release.archive)
        .args(["--trust-store", "empty-trust", "--destination", "restored"])
        .args(["--require", "success"])
        .assert()
        .code(1);
    left_nothing(&release);
}

#[test]
fn an_existing_destination_is_left_alone() {
    let release = Release::new(0);
    let at = |name: &str| release.recipient.path().join(name);
    std::fs::create_dir(at("directory")).unwrap();
    std::fs::write(at("file"), "mine").unwrap();
    std::os::unix::fs::symlink("nowhere", at("dangling")).unwrap();
    for destination in ["directory", "directory/", "file", "dangling", "..", "."] {
        release.restore(destination).assert().code(2);
    }
    assert_eq!(listing(&at("directory")), [""; 0]);
    assert_eq!(std::fs::read(at("file")).unwrap(), b"mine");
    assert!(std::fs::read_link(at("dangling")).is_ok());
    release
        .restore("missing/restored")
        .assert()
        .code(2)
        .stderr(contains("parent"));
    assert_eq!(stagings(&release), 0);
}

#[test]
fn outputs_that_collide_are_refused() {
    let release = Release::new(0);
    release.declare_outputs(&[("dist", "file", b"a"), ("dist/program", "file", b"b")]);
    release.verify(&[], 0);
    release
        .restore("restored")
        .assert()
        .code(2)
        .stderr(contains("conflicts"));
    left_nothing(&release);

    // Whether case distinguishes two files is the filesystem's answer.
    release.declare_outputs(&[("Notes", "file", b"upper"), ("notes", "file", b"lower")]);
    let output = release.restore("restored").output().unwrap();
    let probe = release.recipient.path().join("Probe");
    std::fs::write(&probe, "").unwrap();
    if release.recipient.path().join("probe").exists() {
        assert_eq!(output.status.code(), Some(2));
        left_nothing(&release);
    } else {
        assert_eq!(output.status.code(), Some(0));
        let restored = release.recipient.path().join("restored");
        assert_eq!(std::fs::read(restored.join("Notes")).unwrap(), b"upper");
        assert_eq!(std::fs::read(restored.join("notes")).unwrap(), b"lower");
    }
}

/// `ulimit -f` counts blocks of 512 or 1024 bytes depending on the shell;
/// the output is far larger than either.
fn restore_with_small_files(release: &Release, prelude: &str) -> std::process::Output {
    let script = format!(
        "{prelude} ulimit -f 8; exec '{}' evidence restore '{}' \
         --trust-store .attest/trust --destination restored",
        assert_cmd::cargo::cargo_bin("attest").display(),
        release.archive.display()
    );
    std::process::Command::new("sh")
        .args(["-c", &script])
        .current_dir(release.recipient.path())
        .output()
        .unwrap()
}

#[test]
fn a_write_that_fails_or_is_interrupted_leaves_no_destination() {
    let release = Release::new(0);
    release.declare_outputs(&[
        ("dist/first", "file", b"small"),
        ("dist/second", "file", &[7; 256 * 1024]),
    ]);

    // Refused by the system half-way, as on a full disk.
    let output = restore_with_small_files(&release, "trap '' XFSZ;");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("dist/second"));
    left_nothing(&release);

    // Killed half-way: the staging directory stays, never the destination.
    let output = restore_with_small_files(&release, "");
    assert_eq!(output.status.code(), None);
    assert!(!release.recipient.path().join("restored").exists());
    assert_eq!(stagings(&release), 1);

    // It is not in the way of the next attempt.
    release.restore("restored").assert().success();
    assert_eq!(
        listing(&release.recipient.path().join("restored")),
        ["dist/first", "dist/second"]
    );
}

/// The case restoration exists for: the receipt covers the workspace, the
/// outputs are elsewhere.
#[test]
fn restored_outputs_make_a_missing_one_reusable() {
    let release = Release::new(0);
    let at = |name: &str| release.recipient.path().join(name);
    std::fs::create_dir(at("ws")).unwrap();
    std::fs::create_dir(at("receipts")).unwrap();
    std::fs::write(at("ws/source.txt"), "release payload\n").unwrap();
    std::fs::copy(&release.receipt, at("receipts/build.yaml")).unwrap();
    let build =
        "mkdir -p dist; cp source.txt dist/program; printf manifest > dist/metadata; exit 0";
    let requirements = serde_json::json!({"schema_version": 1, "steps": [{
        "name": "build",
        "command": ["sh", "-c", build],
        "inputs": ["source.txt"],
        "outputs": ["dist"],
        "allowed_keys": [release.key],
    }]});
    std::fs::write(at("requirements.yaml"), requirements.to_string()).unwrap();
    let check = || {
        attest()
            .current_dir(release.recipient.path())
            .args(["check", "--requirements", "requirements.yaml"])
            .args(["--workspace", "ws", "--receipts", "receipts"])
            .args(["--trust-store", ".attest/trust", "--format", "json"])
            .assert()
    };
    check().code(1).stdout(contains("output_missing"));
    release.restore("restored").assert().success();
    std::fs::rename(at("restored/dist"), at("ws/dist")).unwrap();
    check().success();
    std::fs::write(at("ws/source.txt"), "changed\n").unwrap();
    check().code(1).stdout(contains("input_modified"));
}
