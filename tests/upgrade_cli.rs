//! `attest upgrade`: what the command refuses before any network access, and
//! complete upgrades over an in-memory release page.
//!
//! The binary has no seam to reach another release page or skip a check, so
//! nothing here runs it past the point where it would contact GitHub.
#![cfg(unix)]

#[path = "support/upgrade.rs"]
#[allow(dead_code)]
mod support;

use assert_cmd::prelude::*;
use attest::upgrade::install::ExecutableFile;
use attest::upgrade::{Installation, Outcome, Ownership, Target, UpgradeError};
use predicates::prelude::*;
use semver::Version;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use support::{program, Scene, ARCHIVE, ORIGINAL};

/// The binary with no CI variable, and proxies that lead nowhere so that an
/// unexpected request fails instead of leaving the machine.
fn attest() -> Command {
    let mut command = Command::cargo_bin("attest").unwrap();
    for name in [
        "CI",
        "GITHUB_ACTIONS",
        "GITLAB_CI",
        "JENKINS_URL",
        "TF_BUILD",
        "TEAMCITY_VERSION",
        "NO_PROXY",
        "no_proxy",
    ] {
        command.env_remove(name);
    }
    for name in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        command.env(name, "http://127.0.0.1:1");
    }
    command
}

#[test]
fn the_version_flag_still_reports_the_version() {
    attest()
        .arg("--version")
        .assert()
        .success()
        .stdout(format!("attest {}\n", env!("CARGO_PKG_VERSION")));
}

#[test]
fn ci_is_refused_before_any_request() {
    for (name, value) in [("CI", "true"), ("GITHUB_ACTIONS", "true")] {
        for arguments in [&["upgrade"][..], &["upgrade", "--version", "1.0.1"]] {
            attest()
                .args(arguments)
                .env(name, value)
                .assert()
                .code(2)
                .stdout("")
                .stderr(predicate::str::contains("refusing to upgrade in CI"));
        }
    }
}

#[test]
fn a_check_that_gets_no_answer_is_an_error_not_an_update() {
    let project = tempfile::tempdir().unwrap();
    std::fs::create_dir(project.path().join(".attestignore")).unwrap();
    attest()
        .args(["upgrade", "--check"])
        .env("CI", "true")
        .current_dir(project.path())
        .assert()
        .code(2)
        .stdout("")
        .stderr(predicate::str::contains("the release list"));
}

#[test]
fn a_downgrade_needs_an_explicit_request() {
    attest()
        .args(["upgrade", "--version", "0.0.1"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--allow-downgrade"));
}

#[test]
fn the_installed_version_is_a_no_op() {
    attest()
        .args(["upgrade", "--version", env!("CARGO_PKG_VERSION")])
        .assert()
        .success()
        .stdout(predicate::str::contains("already current"));
}

#[test]
fn arguments_that_cannot_take_effect_are_usage_errors() {
    for arguments in [
        &["--check", "--version", "1.0.2"][..],
        &["--allow-downgrade"],
        &["--version", "v1.0.2"],
        &["--version", "1.0"],
        &["--version", "1.0.0-rc.1"],
        &["--version", "latest"],
    ] {
        attest().arg("upgrade").args(arguments).assert().code(2);
    }
}

#[test]
fn a_genuine_release_replaces_the_executable_and_keeps_its_mode() {
    let scene = Scene::new();
    assert_eq!(
        scene.upgrade().unwrap(),
        Outcome::Installed(Version::new(1, 1, 0))
    );
    assert_eq!(std::fs::read(scene.installed()).unwrap(), program("1.1.0"));
    let mode = scene.installed().metadata().unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o750);
    assert_eq!(scene.files(), ["attest"]);
    assert_eq!(
        *scene.page.fetched.borrow(),
        ["SHA256SUMS", "SHA256SUMS.sigstore.json", ARCHIVE]
    );
}

#[test]
fn a_current_executable_is_left_alone() {
    let mut scene = Scene::new();
    for installed in [Version::new(1, 1, 0), Version::new(2, 0, 0)] {
        scene.request.installed = installed;
        assert_eq!(scene.upgrade().unwrap(), Outcome::AlreadyCurrent);
        scene.assert_untouched();
    }
    assert!(scene.page.fetched.borrow().is_empty());
}

#[test]
fn an_exact_version_must_be_a_published_stable_release() {
    let mut scene = Scene::new();
    scene.request.target = Target::Exact(Version::new(1, 1, 0));
    assert!(matches!(scene.upgrade(), Ok(Outcome::Installed(_))));

    let mut scene = Scene::new();
    scene.request.target = Target::Exact(Version::new(1, 2, 0));
    assert!(matches!(scene.refused(), UpgradeError::NotPublished(_)));
}

#[test]
fn a_requested_downgrade_is_installed() {
    let mut scene = Scene::new();
    scene.request.installed = Version::new(1, 2, 0);
    scene.request.target = Target::Exact(Version::new(1, 1, 0));
    scene.request.allow_downgrade = true;
    assert!(matches!(scene.upgrade(), Ok(Outcome::Installed(_))));
}

#[test]
fn a_missing_cosign_stops_before_any_download() {
    let mut scene = Scene::new();
    scene.signed.available = false;
    assert!(matches!(scene.refused(), UpgradeError::Signature(_)));
    assert!(scene.page.fetched.borrow().is_empty());
}

#[test]
fn a_directory_that_cannot_be_written_leaves_the_original() {
    let scene = Scene::new();
    let set = |mode| {
        std::fs::set_permissions(scene.directory(), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    set(0o555);
    // Root ignores the mode, and then there is no failure to observe.
    if std::fs::write(scene.directory().join("probe"), "").is_ok() {
        return;
    }
    let result = scene.upgrade();
    set(0o755);
    assert!(result.unwrap_err().to_string().contains("cannot write in"));
    scene.assert_untouched();
}

#[test]
fn a_failed_replacement_leaves_the_target_and_no_debris() {
    let scene = Scene::new();
    let executable = ExecutableFile::at(&scene.installed()).unwrap();
    let staged = executable.stage(&program("1.1.0")).unwrap();
    // A directory with content cannot be replaced by a rename.
    std::fs::remove_file(scene.installed()).unwrap();
    std::fs::create_dir(scene.installed()).unwrap();
    std::fs::write(scene.installed().join("kept"), "").unwrap();
    let error = staged.install().unwrap_err();
    assert!(error.to_string().contains("cannot replace"));
    assert!(scene.installed().join("kept").exists());
    assert_eq!(scene.files(), ["attest"]);
}

#[test]
fn an_interrupted_upgrade_leaves_the_original_and_can_be_restarted() {
    let scene = Scene::new();
    let executable = ExecutableFile::at(&scene.installed()).unwrap();
    drop(executable.stage(&program("1.1.0")).unwrap());
    scene.assert_untouched();

    // A killed process runs no destructor: its staged file stays.
    std::mem::forget(executable.stage(b"partial").unwrap());
    assert_eq!(scene.files().len(), 2);
    assert_eq!(
        std::fs::read_to_string(scene.installed()).unwrap(),
        ORIGINAL
    );
    let output = Command::new(scene.installed()).output().unwrap();
    assert_eq!(output.stdout, b"attest 1.0.2\n");

    assert!(matches!(scene.upgrade(), Ok(Outcome::Installed(_))));
    assert_eq!(std::fs::read(scene.installed()).unwrap(), program("1.1.0"));
}

#[test]
fn a_link_to_the_executable_keeps_working() {
    let scene = Scene::new();
    let links = tempfile::tempdir().unwrap();
    let link = links.path().join("attest");
    std::os::unix::fs::symlink(scene.installed(), &link).unwrap();
    assert!(matches!(scene.upgrade_at(&link), Ok(Outcome::Installed(_))));
    assert!(link.symlink_metadata().unwrap().is_symlink());
    assert_eq!(std::fs::read(&link).unwrap(), program("1.1.0"));
}

/// An executable at `relative` in a fresh root, with these files beside it.
fn ownership(relative: &str, files: &[(&str, &str)]) -> Ownership {
    let root = tempfile::tempdir().unwrap();
    for (path, content) in files.iter().chain([&(relative, ORIGINAL)]) {
        let path = root.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    ExecutableFile::at(&root.path().join(relative))
        .unwrap()
        .ownership()
        .unwrap()
}

#[test]
fn only_an_unclaimed_file_is_standalone() {
    let record = |package: &str| {
        format!(
            r#"{{"installs":{{"{package} 1.0.2 (registry+https://github.com/rust-lang/crates.io-index)":{{"bins":["attest"]}}}}}}"#
        )
    };
    let ours = record("continuum-attest");
    let other = record("attest-fork");

    assert_eq!(ownership("bin/attest", &[]), Ownership::Standalone);
    assert!(matches!(
        ownership("bin/attest", &[(".crates2.json", &ours)]),
        Ownership::Cargo { root: Some(_) }
    ));
    for (path, files) in [
        ("bin/attest", &[(".crates2.json", other.as_str())][..]),
        ("bin/attest", &[(".crates2.json", r#"{"installs":{}}"#)]),
        ("bin/attest", &[(".crates2.json", "not json")]),
        ("bin/attest", &[(".crates.toml", "[v1]\n")]),
        ("Cellar/attest/1.0.2/bin/attest", &[]),
        (
            "target/release/attest",
            &[("target/release/.cargo-lock", "")],
        ),
        ("bin/attest-1.0.2", &[]),
    ] {
        assert!(
            matches!(ownership(path, files), Ownership::Unclear(_)),
            "{path} {files:?}"
        );
    }
}

#[test]
fn a_file_shared_by_a_hard_link_is_not_standalone() {
    let scene = Scene::new();
    let elsewhere = scene.directory().join("store");
    std::fs::hard_link(scene.installed(), elsewhere).unwrap();
    assert!(matches!(scene.upgrade(), Err(UpgradeError::Unclear { .. })));
}
