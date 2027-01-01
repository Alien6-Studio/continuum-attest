//! In GitHub Actions and GitLab CI, `attest run` explains on stderr why Git
//! provenance is incomplete. The explanation changes nothing else: not the
//! exit code, not stdout, not the receipt.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;

use assert_cmd::Command;
use attest::storage::{ExecutionProvenance, Receipt};

const WARNING: &str = "Git provenance is incomplete";
const NO_GIT: &str = "git is not installed or is not available on PATH";
const NO_REPOSITORY: &str = "no Git repository was found in the selected workspace";
const NO_REVISION: &str = "HEAD does not resolve to a commit";
const REVISION_UNREADABLE: &str = "Git could not read the source revision";
const NO_ORIGIN: &str = "remote.origin.url is missing";
const ORIGIN_UNSUPPORTED: &str = "the origin URL cannot be recorded in a supported form";
const ORIGIN_UNREADABLE: &str = "Git could not read the origin remote";

const HTTPS_ORIGIN: &str = "https://example.test/team/repo.git";
const FICTITIOUS: &str = "fictitious-value";

const GITHUB: &[(&str, &str)] = &[("GITHUB_ACTIONS", "true"), ("GITHUB_RUN_ID", "4242")];
const GITLAB: &[(&str, &str)] = &[
    ("GITLAB_CI", "true"),
    ("CI_PIPELINE_ID", "4343"),
    ("CI_JOB_ID", "4444"),
];

/// Drop whatever the caller's shell or CI job says about Git and CI.
fn neutral_environment() -> Vec<String> {
    std::env::vars_os()
        .filter_map(|(name, _)| name.into_string().ok())
        .filter(|name| {
            ["GIT_", "GITHUB_", "GITLAB_", "CI_"]
                .iter()
                .any(|prefix| name.starts_with(prefix))
                || name == "CI"
        })
        .collect()
}

fn attest(dir: &Path, ci: &[(&str, &str)], args: &[&str]) -> Command {
    let mut command = Command::cargo_bin("attest").unwrap();
    for name in neutral_environment() {
        command.env_remove(name);
    }
    command
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .envs(ci.iter().copied())
        .current_dir(dir)
        .args(args);
    command
}

fn git(dir: &Path, args: &[&str]) {
    let mut command = std::process::Command::new("git");
    for name in neutral_environment() {
        command.env_remove(name);
    }
    let output = command
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "-c",
            "user.name=Receipt Test",
            "-c",
            "user.email=test@example.test",
        ])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(output.status.success(), "git {args:?}: {output:?}");
}

/// A repository with one commit, and `origin` when one is given.
fn repository(origin: Option<&str>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    git(dir.path(), &["init", "-q"]);
    std::fs::write(dir.path().join("source.txt"), "source\n").unwrap();
    git(dir.path(), &["add", "source.txt"]);
    git(dir.path(), &["commit", "-qm", "fixture"]);
    if let Some(url) = origin {
        git(dir.path(), &["remote", "add", "origin", url]);
    }
    dir
}

/// A directory holding only a `git` that runs `script`, to put on PATH.
fn fake_git(script: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("git");
    std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

const WRAP: &[&str] = &[
    "run",
    "--wrap",
    "--name",
    "build",
    "--",
    "/bin/sh",
    "-c",
    "echo built; echo noted >&2",
];

fn wrap(dir: &Path, ci: &[(&str, &str)]) -> Output {
    attest(dir, ci, WRAP).output().unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

/// The single warning of a run, which must be on stderr only.
#[track_caller]
fn assert_warns(output: &Output, cause: &str) -> String {
    let text = stderr(output);
    assert_eq!(text.matches(WARNING).count(), 1, "one warning in:\n{text}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains(WARNING));
    let line = text.lines().find(|line| line.contains(WARNING)).unwrap();
    assert!(
        line.starts_with("warning: ") && line.contains(cause),
        "{line}"
    );
    line.to_string()
}

#[track_caller]
fn assert_silent(output: &Output) {
    let text = stderr(output);
    assert!(!text.contains(WARNING), "no warning expected in:\n{text}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains(WARNING));
}

fn receipt_path(dir: &Path) -> PathBuf {
    let paths: Vec<_> = std::fs::read_dir(dir.join(".attest/receipts"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(paths.len(), 1, "one receipt expected: {paths:?}");
    paths[0].clone()
}

/// The receipt's provenance. A warning is never part of a receipt.
fn provenance(dir: &Path) -> ExecutionProvenance {
    let text = std::fs::read_to_string(receipt_path(dir)).unwrap();
    assert!(!text.contains(WARNING), "{text}");
    let receipt: Receipt = serde_yaml::from_str(&text).unwrap();
    receipt.provenance.unwrap()
}

fn pipeline(dir: &Path, steps: &str) {
    attest(dir, &[], &["init"]).assert().success();
    std::fs::write(
        dir.join("attest.yaml"),
        format!("version: '1.0'\nname: diagnosed\nsteps:\n{steps}"),
    )
    .unwrap();
}

const ONE_STEP: &str =
    "  build:\n    run: 'echo built > out.txt'\n    outputs: [out.txt]\n    cache: false\n";

// Complete provenance: nothing to explain.

#[test]
fn supported_origins_are_recorded_without_a_warning() {
    for (origin, recorded) in [
        (HTTPS_ORIGIN, HTTPS_ORIGIN),
        (
            "git@example.test:team/repo.git",
            "ssh://example.test/team/repo.git",
        ),
        (
            "ssh://git@example.test/team/repo.git",
            "ssh://example.test/team/repo.git",
        ),
    ] {
        for ci in [GITHUB, GITLAB] {
            let dir = repository(Some(origin));
            let output = wrap(dir.path(), ci);
            assert!(output.status.success());
            assert_silent(&output);
            let source = provenance(dir.path()).source.unwrap();
            assert_eq!(source.repository.as_deref(), Some(recorded));
            assert_eq!(source.commit.len(), 40);
        }
    }
}

#[test]
fn an_origin_with_credentials_is_cleaned_and_stays_usable() {
    let origin = format!("https://user:{FICTITIOUS}@example.test/team/repo.git?t={FICTITIOUS}");
    let dir = repository(Some(&origin));
    let output = wrap(dir.path(), GITLAB);
    assert_silent(&output);
    assert!(!stderr(&output).contains(FICTITIOUS));
    assert_eq!(
        provenance(dir.path()).source.unwrap().repository.as_deref(),
        Some(HTTPS_ORIGIN)
    );
    let text = std::fs::read_to_string(receipt_path(dir.path())).unwrap();
    assert!(!text.contains(FICTITIOUS));
}

#[test]
fn a_detached_head_with_tracked_changes_is_not_incomplete() {
    let dir = repository(Some(HTTPS_ORIGIN));
    git(dir.path(), &["checkout", "-q", "--detach"]);
    std::fs::write(dir.path().join("source.txt"), "changed\n").unwrap();
    assert_silent(&wrap(dir.path(), GITHUB));
    let source = provenance(dir.path()).source.unwrap();
    assert_eq!(source.branch, None);
    assert!(source.tracked_dirty);
}

#[test]
fn a_shallow_clone_is_not_incomplete() {
    let upstream = repository(None);
    std::fs::write(upstream.path().join("source.txt"), "second\n").unwrap();
    git(upstream.path(), &["commit", "-qam", "second"]);
    let parent = tempfile::tempdir().unwrap();
    let url = format!("file://{}", upstream.path().display());
    git(
        parent.path(),
        &["clone", "-q", "--depth", "1", &url, "clone"],
    );
    let clone = parent.path().join("clone");
    assert!(clone.join(".git/shallow").is_file());
    git(&clone, &["remote", "set-url", "origin", HTTPS_ORIGIN]);
    assert_silent(&wrap(&clone, GITLAB));
    assert!(provenance(&clone).source.unwrap().repository.is_some());
}

// Incomplete provenance: one cause each, and never an invented value.

#[test]
fn a_repository_without_a_commit_has_no_revision() {
    let dir = tempfile::tempdir().unwrap();
    git(dir.path(), &["init", "-q"]);
    let output = wrap(dir.path(), GITHUB);
    assert!(output.status.success());
    let line = assert_warns(&output, NO_REVISION);
    assert!(line.contains("Checks that need a source revision may be unavailable."));
    assert!(provenance(dir.path()).source.is_none());
}

#[test]
fn a_missing_checkout_is_reported_by_both_providers() {
    for (ci, provider, run) in [(GITHUB, "github", "4242"), (GITLAB, "gitlab", "4343")] {
        let dir = tempfile::tempdir().unwrap();
        let output = wrap(dir.path(), ci);
        assert!(output.status.success());
        let line = assert_warns(&output, NO_REPOSITORY);
        assert!(!line.contains(dir.path().to_str().unwrap()));
        assert_eq!(String::from_utf8_lossy(&output.stdout), "built\n");
        let provenance = provenance(dir.path());
        assert!(provenance.source.is_none());
        let recorded = provenance.ci.unwrap();
        assert_eq!(recorded.provider, provider);
        assert_eq!(recorded.run_id.as_deref(), Some(run));
    }
}

#[test]
fn a_missing_git_executable_is_reported() {
    let dir = repository(Some(HTTPS_ORIGIN));
    let empty = tempfile::tempdir().unwrap();
    let output = attest(dir.path(), GITLAB, WRAP)
        .env("PATH", empty.path())
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_warns(&output, NO_GIT);
    assert!(provenance(dir.path()).source.is_none());
}

#[test]
fn a_missing_origin_keeps_the_commit() {
    let dir = repository(None);
    let output = wrap(dir.path(), GITHUB);
    let line = assert_warns(&output, NO_ORIGIN);
    assert!(line.contains("the source commit is recorded"));
    assert!(!line.contains("Checks that need a source revision"));
    let source = provenance(dir.path()).source.unwrap();
    assert_eq!(source.repository, None);
    assert_eq!(source.commit.len(), 40);
}

#[test]
fn an_unsupported_origin_is_reported_without_being_shown() {
    let origin = format!("/srv/{FICTITIOUS}/repo.git");
    let dir = repository(Some(&origin));
    let output = wrap(dir.path(), GITLAB);
    assert_warns(&output, ORIGIN_UNSUPPORTED);
    assert!(!stderr(&output).contains(FICTITIOUS));
    let source = provenance(dir.path()).source.unwrap();
    assert_eq!(source.repository, None);
    assert_eq!(source.commit.len(), 40);
}

#[test]
fn an_unexplained_git_failure_claims_no_cause() {
    for script in [
        // An unexpected status, a killed process, and an answer that is no
        // commit id.
        "echo fictitious-value >&2; exit 3",
        "kill -9 $$",
        "echo fictitious-value",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let fake = fake_git(script);
        let output = attest(dir.path(), GITHUB, WRAP)
            .env("PATH", fake.path())
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_warns(&output, REVISION_UNREADABLE);
        assert!(!stderr(&output).contains(FICTITIOUS));
        assert!(provenance(dir.path()).source.is_none());
    }
}

/// Git exits 128 both when there is no repository and when it refuses to
/// open one, so a repository that is visible on disk is never called absent.
#[test]
fn a_repository_git_refuses_to_open_is_not_called_absent() {
    let dir = repository(Some(HTTPS_ORIGIN));
    let nested = dir.path().join("nested");
    std::fs::create_dir(&nested).unwrap();
    let refusing = fake_git("echo 'fatal: detected dubious ownership' >&2; exit 128");
    for workspace in [dir.path(), nested.as_path()] {
        let output = attest(workspace, GITLAB, WRAP)
            .env("PATH", refusing.path())
            .output()
            .unwrap();
        assert_warns(&output, REVISION_UNREADABLE);
        assert!(!stderr(&output).contains("dubious"));
    }
}

#[test]
fn an_explicit_git_dir_is_not_mistaken_for_a_missing_checkout() {
    let dir = tempfile::tempdir().unwrap();
    let output = attest(dir.path(), GITLAB, WRAP)
        .env("GIT_DIR", "elsewhere")
        .output()
        .unwrap();
    assert_warns(&output, REVISION_UNREADABLE);
}

#[test]
fn an_unreadable_origin_keeps_the_commit_and_claims_no_cause() {
    let dir = tempfile::tempdir().unwrap();
    let commit = "a".repeat(40);
    let fake = fake_git(&format!(
        "case \"$*\" in *rev-parse*) echo {commit};; *) exit 3;; esac"
    ));
    let output = attest(dir.path(), GITHUB, WRAP)
        .env("PATH", fake.path())
        .output()
        .unwrap();
    assert_warns(&output, ORIGIN_UNREADABLE);
    let source = provenance(dir.path()).source.unwrap();
    assert_eq!(source.commit, commit);
    assert_eq!(source.repository, None);
}

#[test]
fn ci_variables_never_stand_in_for_git() {
    let revision = "b".repeat(40);
    for ci in [GITHUB, GITLAB] {
        let dir = tempfile::tempdir().unwrap();
        let output = attest(dir.path(), ci, WRAP)
            .envs([
                ("GITHUB_SHA", revision.as_str()),
                ("GITHUB_REPOSITORY", "variable-team/variable-repo"),
                ("CI_COMMIT_SHA", revision.as_str()),
                ("CI_PROJECT_URL", "https://variable-team.test/variable-repo"),
                (
                    "CI_REPOSITORY_URL",
                    "https://job:fictitious-value@variable-team.test/variable-repo.git",
                ),
                ("CI_PROJECT_PATH", "variable-team/variable-repo"),
            ])
            .output()
            .unwrap();
        assert_warns(&output, NO_REPOSITORY);
        assert!(provenance(dir.path()).source.is_none());
        let receipt = std::fs::read_to_string(receipt_path(dir.path())).unwrap();
        for text in [receipt, stderr(&output)] {
            for value in [revision.as_str(), "variable-", FICTITIOUS] {
                assert!(!text.contains(value), "{value} in:\n{text}");
            }
        }
    }
}

// When to speak.

#[test]
fn nothing_is_said_outside_a_supported_ci() {
    for environment in [
        &[][..],
        &[("CI", "true")][..],
        &[("GITHUB_ACTIONS", "1"), ("GITLAB_CI", "yes")][..],
    ] {
        let dir = tempfile::tempdir().unwrap();
        assert_silent(&wrap(dir.path(), environment));
        assert!(provenance(dir.path()).source.is_none());
    }
}

#[test]
fn github_keeps_priority_when_both_providers_are_declared() {
    let dir = tempfile::tempdir().unwrap();
    let both: Vec<_> = GITHUB.iter().chain(GITLAB).copied().collect();
    assert_warns(&wrap(dir.path(), &both), NO_REPOSITORY);
    assert_eq!(provenance(dir.path()).ci.unwrap().provider, "github");
}

#[test]
fn quiet_silences_the_warning_in_both_modes() {
    for flag in ["-q", "--quiet"] {
        let wrapped = tempfile::tempdir().unwrap();
        let mut args = vec![flag];
        args.extend(WRAP);
        let output = attest(wrapped.path(), GITHUB, &args).output().unwrap();
        assert!(output.status.success());
        assert_silent(&output);

        let native = tempfile::tempdir().unwrap();
        pipeline(native.path(), ONE_STEP);
        let output = attest(native.path(), GITHUB, &["run", flag])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_silent(&output);
        assert!(provenance(native.path()).source.is_none());
    }
}

#[test]
fn a_reproducibility_check_does_not_report_its_own_copies() {
    // With and without a repository: the two copies never hold `.git`.
    for dir in [repository(Some(HTTPS_ORIGIN)), tempfile::tempdir().unwrap()] {
        pipeline(dir.path(), ONE_STEP);
        let output = attest(dir.path(), GITHUB, &["run", "--check-reproducibility"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_silent(&output);
        assert!(provenance(dir.path()).ci.is_none());
    }
}

#[test]
fn the_selected_workspace_is_diagnosed_not_the_callers_directory() {
    let complete = repository(Some(HTTPS_ORIGIN));
    let bare = tempfile::tempdir().unwrap();
    let run = |from: &Path, workspace: &Path| {
        let mut args = vec!["run", "--workspace", workspace.to_str().unwrap()];
        args.extend(&WRAP[1..]);
        attest(from, GITLAB, &args).output().unwrap()
    };
    assert_warns(&run(complete.path(), bare.path()), NO_REPOSITORY);
    assert!(provenance(bare.path()).source.is_none());
    assert_silent(&run(bare.path(), complete.path()));
    assert!(provenance(complete.path()).source.is_some());
}

// What the warning must leave alone.

#[test]
fn a_pipeline_warns_once_before_its_first_step() {
    let dir = tempfile::tempdir().unwrap();
    // The step records what attest had already written when it ran.
    pipeline(
        dir.path(),
        "  first:\n    run: 'cp captured.txt seen.txt'\n    outputs: [seen.txt]\n    cache: false\n  \
         second:\n    run: 'echo two > two.txt'\n    needs: [first]\n    outputs: [two.txt]\n    cache: false\n  \
         third:\n    run: 'echo three > three.txt'\n    needs: [second]\n    outputs: [three.txt]\n    cache: false\n",
    );
    let captured = dir.path().join("captured.txt");
    let mut command = std::process::Command::new(assert_cmd::cargo::cargo_bin("attest"));
    for name in neutral_environment() {
        command.env_remove(name);
    }
    let output = command
        .envs(GITHUB.iter().copied())
        .current_dir(dir.path())
        .arg("run")
        .stderr(std::fs::File::create(&captured).unwrap())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains(WARNING));
    let text = std::fs::read_to_string(&captured).unwrap();
    assert_eq!(text.matches(WARNING).count(), 1, "{text}");
    let seen = std::fs::read_to_string(dir.path().join("seen.txt")).unwrap();
    assert!(seen.contains(NO_REPOSITORY), "warned too late: {seen}");
}

#[test]
fn a_signed_pipeline_receipt_verifies_despite_the_warning() {
    let dir = tempfile::tempdir().unwrap();
    pipeline(dir.path(), ONE_STEP);
    let output = attest(dir.path(), GITLAB, &["run", "--sign"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_warns(&output, NO_REPOSITORY);
    let receipt = receipt_path(dir.path());
    attest(dir.path(), GITLAB, &["verify", receipt.to_str().unwrap()])
        .assert()
        .success();
}

/// The sandbox may refuse to start on a given host; the explanation comes
/// before it either way.
#[test]
fn an_isolated_pipeline_is_diagnosed_too() {
    let dir = tempfile::tempdir().unwrap();
    pipeline(dir.path(), ONE_STEP);
    let run = |ci| {
        attest(dir.path(), ci, &["run", "--verify"])
            .output()
            .unwrap()
    };
    let local = run(&[]);
    assert_silent(&local);
    let in_ci = run(GITHUB);
    assert_warns(&in_ci, NO_REPOSITORY);
    assert_eq!(in_ci.status.code(), local.status.code());
}

#[test]
fn a_wrapped_failure_keeps_its_code_report_and_streams() {
    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("report.json");
    let args = [
        "run",
        "--wrap",
        "--name",
        "build",
        "--sign",
        "--report",
        report.to_str().unwrap(),
        "--",
        "/bin/sh",
        "-c",
        "echo built; echo noted >&2; exit 19",
    ];
    let output = attest(dir.path(), GITHUB, &args).output().unwrap();
    assert_eq!(output.status.code(), Some(19));
    // Signing logs its key on stdout after the command's own output; the
    // unsigned runs above compare the whole stream.
    assert!(output.stdout.starts_with(b"built\n"));
    assert_warns(&output, NO_REPOSITORY);
    let text = stderr(&output);
    assert!(text.find(WARNING).unwrap() < text.find("noted").unwrap());

    let json = std::fs::read_to_string(&report).unwrap();
    assert!(!json.contains(WARNING));
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["build_exit_code"], 19);
    assert_eq!(value["evidence_status"], "produced");
    assert!(value["error"].is_null());

    let path = receipt_path(dir.path());
    let receipt: Receipt = serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(receipt.steps[0].stdout, "built\n");
    assert_eq!(receipt.steps[0].stderr, "noted\n");
    assert!(receipt.signature.is_some());

    // The build failed, so the verdict does too; the signature must not.
    let verdict = attest(
        dir.path(),
        &[],
        &["verify", "--format", "json", path.to_str().unwrap()],
    )
    .output()
    .unwrap();
    let verdict: serde_json::Value = serde_json::from_slice(&verdict.stdout).unwrap();
    let signature = verdict["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "signature")
        .unwrap();
    assert_eq!(signature["status"], "pass", "{verdict}");
}

/// The warning belongs to the command line. A program calling the library
/// gets the same receipt and nothing on its stderr.
#[test]
fn the_library_stays_silent() {
    const CHILD: &str = "ATTEST_TEST_LIBRARY_WORKSPACE";
    if let Some(workspace) = std::env::var_os(CHILD) {
        let options = attest::wrap::WrapOptions {
            name: "build".into(),
            inputs: vec![],
            outputs: vec![],
            sign: false,
            key: None,
            tsa: None,
            workspace: workspace.into(),
        };
        let code = attest::wrap::run_wrap(&["true".to_string()], &options).unwrap();
        assert_eq!(code, 0);
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    for name in neutral_environment() {
        command.env_remove(name);
    }
    let output = command
        .args(["--exact", "the_library_stays_silent", "--nocapture"])
        .envs(GITHUB.iter().copied())
        .env(CHILD, dir.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_silent(&output);
    assert!(provenance(dir.path()).ci.is_some());
}
