//! `attest doctor` explains what would leave evidence incomplete, unsigned or
//! impossible to verify, and touches nothing while it does.
//! docs/specifications/attest-doctor-v1.md.
#![cfg(unix)]

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use serde_json::{json, Value};
use tempfile::TempDir;

/// Well formed, and the identifier of no key.
const UNKNOWN_ID: &str = "0123456789abcdef0123456789abcdef";

const SECRET: &str = "hunter2-never-print-me";
const ORIGIN: &str = "https://github.com/example/project.git";

struct Bench {
    dir: TempDir,
    key: String,
}

impl Bench {
    /// A workspace with a commit, an origin, one input and a managed key that
    /// the requirements and an independent trust store both accept.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut bench = Self {
            dir,
            key: String::new(),
        };
        for name in ["workspace", "policy/trust", "receipts", "bin"] {
            fs::create_dir_all(bench.path(name)).unwrap();
        }
        fs::write(bench.path("workspace/input.txt"), "input").unwrap();
        bench.git(&["init", "-q", "-b", "main"]);
        bench.git(&["add", "input.txt"]);
        bench.git(&["commit", "-q", "-m", "first"]);
        bench.git(&["remote", "add", "origin", ORIGIN]);

        let generated = bench
            .attest(&["keys", "generate", "--name", "ci"])
            .assert()
            .success();
        let printed = String::from_utf8_lossy(&generated.get_output().stdout).into_owned();
        bench.key = printed.trim().to_string();
        for entry in fs::read_dir(bench.path("workspace/.attest/trust")).unwrap() {
            let entry = entry.unwrap();
            fs::copy(
                entry.path(),
                bench.path("policy/trust").join(entry.file_name()),
            )
            .unwrap();
        }
        bench.require(json!([bench.step("build")]));
        bench
    }

    fn step(&self, name: &str) -> Value {
        json!({
            "name": name,
            "command": ["sh", "-c", format!("TOKEN={SECRET} touch ../ran; cp input.txt dist/out")],
            "inputs": ["input.txt"],
            "outputs": ["dist/out"],
            "allowed_keys": [self.key],
        })
    }

    fn require(&self, steps: Value) {
        let text = json!({"schema_version": 1, "steps": steps}).to_string();
        fs::write(self.path("policy/requirements.yaml"), text).unwrap();
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn git(&self, arguments: &[&str]) {
        let status = std::process::Command::new("git")
            .current_dir(self.path("workspace"))
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(["-c", "commit.gpgsign=false"])
            .args(arguments)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .status()
            .unwrap();
        assert!(status.success(), "git {arguments:?}");
    }

    fn attest(&self, arguments: &[&str]) -> Command {
        let mut command = Command::cargo_bin("attest").unwrap();
        command
            .timeout(std::time::Duration::from_secs(60))
            .current_dir(self.path("workspace"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null");
        for name in ["GITHUB_ACTIONS", "GITLAB_CI", "ATTEST_KEYS_DIR"] {
            command.env_remove(name);
        }
        command.args(arguments);
        command
    }

    fn doctor(&self, arguments: &[&str]) -> Command {
        let mut command = self.attest(&["doctor", "--format", "json"]);
        command.args(arguments);
        command
    }

    /// Every prerequisite of a signed run that reuses evidence.
    fn everything(&self) -> Vec<String> {
        let path = |name| self.path(name).display().to_string();
        vec![
            "--requirements".into(),
            path("policy/requirements.yaml"),
            "--receipts".into(),
            path("receipts"),
            "--trust-store".into(),
            path("policy/trust"),
            "--sign".into(),
            "--require-source".into(),
        ]
    }

    fn full(&self) -> Command {
        let arguments = self.everything();
        self.doctor(&arguments.iter().map(String::as_str).collect::<Vec<_>>())
    }

    /// Every path under the bench with its content, to prove nothing changed.
    fn snapshot(&self) -> Vec<(PathBuf, Vec<u8>)> {
        let mut files: Vec<_> = walkdir::WalkDir::new(self.dir.path())
            .into_iter()
            .map(|entry| entry.unwrap().into_path())
            .map(|path| {
                let content = fs::read(&path).unwrap_or_default();
                (path, content)
            })
            .collect();
        files.sort();
        files
    }
}

/// Run, check the exit code and the schema, and return the document.
fn report(command: &mut Command, code: i32) -> Value {
    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let schema: Value = serde_json::from_str(attest::doctor::REPORT_JSON_SCHEMA).unwrap();
    let schema = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<_> = schema
        .iter_errors(&document)
        .map(|e| e.to_string())
        .collect();
    assert!(errors.is_empty(), "{errors:?}\n{document}");
    document
}

fn find<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == id)
        .unwrap_or_else(|| panic!("no {id} in {report}"))
}

fn status<'a>(report: &'a Value, id: &str) -> &'a str {
    find(report, id)["status"].as_str().unwrap()
}

fn blocking(report: &Value) -> Vec<&str> {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|check| check["status"] == "blocking")
        .map(|check| check["id"].as_str().unwrap())
        .collect()
}

fn root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

#[test]
fn a_clean_workspace_is_ready_before_its_first_build() {
    let bench = Bench::new();
    let before = bench.snapshot();
    let report = report(&mut bench.full(), 0);

    assert_eq!(report["verdict"], "ready");
    for id in [
        "git.available",
        "git.worktree",
        "git.revision",
        "git.origin",
        "workspace.storage",
        "config.requirements",
        "step.program",
        "step.inputs",
        "step.outputs",
        "signing.key",
        "signing.allowed",
        "reuse.receipts",
        "reuse.trust_store",
        "reuse.policy",
        "reuse.allowed_keys",
    ] {
        assert_eq!(status(&report, id), "ok", "{id}");
    }
    assert_eq!(status(&report, "reuse.decision"), "not_checked");
    assert_eq!(bench.snapshot(), before, "a diagnosis must change nothing");
    assert!(!bench.path("ran").exists(), "the step must not run");
}

#[test]
fn the_text_view_says_the_same_and_ends_with_a_verdict() {
    let bench = Bench::new();
    let requirements = bench.path("policy/requirements.yaml");
    fs::remove_file(bench.path("workspace/input.txt")).unwrap();
    let output = bench
        .attest(&["doctor", "--requirements", requirements.to_str().unwrap()])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(
        text.contains(
            "BLOCKING     step.inputs [build]: the declared input 'input.txt' does not exist\n             -> "
        ),
        "{text}"
    );
    assert!(
        text.lines()
            .last()
            .unwrap()
            .starts_with("blocked: 1 blocking, "),
        "{text}"
    );
}

#[test]
fn a_missing_git_is_named_and_blocks_only_when_the_source_is_required() {
    let bench = Bench::new();
    let bin = bench.path("bin");
    let optional = report(bench.doctor(&[]).env("PATH", &bin), 0);
    let git = find(&optional, "git.available");
    assert_eq!(git["status"], "warning");
    assert!(git["reason"]
        .as_str()
        .unwrap()
        .contains("git is not installed"));
    for id in ["git.worktree", "git.revision", "git.origin", "git.branch"] {
        assert_eq!(status(&optional, id), "not_checked", "{id}");
    }

    let required = report(bench.doctor(&["--require-source"]).env("PATH", &bin), 1);
    assert_eq!(blocking(&required), ["git.available"]);
}

#[test]
fn a_checkout_without_an_origin_is_not_a_missing_git() {
    let bench = Bench::new();
    bench.git(&["remote", "remove", "origin"]);
    let report = report(&mut bench.doctor(&["--require-source"]), 1);
    assert_eq!(status(&report, "git.revision"), "ok");
    assert_eq!(blocking(&report), ["git.origin"]);
}

#[test]
fn a_directory_outside_git_is_named() {
    let bench = Bench::new();
    let policy = bench.path("policy");
    // What a CI system claims about the commit is not what Git says.
    let report = report(
        bench
            .doctor(&["--require-source", "--workspace", policy.to_str().unwrap()])
            .env("GITHUB_ACTIONS", "true")
            .env("GITHUB_SHA", "a".repeat(40))
            .env("GITHUB_REPOSITORY", "example/project"),
        1,
    );
    assert_eq!(status(&report, "git.available"), "ok");
    assert_eq!(status(&report, "git.revision"), "not_checked");
    assert_eq!(blocking(&report), ["git.worktree"]);
}

#[test]
fn a_detached_ci_checkout_is_valid() {
    let bench = Bench::new();
    bench.git(&["checkout", "-q", "--detach"]);
    let report = report(
        bench
            .doctor(&["--require-source"])
            .env("GITHUB_ACTIONS", "true"),
        0,
    );
    let branch = find(&report, "git.branch");
    assert_eq!(branch["status"], "ok");
    assert!(branch["reason"].as_str().unwrap().contains("detached"));
    assert!(find(&report, "ci.context")["reason"]
        .as_str()
        .unwrap()
        .contains("GitHub Actions"));
}

#[test]
fn an_unreadable_or_missing_trust_store_blocks_reuse() {
    let bench = Bench::new();
    fs::write(
        bench.path("policy/trust/trust.toml"),
        format!("{SECRET} = ["),
    )
    .unwrap();
    let broken = report(&mut bench.full(), 1);
    assert_eq!(blocking(&broken), ["reuse.trust_store"]);

    fs::rename(bench.path("policy/trust"), bench.path("policy/moved")).unwrap();
    let missing = report(&mut bench.full(), 1);
    assert_eq!(blocking(&missing), ["reuse.trust_store"]);

    if !root() {
        fs::create_dir(bench.path("policy/trust")).unwrap();
        fs::set_permissions(bench.path("policy/trust"), Permissions::from_mode(0o000)).unwrap();
        let unreadable = report(&mut bench.full(), 1);
        fs::set_permissions(bench.path("policy/trust"), Permissions::from_mode(0o755)).unwrap();
        assert_eq!(blocking(&unreadable), ["reuse.trust_store"]);
    }
}

#[test]
fn a_restricted_runner_is_told_what_it_cannot_write_or_read() {
    if root() {
        return; // root is refused nothing
    }
    let bench = Bench::new();
    let restrict = |mode, input| {
        for name in ["workspace/.attest", "workspace"] {
            fs::set_permissions(bench.path(name), Permissions::from_mode(mode)).unwrap();
        }
        fs::set_permissions(
            bench.path("workspace/input.txt"),
            Permissions::from_mode(input),
        )
        .unwrap();
    };
    restrict(0o555, 0o000);
    let output = bench.full().output().unwrap();
    restrict(0o755, 0o644);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        blocking(&report),
        ["workspace.storage", "step.inputs", "step.outputs"]
    );
}

#[test]
fn an_input_that_another_step_produces_is_only_missing_without_that_step() {
    let bench = Bench::new();
    let mut package = bench.step("package");
    package["inputs"] = json!(["dist/out"]);
    package["outputs"] = json!(["package.tar"]);
    bench.require(json!([bench.step("build"), package]));

    report(&mut bench.full(), 0);
    let alone = report(bench.full().args(["--step", "package"]), 1);
    let input = find(&alone, "step.inputs");
    assert_eq!(input["step"], "package");
    assert!(input["reason"].as_str().unwrap().contains("step 'build'"));

    let unknown = report(bench.full().args(["--step", "absent"]), 1);
    assert_eq!(blocking(&unknown), ["config.requirements"]);
}

#[test]
fn a_program_that_is_not_installed_blocks() {
    let bench = Bench::new();
    let mut step = bench.step("build");
    step["command"] = json!(["no-such-program-here", SECRET]);
    bench.require(json!([step]));
    let report = report(&mut bench.full(), 1);
    assert_eq!(blocking(&report), ["step.program"]);
}

#[test]
fn keys_that_could_not_prove_the_step_are_reported() {
    let bench = Bench::new();
    let mut step = bench.step("build");
    step["allowed_keys"] = json!([UNKNOWN_ID]);
    bench.require(json!([step]));
    let other = report(&mut bench.full(), 1);
    assert_eq!(status(&other, "signing.allowed"), "warning");
    assert_eq!(blocking(&other), ["reuse.allowed_keys"]);

    let absent = report(&mut bench.doctor(&["--sign", "--key", UNKNOWN_ID]), 1);
    assert_eq!(blocking(&absent), ["signing.key"]);
}

#[test]
fn a_revoked_key_does_not_prepare_reuse() {
    let bench = Bench::new();
    bench
        .attest(&["keys", "revoke", &bench.key])
        .assert()
        .success();
    fs::copy(
        bench.path("workspace/.attest/trust/trust.toml"),
        bench.path("policy/trust/trust.toml"),
    )
    .unwrap();
    let report = report(&mut bench.full(), 1);
    assert!(blocking(&report).contains(&"reuse.allowed_keys"));
}

#[test]
fn a_workspace_without_keys_is_warned_before_it_signs() {
    let bench = Bench::new();
    fs::rename(bench.path("workspace/.attest"), bench.path("moved")).unwrap();
    let report = report(&mut bench.doctor(&["--sign"]), 0);
    let key = find(&report, "signing.key");
    assert_eq!(key["status"], "warning");
    assert!(key["remediation"]
        .as_str()
        .unwrap()
        .contains("attest keys generate"));
    assert!(!bench.path("workspace/.attest").exists());
}

#[test]
fn receipts_must_exist_and_stay_apart_from_the_policy() {
    let bench = Bench::new();
    fs::remove_dir(bench.path("receipts")).unwrap();
    let missing = report(&mut bench.full(), 1);
    assert_eq!(blocking(&missing), ["reuse.receipts"]);

    let inside = report(
        &mut bench.doctor(&[
            "--requirements",
            bench.path("policy/requirements.yaml").to_str().unwrap(),
            "--receipts",
            bench.path("policy").to_str().unwrap(),
            "--trust-store",
            bench.path("policy/trust").to_str().unwrap(),
        ]),
        1,
    );
    assert_eq!(blocking(&inside), ["reuse.policy"]);
}

#[test]
fn cosign_is_required_by_an_identity_and_optional_otherwise() {
    let bench = Bench::new();
    let bin = bench.path("bin");
    let optional = report(bench.doctor(&[]).env("PATH", &bin), 0);
    assert_eq!(status(&optional, "cosign.available"), "warning");
    let required = report(bench.doctor(&["--identity"]).env("PATH", &bin), 1);
    assert_eq!(blocking(&required), ["cosign.available"]);
    assert_eq!(status(&required, "identity.service"), "not_checked");
}

#[test]
fn a_pipeline_needs_an_initialized_workspace_and_a_valid_file() {
    let bench = Bench::new();
    let pipeline = bench.path("workspace/attest.yaml");
    fs::write(
        &pipeline,
        "version: \"1.0\"\nname: demo\nsteps:\n  build:\n    run: touch ../ran\n    inputs: [input.txt]\n    outputs: [dist/out]\n",
    )
    .unwrap();
    let ready = report(&mut bench.doctor(&[]), 0);
    assert_eq!(status(&ready, "config.pipeline"), "ok");
    assert_eq!(status(&ready, "step.program"), "not_checked");
    assert!(!bench.path("ran").exists());

    fs::rename(bench.path("workspace/.attest"), bench.path("moved")).unwrap();
    let bare = report(&mut bench.doctor(&[]), 1);
    assert_eq!(blocking(&bare), ["workspace.storage"]);
    fs::rename(bench.path("moved"), bench.path("workspace/.attest")).unwrap();

    fs::write(&pipeline, format!("steps: [{SECRET}")).unwrap();
    let broken = report(&mut bench.doctor(&[]), 1);
    assert_eq!(blocking(&broken), ["config.pipeline"]);
    assert!(!broken.to_string().contains(SECRET));
}

#[test]
fn a_diagnosis_that_cannot_be_made_is_an_operational_error() {
    let bench = Bench::new();
    let error = report(&mut bench.doctor(&["--workspace", "absent"]), 2);
    assert_eq!(error["verdict"], "error");
    for options in [
        &["--step", "build"][..],
        &["--receipts", "r"],
        &["--trust-store", "t"],
        &["--key", UNKNOWN_ID],
    ] {
        let output = bench.doctor(options).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{options:?}");
        assert!(output.stdout.is_empty(), "{options:?}");
    }
    bench
        .attest(&["doctor", "--format", "xml"])
        .assert()
        .code(2);
}

#[test]
fn no_secret_reaches_either_view() {
    let bench = Bench::new();
    let url = format!("https://user:{SECRET}@github.com/example/project.git?token={SECRET}");
    bench.git(&["remote", "set-url", "origin", &url]);
    for format in ["json", "text"] {
        let output = bench
            .attest(&["doctor", "--format", format])
            .args(bench.everything())
            .env("CI_JOB_TOKEN", SECRET)
            .output()
            .unwrap();
        for stream in [&output.stdout, &output.stderr] {
            assert!(!String::from_utf8_lossy(stream).contains(SECRET));
        }
        let private = fs::read_to_string(private_key(&bench.path("workspace/.attest/keys")));
        assert!(!String::from_utf8_lossy(&output.stdout).contains(private.unwrap().trim()));
    }
}

fn private_key(directory: &Path) -> PathBuf {
    fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|extension| extension == "key"))
        .expect("a private key")
}
