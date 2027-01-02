//! `attest step` through the real binary: a step defined once has the same
//! identity whether it is run by name, wrapped by hand or checked elsewhere.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use serde_json::{json, Value};
use tempfile::TempDir;

fn attest() -> Command {
    let mut command = Command::cargo_bin("attest").expect("binary built");
    command.timeout(std::time::Duration::from_secs(60));
    command
}

/// A developer's workspace, a runner's, and a policy kept apart from both.
struct Bench {
    root: TempDir,
    key: String,
}

impl Bench {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        for directory in ["local", "runner", "receipts"] {
            std::fs::create_dir(root.path().join(directory)).unwrap();
        }
        for workspace in ["local", "runner"] {
            std::fs::write(root.path().join(workspace).join("in put.txt"), "hello\n").unwrap();
            std::fs::write(root.path().join(workspace).join("toolchain.txt"), "v1\n").unwrap();
        }
        let output = attest()
            .current_dir(root.path().join("local"))
            .args(["keys", "generate", "--name", "local"])
            .output()
            .unwrap();
        let printed = String::from_utf8(output.stdout).unwrap();
        let key = printed.lines().last().unwrap().trim().to_string();
        Bench { root, key }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.path().join(relative)
    }

    fn define(&self, steps: &[(&str, &[&str], &[&str])]) {
        let steps: Vec<Value> = steps
            .iter()
            .map(|(name, command, outputs)| {
                json!({
                    "name": name,
                    "command": command,
                    "inputs": ["in put.txt", "toolchain.txt"],
                    "outputs": outputs,
                    "allowed_keys": [self.key],
                })
            })
            .collect();
        let policy = json!({"schema_version": 1, "steps": steps});
        std::fs::write(
            self.path("steps.yaml"),
            serde_yaml::to_string(&policy).unwrap(),
        )
        .unwrap();
    }

    fn step_run(&self, name: &str) -> Command {
        let mut command = attest();
        command.current_dir(self.path("local")).args([
            "step",
            "run",
            name,
            "--requirements",
            "../steps.yaml",
        ]);
        command
    }

    /// Run a step by name, signed, and hand its receipt over.
    fn run_signed(&self, name: &str) -> Value {
        let report = self.path("report.json");
        self.step_run(name)
            .args(["--sign", "--key", &self.key, "--report"])
            .arg(&report)
            .assert()
            .success();
        let report: Value = serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap();
        let receipt = PathBuf::from(report["receipt"].as_str().unwrap());
        std::fs::copy(
            &receipt,
            self.path("receipts").join(receipt.file_name().unwrap()),
        )
        .unwrap();
        self.receipt(&receipt)
    }

    fn receipt(&self, path: &Path) -> Value {
        serde_yaml::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    fn check(&self, workspace: &str, steps: &[&str]) -> (i32, Value) {
        let mut command = attest();
        command
            .current_dir(self.root.path())
            .args(["check", "--requirements", "steps.yaml"])
            .args(["--workspace", workspace, "--receipts", "receipts"])
            .args(["--trust-store", "local/.attest/trust", "--format", "json"]);
        for step in steps {
            command.args(["--step", step]);
        }
        let output = command.output().unwrap();
        (
            output.status.code().unwrap(),
            serde_json::from_slice(&output.stdout).unwrap_or(Value::Null),
        )
    }

    fn reason(&self, workspace: &str, step: &str) -> String {
        let (_, report) = self.check(workspace, &[step]);
        report["steps"][0]["reason"].as_str().unwrap().to_string()
    }
}

/// Spaces, quotes, an empty argument, a shell line and a direct executable:
/// each keeps its argument boundaries from the definition to the receipt.
#[test]
fn a_named_step_is_proven_elsewhere_with_the_same_arguments() {
    let bench = Bench::new();
    let direct: &[&str] = &["printf", "%s|", "a b", "", "it's \"quoted\"", "$HOME"];
    let shell: &[&str] = &["sh", "-c", "printf '%s' \"a  b\" && test -f 'in put.txt'"];
    bench.define(&[("direct", direct, &[]), ("with shell", shell, &[])]);

    for (name, command, printed) in [
        ("direct", direct, "a b||it's \"quoted\"|$HOME|"),
        ("with shell", shell, "a  b"),
    ] {
        let receipt = bench.run_signed(name);
        assert_eq!(
            receipt["provenance"]["execution"]["command"],
            json!(command)
        );
        assert_eq!(receipt["steps"][0]["stdout"], printed);
        let (code, report) = bench.check("runner", &[name]);
        assert_eq!(code, 0, "{report}");
        assert_eq!(report["steps"].as_array().unwrap().len(), 1);
        assert_eq!(report["steps"][0]["name"], name);
    }
    assert_eq!(bench.check("runner", &[]).0, 0, "both, without a selection");
}

/// By name or spelled out after `--`: one identity.
#[test]
fn a_named_step_is_the_wrapped_command_it_defines() {
    let bench = Bench::new();
    let command: &[&str] = &["cp", "in put.txt", "out.txt"];
    bench.define(&[("copy", command, &["out.txt"])]);
    let named = bench.run_signed("copy");

    let report = bench.path("free.json");
    attest()
        .current_dir(bench.path("runner"))
        .args(["run", "--wrap", "--name", "copy", "--output", "out.txt"])
        .args(["--input", "in put.txt", "--input", "toolchain.txt"])
        .arg("--report")
        .arg(&report)
        .arg("--")
        .args(command)
        .assert()
        .success();
    let report: Value = serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap();
    let free = bench.receipt(Path::new(report["receipt"].as_str().unwrap()));

    assert_eq!(named["pipeline_hash"], free["pipeline_hash"]);
    for field in ["name", "input_hash", "output_hash"] {
        assert_eq!(named["steps"][0][field], free["steps"][0][field], "{field}");
    }
    assert_eq!(named["provenance"]["steps"], free["provenance"]["steps"]);
}

#[test]
fn another_boundary_input_or_environment_is_not_the_same_step() {
    let bench = Bench::new();
    bench.define(&[("say", &["printf", "%s", "a b"], &[])]);
    bench.run_signed("say");
    assert_eq!(bench.reason("runner", "say"), "evidence_matches");

    bench.define(&[("say", &["printf", "%s", "a", "b"], &[])]);
    assert_eq!(bench.reason("runner", "say"), "command_mismatch");
    bench.define(&[("say", &["sh", "-c", "printf %s 'a b'"], &[])]);
    assert_eq!(bench.reason("runner", "say"), "command_mismatch");

    bench.define(&[("say", &["printf", "%s", "a b"], &[])]);
    for file in ["runner/toolchain.txt", "runner/in put.txt"] {
        let original = std::fs::read(bench.path(file)).unwrap();
        std::fs::write(bench.path(file), "changed\n").unwrap();
        assert_eq!(bench.reason("runner", "say"), "input_modified", "{file}");
        std::fs::write(bench.path(file), original).unwrap();
    }
}

/// Only the chosen definition runs, and its exit code comes back.
#[test]
fn one_step_runs_and_its_exit_code_is_kept() {
    let bench = Bench::new();
    bench.define(&[
        ("one", &["touch", "one.ran"], &[]),
        ("two", &["touch", "two.ran"], &[]),
        ("red", &["sh", "-c", "exit 7"], &[]),
    ]);
    bench.step_run("one").assert().success();
    assert!(bench.path("local/one.ran").exists());
    assert!(!bench.path("local/two.ran").exists());
    bench.step_run("red").assert().code(7);
}

/// Nothing starts when the step is not exactly defined, or when the command
/// line says something the definition already says.
#[test]
fn an_unresolved_or_overridden_step_never_starts() {
    let bench = Bench::new();
    bench.define(&[("build", &["touch", "ran"], &[])]);
    let refuse = |what: &str, command: &mut Command| {
        command.assert().code(2);
        assert!(!bench.path("local/ran").exists(), "{what}");
    };
    refuse("unknown", &mut bench.step_run("Build"));
    refuse("input", bench.step_run("build").args(["--input", "x"]));
    refuse("output", bench.step_run("build").args(["--output", "x"]));
    refuse("name", bench.step_run("build").args(["--name", "x"]));
    refuse("command", bench.step_run("build").args(["--", "true"]));
    refuse("key unused", bench.step_run("build").args(["--key", "x"]));
    refuse("timestamp", bench.step_run("build").arg("--timestamp"));
    refuse("tsa", bench.step_run("build").args(["--tsa", "https://x"]));

    bench.define(&[("build", &["touch", "ran"], &[]), ("build", &["true"], &[])]);
    refuse("ambiguous", &mut bench.step_run("build"));
    std::fs::remove_file(bench.path("steps.yaml")).unwrap();
    refuse("no definition", &mut bench.step_run("build"));
}

#[test]
fn an_unknown_step_cannot_be_checked_and_names_the_known_ones() {
    let bench = Bench::new();
    bench.define(&[("build", &["true"], &[]), ("test", &["true"], &[])]);
    let (code, report) = bench.check("runner", &["deploy"]);
    assert_eq!(code, 2);
    let detail = report["detail"].as_str().unwrap();
    assert!(detail.contains("'deploy'") && detail.contains("'build', 'test'"));
}

#[test]
fn a_definition_is_shown_without_running_it() {
    let bench = Bench::new();
    bench.define(&[("build", &["touch", "a b", ""], &["a b"])]);
    let show = |format: &str| {
        attest()
            .current_dir(bench.root.path())
            .args(["step", "show", "build", "--requirements", "steps.yaml"])
            .args(["--format", format])
            .output()
            .unwrap()
    };
    let shown: Value = serde_json::from_slice(&show("json").stdout).unwrap();
    assert_eq!(
        shown,
        json!({
            "schema_version": 1,
            "name": "build",
            "command": ["touch", "a b", ""],
            "inputs": ["in put.txt", "toolchain.txt"],
            "outputs": ["a b"],
        })
    );
    let text = String::from_utf8(show("text").stdout).unwrap();
    assert!(text.contains(r#"command  ["touch","a b",""]"#), "{text}");
    assert_eq!(show("xml").status.code(), Some(2));
    assert!(!bench.path("a b").exists());
}
