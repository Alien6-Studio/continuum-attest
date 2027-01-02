//! `attest check` through the real binary: which steps signed evidence
//! covers, and every way it can fall short.
//!
//! Each check runs from an empty directory with an empty `PATH`, and the
//! harness asserts that it wrote nothing and that its output matches the
//! published schema.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use serde_json::{json, Value};
use tempfile::TempDir;

const INPUTS: [&str; 2] = ["src", "toolchain.txt"];

fn attest() -> Command {
    let mut command = Command::cargo_bin("attest").expect("binary built");
    command.timeout(std::time::Duration::from_secs(60));
    command
}

/// A producer with its own workspace and key, and a verifier's view of it:
/// a receipts directory and a trust store kept apart from that workspace.
struct Bench {
    root: TempDir,
    key: String,
}

impl Bench {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        for directory in ["producer/src", "receipts", "elsewhere"] {
            std::fs::create_dir_all(root.path().join(directory)).unwrap();
        }
        let mut bench = Bench {
            root,
            key: String::new(),
        };
        bench.write("producer/src/message.txt", "hello\n");
        bench.write("producer/toolchain.txt", "cc 1.2.3\n");
        bench.key = bench.generate_key("producer");
        bench.publish_trust();
        bench
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.path().join(relative)
    }

    fn write(&self, relative: &str, content: &str) {
        std::fs::write(self.path(relative), content).unwrap();
    }

    fn marker(&self) -> PathBuf {
        self.path("executions.log")
    }

    fn generate_key(&self, name: &str) -> String {
        let output = attest()
            .current_dir(self.path("producer"))
            .args(["keys", "generate", "--name", name])
            .output()
            .unwrap();
        assert!(output.status.success());
        let printed = String::from_utf8(output.stdout).unwrap();
        printed.lines().last().unwrap().trim().to_string()
    }

    /// Copy the producer's public trust store to where the verifier reads it.
    fn publish_trust(&self) {
        copy_tree(&self.path("producer/.attest/trust"), &self.path("trusted"));
    }

    /// A command that leaves a trace each time it runs.
    fn build_command(&self) -> Vec<String> {
        let script = format!(
            "echo ran >> '{}'; cat src/message.txt toolchain.txt > app.out",
            self.marker().display()
        );
        vec!["sh".into(), "-c".into(), script]
    }

    /// Run a step for real and publish its receipt under `file`.
    fn produce(&self, step: &Value, file: &str) {
        self.produce_signed(step, file, Some(&self.key));
    }

    fn produce_signed(&self, step: &Value, file: &str, key: Option<&str>) {
        let report = self.path("report.json");
        let mut run = attest();
        run.current_dir(self.path("producer")).args([
            "run",
            "--wrap",
            "--name",
            step["name"].as_str().unwrap(),
        ]);
        for input in strings(&step["inputs"]) {
            run.args(["--input", &input]);
        }
        for output in strings(&step["outputs"]) {
            run.args(["--output", &output]);
        }
        if let Some(key) = key {
            run.args(["--sign", "--key", key]);
        }
        run.arg("--report").arg(&report).arg("--");
        run.args(strings(&step["command"])).output().unwrap();
        let report: Value = serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap();
        let receipt = report["receipt"].as_str().expect("a receipt was written");
        std::fs::copy(receipt, self.path("receipts").join(file)).unwrap();
    }

    fn build_step(&self) -> Value {
        self.step("build", &self.build_command(), &["app.out"])
    }

    fn step(&self, name: &str, command: &[String], outputs: &[&str]) -> Value {
        json!({
            "name": name,
            "command": command,
            "inputs": INPUTS,
            "outputs": outputs,
            "allowed_keys": [self.key],
        })
    }

    /// A producer that built once, and the requirement it satisfies.
    fn built() -> (Self, Value) {
        let bench = Bench::new();
        let step = bench.build_step();
        bench.produce(&step, "build.yaml");
        (bench, step)
    }

    fn require(&self, steps: &[&Value]) {
        let policy = json!({"schema_version": 1, "steps": steps});
        self.write(
            "requirements.yaml",
            &serde_yaml::to_string(&policy).unwrap(),
        );
    }

    fn check_in(&self, workspace: &str, format: &str) -> std::process::Output {
        let before = snapshot(self.root.path());
        let output = attest()
            .current_dir(self.path("elsewhere"))
            .env("PATH", "")
            .args(["check", "--requirements", "../requirements.yaml"])
            .args(["--workspace", &format!("../{workspace}")])
            .args(["--receipts", "../receipts", "--trust-store", "../trusted"])
            .args(["--format", format])
            .output()
            .unwrap();
        assert_eq!(
            before,
            snapshot(self.root.path()),
            "a check changes no file, so it ran no recorded command either"
        );
        output
    }

    /// Check the steps in the producer's workspace.
    fn check(&self, steps: &[&Value]) -> (i32, Value) {
        self.require(steps);
        self.report("producer")
    }

    fn report(&self, workspace: &str) -> (i32, Value) {
        let output = self.check_in(workspace, "json");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!("{error}: {}", String::from_utf8_lossy(&output.stderr));
        });
        let schema = serde_json::from_str(attest::check::REPORT_JSON_SCHEMA).unwrap();
        let errors: Vec<String> = jsonschema::validator_for(&schema)
            .unwrap()
            .iter_errors(&report)
            .map(|error| error.to_string())
            .collect();
        assert!(errors.is_empty(), "{report}: {errors:?}");
        (output.status.code().unwrap(), report)
    }

    /// The reason one unproven step gives.
    fn refusal(&self, step: &Value) -> String {
        let (code, report) = self.check(&[step]);
        assert_eq!(code, 1, "{report}");
        assert_eq!(report["verdict"], "not_proven");
        assert_eq!(report["steps"][0]["decision"], "not_proven");
        assert!(report["steps"][0]["receipt"].is_null());
        report["steps"][0]["reason"].as_str().unwrap().to_string()
    }

    /// Rewrite a published receipt without signing it again.
    fn tamper(&self, file: &str, edit: impl FnOnce(&mut serde_yaml::Value)) {
        let path = self.path("receipts").join(file);
        let mut receipt = serde_yaml::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        edit(&mut receipt);
        std::fs::write(path, serde_yaml::to_string(&receipt).unwrap()).unwrap();
    }
}

fn strings(value: &Value) -> Vec<String> {
    let items = value.as_array().unwrap().iter();
    items.map(|v| v.as_str().unwrap().to_string()).collect()
}

fn argv(command: &[&str]) -> Vec<String> {
    command.iter().map(|part| part.to_string()).collect()
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn snapshot(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files.insert(path.clone(), Vec::new());
                pending.push(path);
            } else {
                files.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
    }
    files
}

// A. Two independent workspaces.

#[test]
fn identical_content_in_another_workspace_is_proven() {
    let (bench, step) = Bench::built();
    for file in ["src/message.txt", "toolchain.txt", "app.out"] {
        let target = bench.path("runner").join(file);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::copy(bench.path("producer").join(file), target).unwrap();
    }
    bench.write("runner/undeclared.txt", "not an input\n");
    bench.require(&[&step]);

    let (code, report) = bench.report("runner");
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["verdict"], "proven");
    let build = &report["steps"][0];
    assert_eq!(build["decision"], "proven");
    assert_eq!(build["reason"], "evidence_matches");
    let receipt = std::fs::read(bench.path("receipts/build.yaml")).unwrap();
    assert_eq!(
        build["receipt"],
        json!({
            "file": "build.yaml",
            "digest": format!("blake3:{}", blake3::hash(&receipt).to_hex()),
            "key_id": bench.key,
        })
    );
}

/// The recorded command appends to a log whenever it runs. It ran once, to
/// produce the receipt; proving and refusing it must not run it again.
#[test]
fn a_recorded_command_is_never_executed() {
    let (bench, step) = Bench::built();
    assert_eq!(std::fs::read_to_string(bench.marker()).unwrap(), "ran\n");
    std::fs::remove_file(bench.marker()).unwrap();

    assert_eq!(bench.check(&[&step]).0, 0);
    std::fs::remove_file(bench.path("producer/app.out")).unwrap();
    assert_eq!(bench.refusal(&step), "output_missing");

    assert!(!bench.marker().exists(), "the command ran during a check");
    assert!(!bench.path("producer/app.out").exists());
}

// B, E. Inputs, the toolchain descriptor being one of them.

#[test]
fn a_changed_input_is_not_proven() {
    for (file, content) in [
        ("producer/src/message.txt", "changed\n"),
        (
            "producer/src/added.txt",
            "new file in a declared directory\n",
        ),
        ("producer/toolchain.txt", "cc 1.2.4\n"),
    ] {
        let (bench, step) = Bench::built();
        bench.write(file, content);
        assert_eq!(bench.refusal(&step), "input_modified", "{file}");
    }
}

#[test]
fn a_missing_input_is_not_proven() {
    let (bench, step) = Bench::built();
    std::fs::remove_file(bench.path("producer/toolchain.txt")).unwrap();
    assert_eq!(bench.refusal(&step), "input_missing");
}

// C, D. Command identity.

#[test]
fn another_argument_vector_is_not_proven() {
    let bench = Bench::new();
    let recorded = bench.step(
        "lint",
        &argv(&["grep", "-q", "hello", "src/message.txt"]),
        &[],
    );
    bench.produce(&recorded, "lint.yaml");
    assert_eq!(bench.check(&[&recorded]).0, 0);
    for other in [
        // One argument changed, added, and two joined into one.
        &["grep", "-q", "hell", "src/message.txt"][..],
        &["grep", "-q", "hello", "src/message.txt", ""],
        &["grep", "-q", "hello src/message.txt"],
        // The same program reached through a shell.
        &["sh", "-c", "grep -q hello src/message.txt"],
    ] {
        let step = bench.step("lint", &argv(other), &[]);
        assert_eq!(bench.refusal(&step), "command_mismatch", "{other:?}");
    }
}

#[test]
fn another_declaration_is_not_proven() {
    let (bench, step) = Bench::built();
    for (field, value) in [
        ("inputs", json!(["src"])),
        ("inputs", json!(["src", "toolchain.txt", "extra.txt"])),
        ("outputs", json!([])),
        ("outputs", json!(["app.out", "app.map"])),
    ] {
        let mut other = step.clone();
        other[field] = value;
        assert_eq!(bench.refusal(&other), "declaration_mismatch", "{other}");
    }
}

// F, G. Artifacts.

#[test]
fn a_missing_or_changed_artifact_is_not_proven() {
    let (bench, step) = Bench::built();
    bench.write("producer/app.out", "substituted\n");
    assert_eq!(bench.refusal(&step), "output_modified");
    std::fs::remove_file(bench.path("producer/app.out")).unwrap();
    assert_eq!(bench.refusal(&step), "output_missing");
}

// H. A test without output.

#[test]
fn a_step_that_declares_no_output_is_proven_on_a_fresh_checkout() {
    let bench = Bench::new();
    let test = bench.step(
        "test",
        &argv(&["grep", "-q", "hello", "src/message.txt"]),
        &[],
    );
    let build = bench.build_step();
    bench.produce(&test, "test.yaml");
    bench.produce(&build, "build.yaml");
    copy_tree(&bench.path("producer/src"), &bench.path("runner/src"));
    std::fs::copy(
        bench.path("producer/toolchain.txt"),
        bench.path("runner/toolchain.txt"),
    )
    .unwrap();
    bench.require(&[&test, &build]);

    let (code, report) = bench.report("runner");
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["steps"][0]["decision"], "proven");
    assert_eq!(report["steps"][1]["reason"], "output_missing");
}

// I. Failed execution.

#[test]
fn a_failed_execution_is_not_proven() {
    let bench = Bench::new();
    let step = bench.step(
        "test",
        &argv(&["grep", "-q", "absent", "src/message.txt"]),
        &[],
    );
    bench.produce(&step, "test.yaml");
    assert_eq!(bench.refusal(&step), "execution_failed");
}

// J. Keys.

#[test]
fn a_key_unknown_forbidden_or_revoked_is_not_proven() {
    let (bench, step) = Bench::built();

    // Trusted, and allowed for another step only.
    let other = bench.generate_key("release");
    bench.publish_trust();
    let mut forbidden = step.clone();
    forbidden["allowed_keys"] = json!([other]);
    assert_eq!(bench.refusal(&forbidden), "key_not_allowed");

    attest()
        .current_dir(bench.path("producer"))
        .args(["keys", "revoke", &bench.key])
        .assert()
        .success();
    bench.publish_trust();
    assert_eq!(bench.refusal(&step), "key_revoked");

    // A store that exists and does not know the key.
    std::fs::remove_dir_all(bench.path("trusted")).unwrap();
    std::fs::create_dir(bench.path("trusted")).unwrap();
    assert_eq!(bench.refusal(&step), "key_unknown");
}

// K. Incomplete or altered receipts.

#[test]
fn an_unsigned_or_altered_receipt_is_not_proven() {
    let (bench, step) = Bench::built();
    bench.tamper("build.yaml", |r| r["total_duration_secs"] = 9999.into());
    assert_eq!(bench.refusal(&step), "signature_invalid");

    bench.produce_signed(&step, "build.yaml", None);
    assert_eq!(bench.refusal(&step), "signature_invalid");
}

#[test]
fn an_incomplete_receipt_is_not_proven() {
    for field in ["provenance", "pipeline_hash", "timestamp"] {
        let (bench, step) = Bench::built();
        bench.tamper("build.yaml", |receipt| {
            receipt.as_mapping_mut().unwrap().remove(field);
        });
        assert_eq!(bench.refusal(&step), "unusable_receipt", "{field}");
    }
}

#[test]
fn a_file_that_is_no_receipt_is_listed_and_proves_nothing() {
    let (bench, step) = Bench::built();
    let content = std::fs::read(bench.path("receipts/build.yaml")).unwrap();
    std::fs::write(bench.path("receipts/a-cut.yaml"), &content[..40]).unwrap();
    bench.write("receipts/b-noise.yaml", "{{ not yaml");
    bench.write("receipts/notes.txt", "not looked at\n");
    std::fs::create_dir(bench.path("receipts/c-directory.yaml")).unwrap();

    let (code, report) = bench.check(&[&step]);
    assert_eq!(code, 0, "debris does not hide valid evidence: {report}");
    let ignored: Vec<_> = report["ignored_files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|file| file["file"].as_str().unwrap())
        .collect();
    assert_eq!(ignored, ["a-cut.yaml", "b-noise.yaml", "c-directory.yaml"]);

    std::fs::remove_file(bench.path("receipts/build.yaml")).unwrap();
    assert_eq!(bench.refusal(&step), "no_evidence");
}

#[test]
fn a_native_pipeline_receipt_is_not_reusable_evidence() {
    let bench = Bench::new();
    bench.write(
        "producer/attest.yaml",
        "version: \"0.1\"\nname: native\nsteps:\n  build:\n    run: \"true\"\n    inputs: [\"src\"]\n",
    );
    attest()
        .current_dir(bench.path("producer"))
        .args(["run", "--sign", "--key", &bench.key])
        .assert()
        .success();
    copy_tree(
        &bench.path("producer/.attest/receipts"),
        &bench.path("receipts"),
    );
    let step = bench.step("build", &argv(&["true"]), &[]);
    assert_eq!(bench.refusal(&step), "unusable_receipt");
}

// L. No receipt at all.

#[test]
fn an_empty_receipts_directory_is_a_miss() {
    let bench = Bench::new();
    assert_eq!(bench.refusal(&bench.build_step()), "no_evidence");
}

// M. Operational and policy errors.

#[test]
fn what_cannot_be_evaluated_is_an_error_and_not_a_miss() {
    let (bench, step) = Bench::built();
    bench.require(&[&step]);
    let assert_error = |what: &str| {
        let (code, report) = bench.report("producer");
        assert_eq!(code, 2, "{what}: {report}");
        assert_eq!(report["verdict"], "error", "{what}");
        assert_eq!(report["error"], "operational", "{what}");
        assert!(report.get("steps").is_none(), "{what}");
    };

    let (trusted, aside) = (bench.path("trusted"), bench.path("aside"));
    std::fs::rename(&trusted, &aside).unwrap();
    assert_error("missing trust store");
    copy_tree(&aside, &trusted);
    bench.write("trusted/trust.toml", "version = [");
    assert_error("unreadable trust store");
    std::fs::remove_dir_all(&trusted).unwrap();
    std::fs::rename(&aside, &trusted).unwrap();

    std::fs::rename(bench.path("receipts"), &aside).unwrap();
    assert_error("missing receipts directory");
    std::fs::rename(&aside, bench.path("receipts")).unwrap();
    assert_eq!(bench.report("producer").0, 0, "restored");

    let mut duplicate = step.clone();
    duplicate["command"] = json!(["true"]);
    bench.require(&[&step, &duplicate]);
    assert_error("a step defined twice");
    bench.write("requirements.yaml", "schema_version: 2\nsteps: []\n");
    assert_error("a later policy version");
    bench.write("requirements.yaml", "schema_version: [");
    assert_error("invalid policy");
    std::fs::remove_file(bench.path("requirements.yaml")).unwrap();
    assert_error("missing policy");
}

#[test]
fn a_policy_or_trust_store_among_the_receipts_is_refused() {
    let (bench, step) = Bench::built();
    bench.require(&[&step]);
    std::fs::copy(
        bench.path("requirements.yaml"),
        bench.path("receipts/requirements.yaml"),
    )
    .unwrap();
    copy_tree(&bench.path("trusted"), &bench.path("receipts/trusted"));
    for (requirements, trust_store) in [
        ("receipts/requirements.yaml", "trusted"),
        ("requirements.yaml", "receipts/trusted"),
    ] {
        attest()
            .current_dir(bench.root.path())
            .args(["check", "--requirements", requirements])
            .args(["--workspace", "producer", "--receipts", "receipts"])
            .args(["--trust-store", trust_store])
            .assert()
            .code(2)
            .stderr(predicates::str::contains("inside the receipts directory"));
    }
}

// N. Several steps.

#[test]
fn mixed_results_keep_the_order_of_the_requirements() {
    let (bench, build) = Bench::built();
    let test = bench.step(
        "test",
        &argv(&["grep", "-q", "hello", "src/message.txt"]),
        &[],
    );
    let audit = bench.step("audit", &argv(&["true"]), &[]);
    let lint = bench.step("lint", &argv(&["false"]), &[]);
    bench.produce(&test, "test.yaml");
    bench.produce(&lint, "lint.yaml");

    let (code, report) = bench.check(&[&test, &audit, &build, &lint]);
    assert_eq!(code, 1);
    assert_eq!(report["verdict"], "not_proven");
    let steps: Vec<_> = report["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| {
            (
                step["name"].as_str().unwrap(),
                step["reason"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        steps,
        [
            ("test", "evidence_matches"),
            ("audit", "no_evidence"),
            ("build", "evidence_matches"),
            ("lint", "execution_failed"),
        ]
    );

    let text = String::from_utf8(bench.check_in("producer", "text").stdout).unwrap();
    assert!(text.contains("not proven  audit  no_evidence"), "{text}");
    assert!(text.ends_with("2 of 4 steps proven\n"), "{text}");
}

// O. Several candidates.

/// The command reads a file it does not declare, so two runs on the same
/// declared inputs disagree.
#[test]
fn candidates_that_contradict_each_other_are_ambiguous() {
    let bench = Bench::new();
    let script = "cat undeclared.txt > app.out";
    let step = bench.step("build", &argv(&["sh", "-c", script]), &["app.out"]);
    bench.write("producer/undeclared.txt", "one\n");
    bench.produce(&step, "first.yaml");
    bench.write("producer/undeclared.txt", "two\n");
    bench.produce(&step, "second.yaml");

    assert_eq!(bench.refusal(&step), "ambiguous_evidence");
    let (_, report) = bench.report("producer");
    let conflicting = report["steps"][0]["conflicting_receipts"]
        .as_array()
        .unwrap()
        .len();
    assert_eq!(conflicting, 2, "{report}");

    // Whoever cannot be believed cannot make valid evidence ambiguous.
    bench.tamper("first.yaml", |r| r["total_duration_secs"] = 9999.into());
    let (code, report) = bench.report("producer");
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["steps"][0]["receipt"]["file"], "second.yaml");
}

#[test]
fn a_failure_and_a_success_on_the_same_inputs_are_ambiguous() {
    let bench = Bench::new();
    let step = bench.step("test", &argv(&["test", "-e", "undeclared.txt"]), &[]);
    bench.produce(&step, "failed.yaml");
    bench.write("producer/undeclared.txt", "");
    bench.produce(&step, "passed.yaml");
    assert_eq!(bench.refusal(&step), "ambiguous_evidence");
}

/// Copies, file names and the order of the directory decide nothing.
#[test]
fn agreeing_candidates_give_the_same_report_every_time() {
    let (bench, step) = Bench::built();
    bench.produce(&step, "again.yaml");
    std::fs::copy(
        bench.path("receipts/build.yaml"),
        bench.path("receipts/copy.yaml"),
    )
    .unwrap();

    let (code, first) = bench.check(&[&step]);
    assert_eq!(code, 0, "{first}");
    assert_eq!(first["steps"][0]["candidates"], 2, "a copy is no evidence");
    for _ in 0..3 {
        assert_eq!(bench.report("producer").1, first);
    }

    let digest = first["steps"][0]["receipt"]["digest"].clone();
    for (index, file) in ["again.yaml", "build.yaml", "copy.yaml"].iter().enumerate() {
        let renamed = bench.path(&format!("receipts/{}.yaml", 9 - index));
        std::fs::rename(bench.path("receipts").join(file), renamed).unwrap();
    }
    let (_, renamed) = bench.report("producer");
    assert_eq!(renamed["steps"][0]["receipt"]["digest"], digest);
}

#[test]
fn a_receipt_of_earlier_inputs_does_not_hide_the_current_one() {
    let (bench, step) = Bench::built();
    bench.write("producer/src/message.txt", "changed\n");
    bench.produce(&step, "current.yaml");
    let (code, report) = bench.check(&[&step]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["steps"][0]["receipt"]["file"], "current.yaml");
}

// P. Compatibility.

#[test]
fn wrapped_receipts_of_1_0_2_are_reusable() {
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/compat/v1.0.2/wrapped");
    let output = attest()
        .current_dir(fixture)
        .args(["check", "--requirements", "requirements.yaml"])
        .args(["--workspace", "workspace", "--receipts", "receipts"])
        .args(["--trust-store", "trust", "--format", "json"])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{report}");
    assert_eq!(report["steps"].as_array().unwrap().len(), 2);
}

#[test]
fn a_detail_cannot_drive_the_terminal() {
    let bench = Bench::new();
    bench.write("receipts/\u{1b}[2J.yaml", "nothing");
    bench.require(&[&bench.build_step()]);
    let text = bench.check_in("producer", "text").stdout;
    assert!(!text.contains(&0x1b), "{}", String::from_utf8_lossy(&text));
}
