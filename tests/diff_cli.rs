//! `attest diff` through the real binary: what it names, what it admits it
//! cannot, and what it never prints or runs.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use serde_json::{json, Value};
use tempfile::TempDir;

const SECRET: &str = "hunter2-in-an-argument";

fn attest() -> Command {
    let mut command = Command::cargo_bin("attest").expect("binary built");
    command.timeout(std::time::Duration::from_secs(60));
    command
}

/// Two machines: each has its own workspace, key and receipts.
struct Bench {
    root: TempDir,
}

impl Bench {
    fn new() -> Self {
        let bench = Bench {
            root: tempfile::tempdir().unwrap(),
        };
        for side in ["left", "right"] {
            std::fs::create_dir_all(bench.path(side).join("src")).unwrap();
            bench.write(&format!("{side}/src/a.txt"), "a\n");
            bench.write(&format!("{side}/src/b.txt"), "b\n");
            bench
                .attest(side, &["keys", "generate", "--name", side])
                .success();
        }
        bench
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.path().join(relative)
    }

    fn write(&self, relative: &str, content: &str) {
        std::fs::write(self.path(relative), content).unwrap();
    }

    fn attest(&self, side: &str, arguments: &[&str]) -> assert_cmd::assert::Assert {
        attest()
            .current_dir(self.path(side))
            .args(arguments)
            .assert()
    }

    /// Run a command as the step `build` and keep its receipt and manifest as
    /// `<side>.yaml` and `<side>.manifest`.
    fn run(&self, side: &str, command: &[&str]) {
        let (report, manifest) = (format!("{side}.json"), format!("{side}.manifest"));
        attest()
            .current_dir(self.path(side))
            .args(["run", "--wrap", "--name", "build", "--sign"])
            .args(["--input", "src", "--output", "out"])
            .arg("--report")
            .arg(self.path(&report))
            .arg("--input-manifest")
            .arg(self.path(&manifest))
            .arg("--")
            .args(command)
            .assert()
            .success();
        let report: Value =
            serde_json::from_slice(&std::fs::read(self.path(&report)).unwrap()).unwrap();
        let receipt = report["receipt"].as_str().unwrap();
        std::fs::copy(receipt, self.path(&format!("{side}.yaml"))).unwrap();
    }

    fn build(&self, side: &str) {
        self.run(side, &["cp", "-R", "src", "out"]);
    }

    /// Compare from an empty directory, with nothing on `PATH`.
    fn diff(&self, arguments: &[&str]) -> (i32, Value) {
        let output = attest()
            .current_dir(self.root.path())
            .env("PATH", "")
            .args(["diff", "--format", "json"])
            .args(arguments)
            .output()
            .unwrap();
        let printed = String::from_utf8(output.stdout).unwrap();
        let report: Value = serde_json::from_str(&printed)
            .unwrap_or_else(|_| panic!("{printed}{}", String::from_utf8_lossy(&output.stderr)));
        let schema = serde_json::from_str(attest::diff::REPORT_JSON_SCHEMA).unwrap();
        let errors: Vec<String> = jsonschema::validator_for(&schema)
            .unwrap()
            .iter_errors(&report)
            .map(|error| error.to_string())
            .collect();
        assert!(errors.is_empty(), "{report}: {errors:?}");
        (output.status.code().unwrap(), report)
    }

    fn both(&self) -> (i32, Value) {
        self.diff(&["left.yaml", "right.yaml"])
    }

    fn with_manifests(&self) -> (i32, Value) {
        self.diff(&[
            "left.yaml",
            "right.yaml",
            "--input-manifest",
            "left.manifest",
            "--input-manifest",
            "right.manifest",
        ])
    }
}

/// The groups whose status is not `same`.
fn differing(report: &Value) -> Vec<&str> {
    let content = report["content"].as_object().unwrap();
    content
        .iter()
        .filter(|(_, compared)| compared["status"] != "same")
        .map(|(name, _)| name.as_str())
        .collect()
}

#[test]
fn one_build_on_two_machines_differs_only_by_who_ran_it() {
    let bench = Bench::new();
    bench.build("left");
    bench.build("right");

    let (code, report) = bench.both();
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["verdict"], "same");
    assert!(differing(&report).is_empty());
    assert_eq!(report["content"]["inputs"]["files"], json!([]));
    let signer = &report["provenance"]["signer"];
    assert_eq!(signer["status"], "changed");
    assert_ne!(signer["base"], signer["other"]);
    assert_eq!(report["base"]["verification"], "not_evaluated");
}

#[test]
fn edited_added_and_deleted_files_are_named_in_path_order() {
    let bench = Bench::new();
    bench.build("left");
    bench.write("right/src/a.txt", "edited\n");
    bench.write("right/src/0 new.txt", "new\n");
    std::fs::remove_file(bench.path("right/src/b.txt")).unwrap();
    bench.build("right");

    let (code, report) = bench.with_manifests();
    assert_eq!(code, 1);
    assert_eq!(differing(&report), ["inputs", "outputs"]);
    let inputs = &report["content"]["inputs"];
    assert_eq!(inputs["reason"], "input_modified");
    assert_eq!(
        inputs["files"],
        json!([
            {"path": "src/0 new.txt", "change": "added"},
            {"path": "src/a.txt", "change": "modified"},
            {"path": "src/b.txt", "change": "removed"},
        ])
    );
    // Outputs need no manifest: the receipt has signed their inventory.
    let outputs = &report["content"]["outputs"];
    assert_eq!(outputs["reason"], "output_modified");
    assert_eq!(outputs["files"].as_array().unwrap().len(), 3);
    assert_eq!(outputs["files"][1]["path"], "out/a.txt");
}

#[test]
fn without_a_manifest_the_changed_group_is_named_and_no_file_is() {
    let bench = Bench::new();
    bench.build("left");
    bench.write("right/src/a.txt", "edited\n");
    bench.build("right");

    let (code, report) = bench.both();
    assert_eq!(code, 1);
    let inputs = &report["content"]["inputs"];
    assert_eq!(inputs["status"], "changed");
    assert!(inputs["files"].is_null());
    let detail = inputs["detail"].as_str().unwrap();
    assert!(detail.contains("file detail is unavailable"), "{detail}");

    // One manifest of two is not enough either.
    let one = [
        "left.yaml",
        "right.yaml",
        "--input-manifest",
        "left.manifest",
    ];
    assert!(bench.diff(&one).1["content"]["inputs"]["files"].is_null());
}

#[test]
fn argument_boundaries_are_compared_and_arguments_are_not_printed() {
    let bench = Bench::new();
    let script = "mkdir -p out";
    bench.run("left", &["sh", "-c", script, SECRET, "x y"]);
    bench.run("right", &["sh", "-c", script, SECRET, "x", "y"]);

    let (code, report) = bench.both();
    assert_eq!(code, 1);
    let command = &report["content"]["command"];
    assert_eq!(command["reason"], "command_mismatch");
    assert_eq!(command["base_arguments"], 5);
    assert_eq!(command["other_arguments"], 6);
    assert_eq!(command["differing_positions"], json!([4, 5]));
    assert!(!report.to_string().contains(SECRET));
    // The input digest covers the command, so alone it says nothing of files.
    assert_eq!(report["content"]["inputs"]["status"], "undetermined");
    // Both manifests do.
    let (code, report) = bench.with_manifests();
    assert_eq!(code, 1);
    assert_eq!(report["content"]["inputs"]["status"], "same");

    let (_, shown) = bench.diff(&["left.yaml", "right.yaml", "--show-arguments"]);
    assert_eq!(shown["content"]["command"]["base"][3], SECRET);

    for (arguments, printed) in [(&[][..], false), (&["--show-arguments"], true)] {
        let output = attest()
            .current_dir(bench.root.path())
            .args(["diff", "left.yaml", "right.yaml"])
            .args(arguments)
            .assert()
            .code(1);
        let text = String::from_utf8(output.get_output().stdout.clone()).unwrap();
        assert!(text.contains("positions that differ: [4, 5]"), "{text}");
        assert_eq!(text.contains(SECRET), printed, "{text}");
    }
}

#[test]
fn a_manifest_that_no_compared_receipt_signed_is_refused() {
    let bench = Bench::new();
    bench.build("left");
    bench.write("right/src/a.txt", "edited\n");
    bench.build("right");
    let manifest = std::fs::read_to_string(bench.path("left.manifest")).unwrap();
    bench.write("tampered", &manifest.replace("src/b.txt", "src/c.txt"));
    bench.write("garbage", "not a manifest\n");

    for file in ["tampered", "garbage", "absent"] {
        let (code, report) = bench.diff(&["left.yaml", "right.yaml", "--input-manifest", file]);
        assert_eq!(code, 2, "{file}: {report}");
        assert_eq!(report["verdict"], "error");
    }
}

#[test]
fn verification_is_reported_beside_the_comparison() {
    let bench = Bench::new();
    bench.build("left");
    bench.build("right");
    let trust = bench.path("left/.attest/trust");
    let trusting = ["left.yaml", "right.yaml", "--trust-store"];
    let (code, report) = bench.diff(&[&trusting[..], &[trust.to_str().unwrap()]].concat());
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["base"]["verification"], "trusted");
    assert_eq!(report["other"]["verification"], "not_trusted");

    // An edited receipt still compares, and says it is not to be relied on.
    let receipt = std::fs::read_to_string(bench.path("left.yaml")).unwrap();
    bench.write(
        "right.yaml",
        &receipt.replace("exit_code: 0", "exit_code: 3"),
    );
    let (code, report) = bench.diff(&[&trusting[..], &[trust.to_str().unwrap()]].concat());
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["content"]["exit_code"]["status"], "changed");
    assert_eq!(report["other"]["verification"], "not_trusted");

    let (code, _) = bench.diff(&[&trusting[..], &["no-such-store"]].concat());
    assert_eq!(code, 2);
}

#[test]
fn a_workspace_is_read_and_its_step_is_not_run() {
    let bench = Bench::new();
    bench.build("left");
    let receipt = ["left.yaml", "--workspace", "left"];
    let manifest = ["--input-manifest", "left.manifest"];

    let (code, report) = bench.diff(&receipt);
    assert_eq!(code, 0, "{report}");
    assert_eq!(differing(&report), ["exit_code"]);
    assert_eq!(report["content"]["exit_code"]["status"], "not_compared");
    assert!(report["other"].is_null() && report["provenance"].is_null());

    bench.write("left/src/a.txt", "edited\n");
    // `cp` copied the protection of the inputs: macOS 15 refuses to move such a
    // directory.
    let chmod = std::process::Command::new("chmod")
        .args(["-R", "u+w"])
        .arg(bench.path("left/out"))
        .status();
    assert!(chmod.unwrap().success());
    std::fs::rename(bench.path("left/out"), bench.path("left/moved")).unwrap();
    let (code, report) = bench.diff(&[&receipt[..], &manifest].concat());
    assert_eq!(code, 1);
    let (inputs, outputs) = (&report["content"]["inputs"], &report["content"]["outputs"]);
    assert_eq!(
        inputs["files"],
        json!([{"path": "src/a.txt", "change": "modified"}])
    );
    assert_eq!(outputs["reason"], "output_missing");
    assert_eq!(outputs["files"][0]["change"], "removed");
    assert!(!bench.path("left/out").exists(), "the step ran");

    std::fs::remove_dir_all(bench.path("left/src")).unwrap();
    let (code, report) = bench.diff(&receipt);
    assert_eq!(code, 1);
    assert_eq!(report["content"]["inputs"]["reason"], "input_missing");
    assert!(report["content"]["inputs"]["other_digest"].is_null());
}

#[test]
fn a_manifest_is_kept_before_the_command_runs_or_the_command_does_not() {
    let bench = Bench::new();
    bench.build("left");
    let receipt = std::fs::read_to_string(bench.path("left.yaml")).unwrap();
    let kept = std::fs::read(bench.path("left.manifest")).unwrap();
    assert!(receipt.contains(blake3::hash(&kept).to_hex().as_str()));

    let wrap = ["run", "--wrap", "--name", "build", "--input", "src"];
    let missing = ["--input-manifest", "no/such/directory/manifest"];
    bench
        .attest(
            "right",
            &[&wrap[..], &missing, &["--", "touch", "ran"]].concat(),
        )
        .failure();
    assert!(!bench.path("right/ran").exists());

    bench
        .attest("right", &["run", "--input-manifest", "manifest"])
        .code(2);
}

#[test]
fn what_cannot_be_compared_is_an_error_and_not_a_difference() {
    let bench = Bench::new();
    bench.build("left");
    let receipt = std::fs::read_to_string(bench.path("left.yaml")).unwrap();
    bench.write("garbage.yaml", "receipt: [");
    bench.write(
        "contradictory.yaml",
        &receipt.replace("pipeline_hash: ", "pipeline_hash: 0"),
    );
    for other in ["absent.yaml", "garbage.yaml", "contradictory.yaml"] {
        let (code, report) = bench.diff(&["left.yaml", other]);
        assert_eq!(code, 2, "{other}: {report}");
    }
    assert_eq!(
        bench.diff(&["left.yaml", "--workspace", "absent"]).0,
        2,
        "a workspace that is not there"
    );
    attest()
        .current_dir(bench.root.path())
        .args(["diff", "left.yaml", "left.yaml", "--workspace", "left"])
        .assert()
        .code(2);
}

#[test]
fn a_receipt_of_attest_1_0_2_compares_with_the_detail_it_has() {
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/compat/v1.0.2/wrapped");
    let receipt = fixture.join("receipts/build.yaml");
    let trust = fixture.join("trust");
    let bench = Bench::new();
    let diff = |workspace: &Path| {
        bench.diff(&[
            receipt.to_str().unwrap(),
            "--workspace",
            workspace.to_str().unwrap(),
            "--trust-store",
            trust.to_str().unwrap(),
        ])
    };
    let (code, report) = diff(&fixture.join("workspace"));
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["base"]["verification"], "trusted");

    let edited = bench.path("edited");
    std::fs::create_dir_all(edited.join("src")).unwrap();
    for file in ["toolchain.txt", "message.out", "src/message.txt"] {
        let content = std::fs::read(fixture.join("workspace").join(file)).unwrap();
        std::fs::write(edited.join(file), [&content[..], b"edited\n"].concat()).unwrap();
    }
    let (code, report) = diff(&edited);
    assert_eq!(code, 1);
    assert!(report["content"]["inputs"]["files"].is_null());
    assert_eq!(
        report["content"]["outputs"]["files"],
        json!([{"path": "message.out", "change": "modified"}])
    );
}
