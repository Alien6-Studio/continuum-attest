//! Many signed receipts for a few steps, made from one real execution each.
//! Shared by `tests/check_cost.rs` and the `check_evidence` benchmark.

use std::ops::Range;
use std::path::PathBuf;

use attest::check::{check, CheckOptions, Measures, Report, Requirements, StepRequirement};
use attest::keys::KeyStore;
use attest::storage::{receipt_signing_bytes, Receipt};
use attest::wrap::{run_wrap, WrapOptions};
use attest::AttestKeypair;

const ARTIFACT: &str = "app.out";

pub struct Evidence {
    root: tempfile::TempDir,
    key: String,
    keypair: AttestKeypair,
}

impl Evidence {
    /// A workspace of `files` sources. `build` copies one to its artifact;
    /// any other step declares no output.
    pub fn new(files: usize) -> Self {
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::create_dir(root.path().join("receipts")).unwrap();
        for index in 0..files {
            let content = format!("source {index}\n").repeat(1024);
            std::fs::write(workspace.join(format!("src/{index}.txt")), content).unwrap();
        }
        let store = KeyStore::new(&workspace);
        let key = store.generate("producer").unwrap();
        let signing_key = store.select_signing_key(Some(&key)).unwrap().unwrap();
        Evidence {
            root,
            key,
            keypair: AttestKeypair::from_signing_key(signing_key),
        }
    }

    pub fn workspace(&self) -> PathBuf {
        self.root.path().join("workspace")
    }

    pub fn artifact(&self) -> PathBuf {
        self.workspace().join(ARTIFACT)
    }

    fn requirement(&self, step: &str) -> StepRequirement {
        let (command, outputs): (&[&str], &[&str]) = match step {
            "build" => (&["cp", "src/0.txt", ARTIFACT], &[ARTIFACT]),
            _ => (&["test", "-f", "src/0.txt"], &[]),
        };
        let owned = |parts: &[&str]| parts.iter().map(|part| part.to_string()).collect();
        StepRequirement {
            name: step.to_string(),
            command: owned(command),
            inputs: owned(&["src"]),
            outputs: owned(outputs),
            allowed_keys: vec![self.key.clone()],
        }
    }

    /// Run the step once, then write one distinct, validly signed receipt of
    /// that execution per number in `variants`.
    pub fn publish(&self, step: &str, variants: Range<u64>) {
        let required = self.requirement(step);
        let paths = |declared: &[String]| declared.iter().map(PathBuf::from).collect();
        let options = WrapOptions {
            name: step.to_string(),
            inputs: paths(&required.inputs),
            outputs: paths(&required.outputs),
            sign: false,
            key: None,
            tsa: None,
            workspace: self.workspace(),
        };
        assert_eq!(run_wrap(&required.command, &options).unwrap(), 0);
        let written = self.workspace().join(".attest/receipts");
        let path = std::fs::read_dir(&written)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.extension().is_some_and(|e| e == "yaml"))
            .unwrap();
        let mut receipt: Receipt = serde_yaml::from_slice(&std::fs::read(path).unwrap()).unwrap();
        std::fs::remove_dir_all(written).unwrap();
        for variant in variants {
            receipt.total_duration_secs = variant;
            let bytes = receipt_signing_bytes(&receipt).unwrap();
            receipt.signature = Some(self.keypair.sign(bytes.as_bytes()));
            receipt.signer_public_key = Some(self.keypair.public_key_hex());
            let file = format!("receipts/{step}-{variant}.yaml");
            let content = serde_yaml::to_string(&receipt).unwrap();
            std::fs::write(self.root.path().join(file), content).unwrap();
        }
    }

    pub fn check(&self, steps: &[&str]) -> (Report, Measures) {
        self.check_allowing(steps, &self.key)
    }

    /// Check the steps, allowing one key only.
    pub fn check_allowing(&self, steps: &[&str], key: &str) -> (Report, Measures) {
        let mut required: Vec<_> = steps.iter().map(|step| self.requirement(step)).collect();
        for step in &mut required {
            step.allowed_keys = vec![key.to_string()];
        }
        let requirements = Requirements {
            schema_version: 1,
            steps: required,
        };
        let options = CheckOptions {
            workspace: self.workspace(),
            receipts: self.root.path().join("receipts"),
            trust_store: self.workspace().join(".attest/trust"),
            now: None,
        };
        check(&requirements, &options).unwrap()
    }
}
