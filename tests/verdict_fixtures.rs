//! Issue #32: fixtures that say what a correct verdict is.
//!
//! Every file in `tests/fixtures/verdicts/cases/` names its evidence, the
//! trust anchors and retained state it is judged against, the policy, the
//! clock and any required artifacts, and states the status of each check
//! and the overall verdict. This test verifies each case as a recipient
//! would and compares.
//!
//! There is no write path here, on purpose. A change that alters a verdict
//! fails this test; the answer is a versioning decision and a new case,
//! not a rewritten expectation. See `tests/fixtures/verdicts/README.md`.

use attest::utc::UtcTime;
use attest::verify::{verify_receipt_bytes, Policy, Requirement, VerifyOptions};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    /// What the case establishes, for the reader of a failure.
    description: String,
    evidence: Evidence,
    /// The recipient's trust store: accepted keys and their status.
    trust_anchors: String,
    /// What the recipient kept from earlier exchanges: the trust bundles
    /// accepted into that store, relative to it.
    retained_state: Vec<String>,
    policy: Vec<Requirement>,
    /// The instant the verdict is judged at.
    clock: UtcTime,
    options: Options,
    expected: Expected,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    receipt: String,
    /// The workspace recomputation reads, when the case recomputes.
    workspace: Option<String>,
    /// Every file that workspace holds, relative to it.
    artifacts: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Options {
    check_signatures: bool,
    recompute: bool,
    trust_receipt_timestamp: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    verdict: String,
    checks: Vec<ExpectedCheck>,
    trust_material: String,
    unmet: Vec<Requirement>,
}

#[derive(Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ExpectedCheck {
    name: String,
    status: String,
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/verdicts")
}

/// Regular files under `dir`, relative to it.
fn files_under(dir: &Path) -> BTreeSet<String> {
    fn walk(base: &Path, dir: &Path, found: &mut BTreeSet<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.is_dir() {
                walk(base, &path, found);
            } else {
                let relative = path.strip_prefix(base).expect("under base");
                found.insert(relative.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    let mut found = BTreeSet::new();
    walk(dir, dir, &mut found);
    found
}

fn copy_tree(from: &Path, to: &Path) {
    for relative in files_under(from) {
        let target = to.join(&relative);
        std::fs::create_dir_all(target.parent().expect("has a parent")).unwrap();
        std::fs::copy(from.join(&relative), target).unwrap();
    }
}

/// Verify one case and describe every way it departs from what it states.
fn departures(name: &str, case: &Case) -> Vec<String> {
    let root = root();
    let mut departures = Vec::new();
    let mut note = |what: String| departures.push(format!("{name}: {what}"));

    // What a case declares must be what is there: a case that lists one
    // bundle while the store holds two would be judged against state it
    // does not name.
    let store = root.join(&case.trust_anchors);
    let retained: BTreeSet<String> = case.retained_state.iter().cloned().collect();
    let on_disk: BTreeSet<String> = files_under(&store.join("bundles"))
        .into_iter()
        .map(|f| format!("bundles/{f}"))
        .collect();
    if retained != on_disk {
        note(format!(
            "retained_state lists {retained:?} but the store holds {on_disk:?}"
        ));
    }

    // Recomputation runs in a copy: the committed workspace is evidence,
    // and nothing a verifier does may touch it.
    let scratch = tempfile::tempdir().unwrap();
    match &case.evidence.workspace {
        Some(workspace) => {
            let workspace = root.join(workspace);
            let declared: BTreeSet<String> = case.evidence.artifacts.iter().cloned().collect();
            let present = files_under(&workspace);
            if declared != present {
                note(format!(
                    "artifacts lists {declared:?} but the workspace holds {present:?}"
                ));
            }
            copy_tree(&workspace, scratch.path());
        }
        None if !case.evidence.artifacts.is_empty() => {
            note("artifacts listed without a workspace to hold them".to_string());
        }
        None => {}
    }

    let receipt = std::fs::read(root.join(&case.evidence.receipt)).unwrap();
    let opts = VerifyOptions {
        check_signatures: case.options.check_signatures,
        recompute: case.options.recompute,
        workspace: scratch.path().to_path_buf(),
        trust_store: Some(store),
        trust_receipt_timestamp: case.options.trust_receipt_timestamp,
        now: Some(case.clock),
        policy: Policy {
            required: case.policy.clone(),
        },
    };
    let verdict = match verify_receipt_bytes(&receipt, &case.evidence.receipt, &opts) {
        Ok(verdict) => verdict,
        Err(err) => {
            note(format!("verification did not reach a verdict: {err:#}"));
            return departures;
        }
    };

    if verdict.verdict != case.expected.verdict {
        note(format!(
            "verdict is {}, expected {}",
            verdict.verdict, case.expected.verdict
        ));
    }
    let checks: Vec<ExpectedCheck> = verdict
        .checks
        .iter()
        .map(|c| ExpectedCheck {
            name: c.name.clone(),
            status: serde_json::to_value(c.status)
                .unwrap()
                .as_str()
                .expect("a status is a string")
                .to_string(),
        })
        .collect();
    if checks != case.expected.checks {
        let details: Vec<String> = verdict
            .checks
            .iter()
            .map(|c| format!("{} {:?}: {}", c.name, c.status, c.detail))
            .collect();
        note(format!(
            "checks are {details:#?}, expected {:?}",
            case.expected.checks
        ));
    }
    let state = verdict
        .trust_material
        .as_ref()
        .map(|m| m.state.as_str())
        .unwrap_or("absent");
    if state != case.expected.trust_material {
        note(format!(
            "trust material is {state}, expected {}",
            case.expected.trust_material
        ));
    }
    let unmet: Vec<Requirement> = verdict
        .policy
        .as_ref()
        .map(|p| p.unmet.iter().map(|u| u.requirement).collect())
        .unwrap_or_default();
    if unmet != case.expected.unmet {
        note(format!(
            "unmet requirements are {unmet:?}, expected {:?}",
            case.expected.unmet
        ));
    }
    departures
}

fn cases() -> Vec<(String, Case)> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(root().join("cases"))
        .expect("tests/fixtures/verdicts/cases exists")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let name = path.file_stem().unwrap().to_string_lossy().to_string();
            let case = serde_json::from_str(&std::fs::read_to_string(&path).unwrap())
                .unwrap_or_else(|err| panic!("{} is not a case: {err}", path.display()));
            (name, case)
        })
        .collect()
}

#[test]
fn every_recorded_case_still_gets_the_verdict_it_states() {
    let cases = cases();
    assert!(!cases.is_empty(), "no case found");
    let departures: Vec<String> = cases
        .iter()
        .flat_map(|(name, case)| departures(name, case))
        .collect();
    assert!(
        departures.is_empty(),
        "a recorded verdict changed. If the change is intended, it is a versioning \
         decision: add a case, do not edit one.\n{}",
        departures.join("\n")
    );
}

/// A case that does not account for each check, or that says nothing a
/// reader can act on, is not a statement of a correct verdict.
#[test]
fn every_case_states_each_check_and_what_it_establishes() {
    for (name, case) in cases() {
        assert!(
            !case.description.trim().is_empty(),
            "{name}: no description"
        );
        let names: Vec<&str> = case
            .expected
            .checks
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "schema",
                "consistency",
                "signature",
                "timestamp",
                "recompute"
            ],
            "{name}: a receipt verdict has exactly these checks, in this order"
        );
        for check in &case.expected.checks {
            assert!(
                ["pass", "fail", "skipped"].contains(&check.status.as_str()),
                "{name}: unknown status {}",
                check.status
            );
        }
        assert!(
            ["pass", "fail"].contains(&case.expected.verdict.as_str()),
            "{name}: unknown verdict {}",
            case.expected.verdict
        );
    }
}
