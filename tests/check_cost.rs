//! What `attest check` reads and verifies, counted instead of timed: no
//! threshold here depends on the machine.

#[path = "support/check_evidence.rs"]
mod check_evidence;

use check_evidence::Evidence;

#[test]
fn agreeing_candidates_cost_one_signature_and_one_recomputation() {
    let evidence = Evidence::new(4);
    evidence.publish("build", 0..100);
    let (report, measures) = evidence.check(&["build"]);
    assert!(report.all_proven(), "{report:?}");
    assert_eq!(report.steps[0].candidates, 100);
    assert_eq!(measures.files_scanned, 100);
    assert_eq!(measures.receipts_verified, 1);
    // Four sources and the artifact, each read once.
    assert_eq!(measures.workspace_files_read, 5);
}

#[test]
fn steps_that_share_inputs_read_them_once() {
    let evidence = Evidence::new(4);
    for step in ["build", "test", "lint"] {
        evidence.publish(step, 0..1);
    }
    let (report, measures) = evidence.check(&["build", "test", "lint"]);
    assert!(report.all_proven(), "{report:?}");
    assert_eq!(measures.receipts_verified, 3);
    assert_eq!(measures.workspace_files_read, 5);
}

#[test]
fn outputs_are_not_read_once_the_inputs_settled_it() {
    let evidence = Evidence::new(4);
    evidence.publish("build", 0..10);
    std::fs::write(evidence.workspace().join("src/0.txt"), "changed").unwrap();
    let (report, measures) = evidence.check(&["build"]);
    assert!(!report.all_proven());
    assert_eq!(measures.receipts_verified, 1);
    assert_eq!(measures.workspace_files_read, 4);
}

#[test]
fn a_step_without_evidence_reads_nothing_from_the_workspace() {
    let evidence = Evidence::new(4);
    evidence.publish("build", 0..10);
    let (report, measures) = evidence.check(&["test"]);
    assert!(!report.all_proven());
    assert_eq!(measures.receipts_verified, 0);
    assert_eq!(measures.workspace_files_read, 0);
}

/// Nothing may stand in for a signature check that fails: each candidate
/// that could still prove the step is looked at, and none does.
#[test]
fn refused_candidates_are_all_verified() {
    let evidence = Evidence::new(1);
    evidence.publish("build", 0..10);
    let (report, measures) = evidence.check_allowing(&["build"], &"0".repeat(32));
    assert!(!report.all_proven());
    assert_eq!(measures.receipts_verified, 10);
}

#[test]
fn a_missing_artifact_is_found_missing_without_a_rebuild() {
    let evidence = Evidence::new(1);
    evidence.publish("build", 0..1);
    std::fs::remove_file(evidence.artifact()).unwrap();
    let (report, _) = evidence.check(&["build"]);
    assert_eq!(report.steps[0].reason, attest::check::Reason::OutputMissing);
    assert!(!evidence.artifact().exists());
}
