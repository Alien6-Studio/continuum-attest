//! The security properties attest claims, written as the attacks that would
//! break them.
//!
//! Every defect this file guards against was real. Each was found after the
//! suite was green, because a passing test suite only covers the failures
//! somebody thought of. So the rule for this file is narrow and strict:
//!
//!   a test belongs here only if it *performs the forgery* and asserts it
//!   fails. Not "the happy path still works" -- an attacker's move, refused.
//!
//! Two consequences. Deleting a check here must break a test, which
//! `tools/mutation-gate.sh` proves by breaking each protection in turn and
//! requiring the matching test to fail. And a test that cannot be made to
//! fail by any mutation is not protecting anything, and should be deleted
//! rather than counted.
//!
//! Naming: `forging_<what>_is_refused`, so a reader scanning the list reads
//! a catalogue of attacks rather than a catalogue of functions.

use attest::utc::{Duration as UtcDuration, UtcTime};
use std::path::PathBuf;

use predicates::prelude::*;

use attest::hashing::{hash_outputs, output_manifest};

/// A custom TSA URL must not make a signed-token protocol use unauthenticated
/// transport. The refusing call must reach the production request path, and
/// the plaintext listener must never receive a connection or a message imprint.
#[test]
fn forging_a_timestamp_authority_through_plaintext_transport_is_refused() {
    assert_plaintext_timestamp_authority_is_refused();
}

/// CLI signing runs inside Tokio. A transport refusal must remain a normal
/// error there, rather than reqwest panicking while dropping its runtime.
#[tokio::test(flavor = "current_thread")]
async fn a_timestamp_transport_refusal_inside_tokio_returns_an_error() {
    assert_plaintext_timestamp_authority_is_refused();
}

fn assert_plaintext_timestamp_authority_is_refused() {
    use attest::crypto::timestamp::{request_token, TimestampError};
    use std::net::TcpListener;
    use std::time::Duration;

    let impersonator = TcpListener::bind("127.0.0.1:0").unwrap();
    impersonator.set_nonblocking(true).unwrap();
    let url = format!(
        "http://127.0.0.1:{}",
        impersonator.local_addr().unwrap().port()
    );
    let error = request_token(&url, &[0x5a; 32], Duration::from_millis(250))
        .expect_err("an HTTP timestamp endpoint must be refused before a request is sent");
    match error {
        TimestampError::Transport { source, .. } => assert!(
            source.is_builder(),
            "the URL must be refused before transport, not fail later: {source}"
        ),
        other => panic!("expected an HTTPS-only transport refusal, got {other}"),
    }
    assert!(
        matches!(impersonator.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "a plaintext endpoint received a connection before the scheme was rejected"
    );
}

fn sha384_timestamp_fixture() -> (Vec<u8>, [u8; 32], Vec<u8>) {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/timestamp");
    let token = std::fs::read(root.join("sectigo-token.der")).unwrap();
    let imprint = std::fs::read_to_string(root.join("sectigo-fixture-imprint.txt")).unwrap();
    let imprint = hex::decode(imprint.trim()).unwrap().try_into().unwrap();
    let issuer = std::fs::read(root.join("sectigo-tsa-ca.der")).unwrap();
    (token, imprint, issuer)
}

/// A valid RSA signature must not make an unknown or inconsistent algorithm
/// declaration acceptable. CMS keeps these identifiers outside signedAttrs.
#[test]
fn forging_a_timestamp_cms_signature_algorithm_is_refused() {
    use attest::crypto::timestamp::{verify_token, TimestampError};
    let (token, imprint, issuer) = sha384_timestamp_fixture();
    let pinned = [issuer];
    verify_token(&token, &imprint, &pinned).expect("the original SHA-384 token verifies");
    let rsa_encryption = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    ];
    let position = token
        .windows(rsa_encryption.len())
        .rposition(|w| w == rsa_encryption)
        .unwrap();
    let mut unknown = token.clone();
    unknown[position + rsa_encryption.len() - 1] = 0x7f;
    assert!(matches!(
        verify_token(&unknown, &imprint, &pinned),
        Err(TimestampError::Unsupported("RSA signature algorithm"))
    ));
    let mut mismatched = token;
    // Relabel rsaEncryption as sha256WithRSAEncryption, keeping the genuine
    // SHA-384 signature intact. Verification must not guess past the label.
    mismatched[position + rsa_encryption.len() - 1] = 0x0b;
    assert!(matches!(
        verify_token(&mismatched, &imprint, &pinned),
        Err(TimestampError::Malformed(
            "CMS signature and digest algorithms differ"
        ))
    ));
}

#[test]
fn forging_a_timestamp_cms_digest_declaration_is_refused() {
    use attest::crypto::timestamp::{verify_token, TimestampError};
    let (mut token, imprint, issuer) = sha384_timestamp_fixture();
    let sha384 = [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
    ];
    let position = token
        .windows(sha384.len())
        .position(|w| w == sha384)
        .unwrap();
    // The first digest OID is SignedData.digestAlgorithms. The SignerInfo
    // still selects SHA-384 and the original signature is still valid.
    token[position + sha384.len() - 1] = 0x01;
    assert!(matches!(
        verify_token(&token, &imprint, &[issuer]),
        Err(TimestampError::Malformed(
            "CMS digest algorithm is not declared"
        ))
    ));
}

// ---------------------------------------------------------------------------
// Manifest encoding: distinct trees must have distinct hashes.
// ---------------------------------------------------------------------------

/// A manifest is line-delimited and paths are written into it verbatim, so a
/// filename carrying a newline used to close its own entry and open a forged
/// one. A tree of one file and a tree of two files hashed identically, which
/// forges provenance without touching BLAKE3.
#[test]
fn forging_a_manifest_entry_through_a_newline_in_a_filename_is_refused() {
    let content_a = b"content of a";
    let content_b = b"content of b";
    let hash_b = blake3::hash(content_b).to_hex().to_string();

    let tree = tempfile::tempdir().unwrap();
    let forged = format!("a\nf:{hash_b} b");
    std::fs::write(tree.path().join(&forged), content_a).unwrap();

    let result = output_manifest(tree.path(), "s", &[PathBuf::from(&forged)]);
    let err = result.expect_err("a newline in a path must not be hashable");
    let message = err.to_string();
    assert!(
        message.contains("control character"),
        "the refusal should name the cause, got: {message}"
    );
}

/// The same property stated positively, so a future "escape it instead"
/// rewrite is still held to injectivity rather than only to rejection.
#[test]
fn forging_a_collision_between_two_different_trees_is_refused() {
    let content_a = b"content of a";
    let content_b = b"content of b";
    let hash_b = blake3::hash(content_b).to_hex().to_string();

    let one = tempfile::tempdir().unwrap();
    let forged = format!("a\nf:{hash_b} b");
    std::fs::write(one.path().join(&forged), content_a).unwrap();

    let two = tempfile::tempdir().unwrap();
    std::fs::write(two.path().join("a"), content_a).unwrap();
    std::fs::write(two.path().join("b"), content_b).unwrap();

    let forged_hash = hash_outputs(one.path(), "s", &[PathBuf::from(&forged)]);
    let honest_hash = hash_outputs(two.path(), "s", &[PathBuf::from("a"), PathBuf::from("b")]);

    match (forged_hash, honest_hash) {
        // Refusing the input is one way to be injective.
        (Err(_), Ok(_)) => {}
        // Encoding it unambiguously is the other.
        (Ok(forged), Ok(honest)) => assert_ne!(
            forged, honest,
            "a one-file tree and a two-file tree must never share an output hash"
        ),
        (forged, honest) => panic!("unexpected outcome: {forged:?} / {honest:?}"),
    }
}

/// Every control character, not only the newline that happened to be found.
#[test]
fn forging_a_path_with_any_control_character_is_refused() {
    for (name, ch) in [("newline", '\n'), ("carriage return", '\r'), ("tab", '\t')] {
        let tree = tempfile::tempdir().unwrap();
        let path = format!("a{ch}b");
        if std::fs::write(tree.path().join(&path), b"x").is_err() {
            continue; // some filesystems refuse the name outright, which is fine
        }
        assert!(
            output_manifest(tree.path(), "s", &[PathBuf::from(&path)]).is_err(),
            "a path containing a {name} must not be hashable"
        );
    }
}

/// Ordinary paths must keep hashing exactly as before: this fix rejects
/// input, it does not change the encoding, so receipts written by earlier
/// versions stay verifiable.
#[test]
fn an_ordinary_tree_still_hashes_to_its_documented_manifest() {
    let tree = tempfile::tempdir().unwrap();
    std::fs::write(tree.path().join("a"), b"content of a").unwrap();
    std::fs::create_dir(tree.path().join("sub")).unwrap();
    std::fs::write(tree.path().join("sub/b c"), b"content of b").unwrap();

    let manifest = output_manifest(
        tree.path(),
        "s",
        &[PathBuf::from("a"), PathBuf::from("sub")],
    )
    .expect("an ordinary tree hashes");

    // A space in a filename stays legal: the fixed-width `f:<hex> ` prefix
    // leaves no ambiguity about where the path begins.
    assert!(manifest.contains(" sub/b c\n"), "{manifest}");
    assert_eq!(manifest.lines().count(), 3, "header plus two files");
}

// ---------------------------------------------------------------------------
// Execution: the receipt must describe the build that happened.
// ---------------------------------------------------------------------------

fn attest() -> assert_cmd::Command {
    assert_cmd::Command::cargo_bin("attest").expect("binary builds")
}

fn workspace(pipeline: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    attest()
        .current_dir(dir.path())
        .arg("init")
        .assert()
        .success();
    // init writes its own starter pipeline; replace it with the case at hand.
    std::fs::write(dir.path().join("attest.yaml"), pipeline).unwrap();
    dir
}

/// A step that reads a file, produces its output, then rewrites that file
/// used to have the *rewritten* bytes recorded as its input hash. The
/// artifact came from "before", the receipt attested "after", and
/// verification passed on a pair that never existed together.
///
/// The inputs are now held unwritable while the step runs, so a plain
/// write fails at the write. This step puts the write bit back first, as
/// any process running as the same user can: what the permission bits
/// cannot prevent, the re-hash after the step has to catch.
#[test]
fn forging_provenance_by_mutating_an_input_mid_step_is_refused() {
    let dir = workspace(
        "version: \"0.1\"\n\
         name: mutation\n\
         steps:\n  \
           build:\n    \
             run: \"cp in.txt out.txt && chmod u+w in.txt && echo after > in.txt\"\n    \
             inputs: [\"in.txt\"]\n    \
             outputs: [\"out.txt\"]\n",
    );
    std::fs::write(dir.path().join("in.txt"), "before\n").unwrap();

    let output = attest()
        .current_dir(dir.path())
        .arg("run")
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(
        !output.status.success(),
        "a step that rewrote its own declared input must not produce a receipt:\n{combined}"
    );
    assert!(
        combined.contains("modified its own declared inputs"),
        "the refusal should name the cause, got:\n{combined}"
    );
}

/// A cache entry is a record of a past run, not evidence that its outputs
/// still exist. Deleting the artifact and running again used to replay the
/// entry: exit zero, a fresh signed receipt, and no file on disk.
#[test]
fn forging_an_attestation_of_a_deleted_artifact_through_the_cache_is_refused() {
    let dir = workspace(
        "version: \"0.1\"\n\
         name: cached\n\
         steps:\n  \
           build:\n    \
             run: \"echo artifact > out.txt\"\n    \
             inputs: [\"in.txt\"]\n    \
             outputs: [\"out.txt\"]\n",
    );
    std::fs::write(dir.path().join("in.txt"), "source\n").unwrap();

    attest()
        .current_dir(dir.path())
        .arg("run")
        .assert()
        .success();
    assert!(dir.path().join("out.txt").exists(), "first run produces it");

    // The artifact disappears; the inputs do not change, so the cache key
    // still matches.
    std::fs::remove_file(dir.path().join("out.txt")).unwrap();

    let output = attest()
        .current_dir(dir.path())
        .arg("run")
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    // Either the run rebuilds the artifact, or it refuses. What it must
    // never do is succeed while attesting something that is not there.
    if output.status.success() {
        assert!(
            dir.path().join("out.txt").exists(),
            "a successful run must not attest an artifact that does not exist:\n{combined}"
        );
    }
}

// ---------------------------------------------------------------------------
// Encoding: what is hashed must determine what ran.
// ---------------------------------------------------------------------------

/// Wrap mode joined the argument vector with spaces before hashing it, so
/// `-- echo "a b"` and `-- echo a b` produced the same command hash and the
/// same input hash while running two different commands. A receipt that
/// cannot tell them apart attests neither.
#[test]
fn forging_a_matching_command_hash_by_shifting_argument_boundaries_is_refused() {
    let one = tempfile::tempdir().unwrap();
    let two = tempfile::tempdir().unwrap();

    let receipt_of = |dir: &std::path::Path, args: &[&str]| -> String {
        attest().current_dir(dir).arg("init").assert().success();
        let mut cmd = attest();
        cmd.current_dir(dir)
            .args(["run", "--wrap", "--name", "w", "--"]);
        cmd.args(args).assert().success();
        let dir = dir.join(".attest/receipts");
        let entry = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .find(|e| e.path().extension().is_some_and(|x| x == "yaml"))
            .expect("a receipt was written");
        std::fs::read_to_string(entry.path()).unwrap()
    };

    let a = receipt_of(one.path(), &["echo", "a b"]);
    let b = receipt_of(two.path(), &["echo", "a", "b"]);

    let field = |yaml: &str, key: &str| -> String {
        yaml.lines()
            .find(|l| l.trim_start().starts_with(key))
            .unwrap_or_else(|| panic!("no {key} in:\n{yaml}"))
            .trim()
            .to_string()
    };

    assert_ne!(
        field(&a, "pipeline_hash:"),
        field(&b, "pipeline_hash:"),
        "two different argument vectors must not share a command hash"
    );
    assert_ne!(
        field(&a, "input_hash:"),
        field(&b, "input_hash:"),
        "two different argument vectors must not share an input hash"
    );
}

// ---------------------------------------------------------------------------
// Causal ledger: an event's identity must follow from its contents.
// ---------------------------------------------------------------------------

/// The causal parents are the graph. They used to sit outside the event id
/// and outside the chain root, so rewriting who caused what changed neither,
/// and an archive of edited events verified cleanly.
#[test]
fn forging_the_causal_graph_by_rewriting_parents_is_refused() {
    use attest::storage::causal_ledger::{CausalEvent, CausalLedger};

    let event = CausalEvent {
        event_id: String::new(),
        step_name: "build".to_string(),
        causal_parents: vec!["parent-a".to_string()],
        input_hash: "1".repeat(64),
        output_hash: "2".repeat(64),
        timestamp: UtcTime::now(),
        exit_code: 0,
        pipeline_hash: "3".repeat(64),
        environment_hash: "4".repeat(64),
        signer_public_key: None,
        signature: None,
        metadata: Default::default(),
    };
    let honest = CausalEvent {
        event_id: CausalLedger::event_id_of(&event),
        ..event.clone()
    };
    assert!(CausalLedger::event_id_is_authentic(&honest));

    // Rewrite the graph, keep the id.
    let mut rewritten = honest.clone();
    rewritten.causal_parents = vec!["parent-b".to_string()];
    assert!(
        !CausalLedger::event_id_is_authentic(&rewritten),
        "changing an event's parents must invalidate its id"
    );
    assert_ne!(
        CausalLedger::chain_hash(&[honest.clone()]),
        CausalLedger::chain_hash(&[rewritten]),
        "changing an event's parents must change the chain root"
    );
}

/// Every other recorded fact, for the same reason.
#[test]
fn forging_a_recorded_fact_inside_a_causal_event_is_refused() {
    use attest::storage::causal_ledger::{CausalEvent, CausalLedger};

    let base = CausalEvent {
        event_id: String::new(),
        step_name: "build".to_string(),
        causal_parents: Vec::new(),
        input_hash: "1".repeat(64),
        output_hash: "2".repeat(64),
        timestamp: UtcTime::now(),
        exit_code: 0,
        pipeline_hash: "3".repeat(64),
        environment_hash: "4".repeat(64),
        signer_public_key: None,
        signature: None,
        metadata: Default::default(),
    };
    let honest = CausalEvent {
        event_id: CausalLedger::event_id_of(&base),
        ..base
    };

    let mutations: Vec<(&str, Box<dyn Fn(&mut CausalEvent)>)> = vec![
        (
            "a failing step reported as successful",
            Box::new(|e: &mut CausalEvent| e.exit_code = 0_i32.wrapping_add(1)),
        ),
        (
            "the inputs it claims to have read",
            Box::new(|e: &mut CausalEvent| e.input_hash = "9".repeat(64)),
        ),
        (
            "the outputs it claims to have produced",
            Box::new(|e: &mut CausalEvent| e.output_hash = "9".repeat(64)),
        ),
        (
            "which step it was",
            Box::new(|e: &mut CausalEvent| e.step_name = "other".to_string()),
        ),
        (
            "the pipeline it belonged to",
            Box::new(|e: &mut CausalEvent| e.pipeline_hash = "9".repeat(64)),
        ),
        (
            "the environment it ran in",
            Box::new(|e: &mut CausalEvent| e.environment_hash = "9".repeat(64)),
        ),
    ];

    for (what, mutate) in mutations {
        let mut forged = honest.clone();
        mutate(&mut forged);
        assert!(
            !CausalLedger::event_id_is_authentic(&forged),
            "forging {what} must invalidate the event id"
        );
        assert_ne!(
            CausalLedger::chain_hash(&[honest.clone()]),
            CausalLedger::chain_hash(&[forged]),
            "forging {what} must change the chain root"
        );
    }
}

// ---------------------------------------------------------------------------
// Verification: `--recompute` must mean what the README says it means.
// ---------------------------------------------------------------------------

/// Run a pipeline in `dir` and return the receipt it wrote.
fn run_and_receipt(dir: &std::path::Path) -> std::path::PathBuf {
    attest().current_dir(dir).arg("run").assert().success();
    let receipts = dir.join(".attest/receipts");
    std::fs::read_dir(&receipts)
        .expect("receipts directory")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "yaml"))
        .expect("a receipt was written")
}

fn recompute(dir: &std::path::Path, receipt: &std::path::Path) -> std::process::Output {
    attest()
        .current_dir(dir)
        .args([
            "verify",
            receipt.to_str().unwrap(),
            "--check-signatures",
            "false",
            "--recompute",
        ])
        .output()
        .expect("verify runs")
}

const ONE_STEP: &str = "version: \"0.1\"\n\
     name: recompute\n\
     steps:\n  \
       build:\n    \
         run: \"echo artifact > out.txt\"\n    \
         inputs: [\"in.txt\"]\n    \
         outputs: [\"out.txt\"]\n";

/// A receipt that simply omits a step used to pass: verification walked the
/// steps the receipt named and never asked whether the workspace pipeline
/// declared others. Stripping the step you would rather not account for left
/// every remaining hash correct, the pipeline untouched, and the receipt
/// attesting a smaller build than the one that is defined.
#[test]
fn forging_a_smaller_build_by_stripping_a_step_from_the_receipt_is_refused() {
    let two_steps = "version: \"0.1\"\n\
         name: recompute\n\
         steps:\n  \
           build:\n    \
             run: \"echo artifact > out.txt\"\n    \
             inputs: [\"in.txt\"]\n    \
             outputs: [\"out.txt\"]\n  \
           audit:\n    \
             run: \"echo audited > audit.txt\"\n    \
             inputs: [\"in.txt\"]\n    \
             outputs: [\"audit.txt\"]\n";
    let dir = workspace(two_steps);
    std::fs::write(dir.path().join("in.txt"), "source\n").unwrap();
    let receipt = run_and_receipt(dir.path());
    let baseline = recompute(dir.path(), &receipt);
    assert!(
        baseline.status.success(),
        "honest first:\n{}{}",
        String::from_utf8_lossy(&baseline.stdout),
        String::from_utf8_lossy(&baseline.stderr)
    );

    // Drop one step from the receipt. The pipeline file is untouched, so the
    // pipeline hash still matches and only the missing-step check can catch
    // this.
    let text = std::fs::read_to_string(&receipt).unwrap();
    let mut doc: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
    let steps = doc["steps"].as_sequence().unwrap().clone();
    assert_eq!(
        steps.len(),
        2,
        "the fixture must have two steps to strip one"
    );
    let kept: Vec<_> = steps
        .into_iter()
        .filter(|s| s["name"].as_str() != Some("audit"))
        .collect();
    doc["steps"] = serde_yaml::Value::Sequence(kept);
    std::fs::write(&receipt, serde_yaml::to_string(&doc).unwrap()).unwrap();

    let out = recompute(dir.path(), &receipt);
    let combined = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        !out.status.success(),
        "a receipt that omits a declared step must not pass --recompute:\n{combined}"
    );
    assert!(
        combined.contains("absent from the receipt"),
        "the failure should name the missing step, got:\n{combined}"
    );
}

/// Replacing the artifact left the receipt accepted, because only inputs
/// were recomputed. Inputs say the build started from the right source;
/// outputs are what someone actually ships.
#[test]
fn forging_an_artifact_after_the_build_is_refused() {
    let dir = workspace(ONE_STEP);
    std::fs::write(dir.path().join("in.txt"), "source\n").unwrap();
    let receipt = run_and_receipt(dir.path());
    assert!(
        recompute(dir.path(), &receipt).status.success(),
        "honest first"
    );

    std::fs::write(dir.path().join("out.txt"), "substituted\n").unwrap();

    let out = recompute(dir.path(), &receipt);
    let combined = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        !out.status.success(),
        "a replaced artifact must fail --recompute:\n{combined}"
    );
    assert!(
        combined.contains("output hash mismatch"),
        "the failure should name the artifact, got:\n{combined}"
    );
}

/// The environment a pipeline declares is part of what produced the result,
/// and it lives in the pipeline hash rather than in any step's input hash.
#[test]
fn forging_a_different_environment_is_refused() {
    let dir = workspace(ONE_STEP);
    std::fs::write(dir.path().join("in.txt"), "source\n").unwrap();
    let receipt = run_and_receipt(dir.path());
    assert!(
        recompute(dir.path(), &receipt).status.success(),
        "honest first"
    );

    std::fs::write(
        dir.path().join("attest.yaml"),
        format!("env:\n  BUILD_FLAVOUR: \"changed\"\n{ONE_STEP}"),
    )
    .unwrap();

    let out = recompute(dir.path(), &receipt);
    let combined = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        !out.status.success(),
        "changing the declared environment must fail --recompute:\n{combined}"
    );
    assert!(
        combined.contains("pipeline hash mismatch"),
        "the failure should name the pipeline, got:\n{combined}"
    );
}

/// An archive is meant to be checkable offline by someone who trusts none of
/// the machines involved. Its causal events were never checked against the
/// ids naming them, so editing an event inside the archive -- while leaving
/// its filename and recorded id untouched -- produced an archive that
/// verified cleanly while describing a different history.
#[test]
fn forging_a_causal_event_inside_an_archive_is_refused() {
    use attest::archive::{read_archive, write_archive};

    let dir = workspace(ONE_STEP);
    std::fs::write(dir.path().join("in.txt"), "source\n").unwrap();
    let receipt = run_and_receipt(dir.path());

    let archive = dir.path().join("evidence.attest.tar.zst");
    attest()
        .current_dir(dir.path())
        .args([
            "causal",
            "export",
            "--receipt",
            receipt.to_str().unwrap(),
            "--output",
            archive.to_str().unwrap(),
        ])
        .assert()
        .success();

    let verify_archive = |path: &std::path::Path| {
        attest()
            .current_dir(dir.path())
            .args([
                "verify",
                "--archive",
                path.to_str().unwrap(),
                "--check-signatures",
                "false",
            ])
            .output()
            .expect("verify runs")
    };
    assert!(
        verify_archive(&archive).status.success(),
        "the honest archive verifies first"
    );

    // Rewrite one event's history, leaving its id and filename alone.
    let mut entries = read_archive(&archive).expect("archive reads");
    let mut rewrote = false;
    for entry in entries.iter_mut() {
        if !entry.path.starts_with("events/") {
            continue;
        }
        let mut event: serde_json::Value = serde_json::from_slice(&entry.bytes).unwrap();
        event["causal_parents"] = serde_json::json!(["fabricated-parent"]);
        entry.bytes = serde_json::to_vec_pretty(&event).unwrap();
        rewrote = true;
    }
    assert!(
        rewrote,
        "the archive must contain at least one event to forge"
    );

    let forged = dir.path().join("forged.attest.tar.zst");
    write_archive(entries, &forged).expect("forged archive writes");

    let out = verify_archive(&forged);
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success(),
        "an archive whose events were rewritten must not verify:\n{combined}"
    );
}

/// `pipeline_hash` is blake3 of the pipeline's serialization, and the steps
/// used to live in a HashMap -- whose iteration order Rust randomizes per
/// process. The hash was therefore not a function of the pipeline: two
/// identical runs of a two-step pipeline produced different hashes, and a
/// verifier comparing them rejected honest receipts at random.
///
/// Run in separate processes deliberately: within one process the random
/// seed is fixed, so the bug is invisible to a single-process test.
#[test]
fn a_pipeline_hash_is_the_same_in_every_process() {
    let pipeline = "version: \"0.1\"\n\
         name: canonical\n\
         env:\n  \
           B_SECOND: \"2\"\n  \
           A_FIRST: \"1\"\n\
         steps:\n  \
           zulu:\n    \
             run: \"echo z\"\n    \
             inputs: []\n    \
             outputs: []\n  \
           alpha:\n    \
             run: \"echo a\"\n    \
             inputs: []\n    \
             outputs: []\n";

    let hash_of_a_fresh_run = || {
        let dir = workspace(pipeline);
        let receipt = run_and_receipt(dir.path());
        let text = std::fs::read_to_string(&receipt).unwrap();
        text.lines()
            .find(|l| l.starts_with("pipeline_hash:"))
            .expect("receipt records a pipeline hash")
            .to_string()
    };

    // Each `attest run` is its own process, so each gets its own hash seed.
    let first = hash_of_a_fresh_run();
    let second = hash_of_a_fresh_run();
    let third = hash_of_a_fresh_run();

    assert_eq!(
        first, second,
        "the same pipeline must hash the same way twice"
    );
    assert_eq!(second, third, "and a third time");
}

/// SECURITY.md claims the causal root is anchored: the signature covers it,
/// and a timestamp token covers the signature. That claim rests entirely on
/// `causal_chain_hash` being inside the signed bytes. Moving it out -- or
/// adding it to the list of fields cleared before signing -- would make the
/// document false without breaking anything else, so the claim is pinned
/// here rather than left to a reader's memory.
#[test]
fn the_signature_covers_the_causal_root_and_the_events() {
    use attest::storage::{receipt_signing_bytes, Receipt, StepResult};

    let base = Receipt {
        schema_version: Some(3),
        pipeline_hash: "0".repeat(64),
        steps: vec![StepResult {
            name: "build".to_string(),
            input_hash: "1".repeat(64),
            output_hash: "2".repeat(64),
            duration_secs: 1,
            exit_code: 0,
            cache_hit: false,
            stdout: String::new(),
            stderr: String::new(),
            capsule_hash: None,
        }],
        timestamp: UtcTime::now(),
        total_duration_secs: 1,
        signature: None,
        signer_public_key: None,
        attest_version: "0.1.0".to_string(),
        causal_events: vec!["event-a".to_string()],
        causal_chain_hash: Some("3".repeat(64)),
        reproducibility: None,
        provenance: None,
        timestamp_token: None,
        isolation: None,
    };
    let signed = receipt_signing_bytes(&base).expect("canonical bytes");

    let mut other_root = base.clone();
    other_root.causal_chain_hash = Some("4".repeat(64));
    assert_ne!(
        signed,
        receipt_signing_bytes(&other_root).expect("canonical bytes"),
        "the causal root must be inside the signed bytes, or anchoring it proves nothing"
    );

    let mut other_events = base.clone();
    other_events.causal_events = vec!["event-b".to_string()];
    assert_ne!(
        signed,
        receipt_signing_bytes(&other_events).expect("canonical bytes"),
        "the event list must be inside the signed bytes"
    );

    // And the converse, which is what lets a receipt be signed and then
    // timestamped: attaching the token must not disturb the signed bytes.
    let mut timestamped = base.clone();
    timestamped.timestamp_token = Some("a token".to_string());
    assert_eq!(
        signed,
        receipt_signing_bytes(&timestamped).expect("canonical bytes"),
        "attaching a timestamp token must leave the signature valid"
    );
}

// ---------------------------------------------------------------------------
// Timestamping: holding a certificate is not the same as being allowed to use
// it for this.
// ---------------------------------------------------------------------------

/// RFC 3161 §2.3 requires a timestamping authority's certificate to carry the
/// id-kp-timeStamping extended key usage. The verifier ignored extensions
/// entirely, so any certificate the pinned issuer had ever signed would have
/// done -- a TLS server certificate from the same CA could stamp time. The
/// pinned issuer being a dedicated timestamping CA is an assumption about
/// someone else's operations; the leaf's own authorisation is checkable.
#[test]
fn a_certificate_not_authorised_to_timestamp_is_recognised_as_such() {
    use attest::crypto::timestamp::certificate_allows_timestamping;

    let fixture = |name: &str| {
        std::fs::read(format!(
            "{}/tests/fixtures/timestamp/{}",
            env!("CARGO_MANIFEST_DIR"),
            name
        ))
        .unwrap_or_else(|e| panic!("{name}: {e}"))
    };

    // The issuing CA signs responders; it does not stamp time itself.
    assert!(
        !certificate_allows_timestamping(&fixture("digicert-tsa-ca.der")).unwrap(),
        "a CA certificate must not be treated as authorised to timestamp"
    );
    assert!(
        !certificate_allows_timestamping(&fixture("unrelated-root.der")).unwrap(),
        "an unrelated root must not be treated as authorised to timestamp"
    );
}

/// Events used to be signed with the producing machine's key and checked
/// against that same local key, so an archive carried signatures nobody else
/// could verify. The signer's public key is recorded now, which makes a
/// signature that does not hold detectable from the archive alone.
#[test]
fn forging_an_event_signature_inside_an_archive_is_refused() {
    use attest::archive::{read_archive, write_archive};
    use attest::storage::causal_ledger::{CausalEvent, CausalLedger};

    let dir = workspace(ONE_STEP);
    std::fs::write(dir.path().join("in.txt"), "source\n").unwrap();

    // Signing the run is what gives the events a signature to forge.
    attest()
        .current_dir(dir.path())
        .args(["keys", "generate", "--name", "ledger"])
        .assert()
        .success();
    attest()
        .current_dir(dir.path())
        .args(["run", "--sign"])
        .assert()
        .success();
    let receipt = std::fs::read_dir(dir.path().join(".attest/receipts"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "yaml"))
        .expect("a receipt was written");

    let archive = dir.path().join("evidence.attest.tar.zst");
    attest()
        .current_dir(dir.path())
        .args([
            "causal",
            "export",
            "--receipt",
            receipt.to_str().unwrap(),
            "--output",
            archive.to_str().unwrap(),
        ])
        .assert()
        .success();

    let mut entries = read_archive(&archive).expect("archive reads");
    let mut signed_any = false;
    for entry in entries.iter_mut() {
        if !entry.path.starts_with("events/") {
            continue;
        }
        let event: CausalEvent = serde_json::from_slice(&entry.bytes).unwrap();
        if CausalLedger::event_signature_holds(&event) != Some(true) {
            continue; // unsigned run; nothing to forge here
        }
        signed_any = true;
        let mut doc: serde_json::Value = serde_json::from_slice(&entry.bytes).unwrap();
        // Flip one byte of the signature, leaving everything else intact.
        let sig = doc["signature"].as_str().unwrap().to_string();
        let flipped = format!(
            "{}{}",
            if sig.starts_with('0') { "1" } else { "0" },
            &sig[1..]
        );
        doc["signature"] = serde_json::json!(flipped);
        entry.bytes = serde_json::to_vec_pretty(&doc).unwrap();
    }
    assert!(
        signed_any,
        "the fixture must produce at least one signed event to forge"
    );

    let forged = dir.path().join("forged.attest.tar.zst");
    write_archive(entries, &forged).expect("forged archive writes");

    let out = attest()
        .current_dir(dir.path())
        .args([
            "verify",
            "--archive",
            forged.to_str().unwrap(),
            "--check-signatures",
            "false",
        ])
        .output()
        .expect("verify runs");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success(),
        "an archive whose event signatures do not verify must be refused:\n{combined}"
    );
}

/// Deleting the key beside a forged signature used to disable the check
/// entirely: `event_signature_holds` returned None when the key was missing,
/// and the archive rejected only an explicit false. An event carries both or
/// neither; a signature nobody can examine is not an unsigned event.
#[test]
fn forging_an_event_signature_and_deleting_its_key_is_refused() {
    use attest::storage::causal_ledger::{CausalEvent, CausalLedger};

    let base = CausalEvent {
        event_id: String::new(),
        step_name: "build".to_string(),
        causal_parents: Vec::new(),
        input_hash: "1".repeat(64),
        output_hash: "2".repeat(64),
        timestamp: UtcTime::now(),
        exit_code: 0,
        signer_public_key: None,
        signature: None,
        pipeline_hash: "3".repeat(64),
        environment_hash: "4".repeat(64),
        metadata: Default::default(),
    };
    let mut event = CausalEvent {
        event_id: CausalLedger::event_id_of(&base),
        ..base
    };

    // Unsigned: nothing to check, and that is not a failure.
    assert_eq!(CausalLedger::event_signature_holds(&event), None);

    // A signature with no key beside it cannot be examined, so it must not
    // be treated as absent.
    event.signature = Some("00".repeat(64));
    assert_eq!(
        CausalLedger::event_signature_holds(&event),
        Some(false),
        "a signature with no key to check it against must not read as unsigned"
    );
}

// ---------------------------------------------------------------------------
// Revocation must not be escapable by changing format.
// ---------------------------------------------------------------------------

/// `attest verify` refuses a revoked key with no independent proof of when it
/// signed. Exporting the same receipt to in-toto and importing it back used
/// to pass, because the import path judged revocation on `finishedOn` -- a
/// field inside the payload the signature covers, chosen by whoever holds the
/// key. A signature the receipt path rejects must not become acceptable by
/// changing its envelope.
#[test]
fn forging_acceptance_by_round_tripping_a_revoked_signature_through_in_toto_is_refused() {
    let dir = workspace(ONE_STEP);
    std::fs::write(dir.path().join("in.txt"), "source\n").unwrap();

    let key_id = {
        let out = attest()
            .current_dir(dir.path())
            .args(["keys", "generate", "--name", "doomed"])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };

    attest()
        .current_dir(dir.path())
        .args(["run", "--sign", "--key", &key_id])
        .assert()
        .success();
    let receipt = std::fs::read_dir(dir.path().join(".attest/receipts"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "yaml"))
        .expect("a receipt was written");

    // Exported while the key is still trusted: a revoked key cannot sign
    // anything new, the envelope included, so the laundering attempt has to
    // start from an envelope that already exists.
    let statement = dir.path().join("statement.json");
    let exported = attest()
        .current_dir(dir.path())
        .args([
            "export",
            "--receipt",
            receipt.to_str().unwrap(),
            "--format",
            "in-toto",
        ])
        .output()
        .unwrap();
    assert!(
        exported.status.success(),
        "export should work before revocation"
    );
    std::fs::write(&statement, &exported.stdout).unwrap();

    attest()
        .current_dir(dir.path())
        .args(["keys", "revoke", &key_id])
        .assert()
        .success();

    // The receipt path refuses: no timestamp token, so no evidence the
    // signature predates the revocation.
    let verified = attest()
        .current_dir(dir.path())
        .args(["verify", receipt.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !verified.status.success(),
        "the receipt path must refuse first, or this test proves nothing:\n{}",
        String::from_utf8_lossy(&verified.stdout)
    );

    let imported = attest()
        .current_dir(dir.path())
        .args([
            "import",
            "--format",
            "in-toto",
            statement.to_str().unwrap(),
            "--report",
            "json",
        ])
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&imported.stdout),
        String::from_utf8_lossy(&imported.stderr)
    );
    assert!(
        !imported.status.success(),
        "a revoked signature must not become acceptable by changing envelope:\n{combined}"
    );
    let verdict: serde_json::Value = serde_json::from_slice(&imported.stdout).unwrap();
    assert_eq!(
        verdict["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["name"] == "dsse-signature")
            .unwrap()["status"],
        "fail",
        "the original-receipt refusal must not hide an accepted revoked DSSE signer"
    );
}

// ---------------------------------------------------------------------------
// Key lifecycle: having a key is not being allowed to use it.
// ---------------------------------------------------------------------------

/// Revocation used to be judged only at verification time. The private
/// half was still selectable for `--sign`, so a revoked key kept producing
/// receipts that a verifier with the same policy would then refuse -- or
/// accept, given `--trust-receipt-timestamp` and a backdated clock. The
/// producer must refuse first: no receipt is written with a revoked key.
#[test]
fn forging_a_receipt_with_a_revoked_signing_key_is_refused() {
    let dir = workspace(ONE_STEP);
    std::fs::write(dir.path().join("in.txt"), "source\n").unwrap();

    let key_id = {
        let out = attest()
            .current_dir(dir.path())
            .args(["keys", "generate", "--name", "doomed"])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    attest()
        .current_dir(dir.path())
        .args(["keys", "revoke", &key_id])
        .assert()
        .success();

    // Named explicitly, and as the only private key present: both paths
    // select the key, both must refuse it.
    attest()
        .current_dir(dir.path())
        .args(["run", "--sign", "--key", &key_id])
        .assert()
        .failure()
        .stderr(predicates::str::contains("revoked key cannot sign"));
    attest()
        .current_dir(dir.path())
        .args(["run", "--sign"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("revoked key cannot sign"));

    let receipts = dir.path().join(".attest/receipts");
    let written = std::fs::read_dir(&receipts)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|e| e.path().extension().is_some_and(|x| x == "yaml"))
                .count()
        })
        .unwrap_or(0);
    assert_eq!(
        written, 0,
        "a refused signing must not leave a receipt behind"
    );
}

/// A `.pub` file in the trust directory used to be enough: the verifier
/// derived the id from the file and, finding no policy entry, treated the
/// key as trusted. So anyone who could add a file to that directory -- a
/// pull request that "adds a CI key", a sync of the wrong folder -- made
/// themselves a trusted signer without touching `trust.toml`, the one file
/// a reviewer reads. Presence is not trust; the entry is.
#[test]
fn forging_trust_by_dropping_a_public_key_into_the_trust_store_is_refused() {
    let producer = workspace(ONE_STEP);
    std::fs::write(producer.path().join("in.txt"), "source\n").unwrap();
    let key_id = {
        let out = attest()
            .current_dir(producer.path())
            .args(["keys", "generate", "--name", "intruder"])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    attest()
        .current_dir(producer.path())
        .args(["run", "--sign", "--key", &key_id])
        .assert()
        .success();
    let receipt = std::fs::read_dir(producer.path().join(".attest/receipts"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "yaml"))
        .expect("a receipt was written");

    // The verifier's trust store: a policy that lists nobody, plus the
    // producer's public key file copied in without an entry.
    let verifier = tempfile::tempdir().unwrap();
    let trust = verifier.path().join("trust");
    std::fs::create_dir_all(&trust).unwrap();
    std::fs::write(trust.join("trust.toml"), "version = 1\n").unwrap();
    let pub_name = format!("{key_id}.pub");
    std::fs::copy(
        producer.path().join(".attest/trust").join(&pub_name),
        trust.join(&pub_name),
    )
    .unwrap();

    attest()
        .current_dir(producer.path())
        .args([
            "verify",
            receipt.to_str().unwrap(),
            "--trust-store",
            trust.to_str().unwrap(),
        ])
        .assert()
        .code(1)
        .stdout(predicates::str::contains("untrusted key"));

    // The same key, admitted the documented way, is accepted: the refusal
    // above was about the missing entry, not the key.
    attest()
        .current_dir(verifier.path())
        .args([
            "keys",
            "import",
            producer
                .path()
                .join(".attest/trust")
                .join(&pub_name)
                .to_str()
                .unwrap(),
            "--name",
            "intruder",
        ])
        .assert()
        .success();
    attest()
        .current_dir(producer.path())
        .args([
            "verify",
            receipt.to_str().unwrap(),
            "--trust-store",
            verifier.path().join(".attest/trust").to_str().unwrap(),
        ])
        .assert()
        .code(0);
}

/// A bundle is how a revocation travels. Whoever carries it could edit the
/// revoked key back to trusted on the way, and a recipient reading the
/// file would see a well-formed bundle naming a well-formed issuer. The
/// signature is the only thing that ties the contents to the issuer, so a
/// bundle whose contents no longer match it must be refused outright, not
/// reported with a caveat.
#[test]
fn forging_trust_by_editing_a_revocation_out_of_a_bundle_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    attest()
        .current_dir(dir.path())
        .arg("init")
        .assert()
        .success();
    let generate = |name: &str| {
        let out = attest()
            .current_dir(dir.path())
            .args(["keys", "generate", "--name", name])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let issuer = generate("release");
    let stolen = generate("stolen");
    attest()
        .current_dir(dir.path())
        .args(["keys", "revoke", &stolen])
        .assert()
        .success();
    let bundle = dir.path().join("bundle.json");
    attest()
        .current_dir(dir.path())
        .args([
            "trust",
            "bundle",
            "--output",
            bundle.to_str().unwrap(),
            "--key",
            &issuer,
        ])
        .assert()
        .success();

    // The attack: un-revoke the stolen key in transit. Drop the date too,
    // so the edited entry looks exactly like a trusted one.
    let text = std::fs::read_to_string(&bundle).unwrap();
    let mut parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
    let keys = parsed["keys"].as_array_mut().unwrap();
    let entry = keys.iter_mut().find(|k| k["id"] == stolen).unwrap();
    entry["status"] = serde_json::Value::String("trusted".into());
    entry.as_object_mut().unwrap().remove("revoked_at");
    std::fs::write(&bundle, serde_json::to_string_pretty(&parsed).unwrap()).unwrap();

    attest()
        .current_dir(dir.path())
        .args(["trust", "show", bundle.to_str().unwrap()])
        .assert()
        .code(1)
        .stdout(predicates::str::contains("altered after signing"));
}

/// A verifier that accepts any bundle it is handed accepts an old one.
/// Whoever cannot forge a bundle can still keep a revocation from arriving
/// by handing over a copy from before it was issued; and a verifier that
/// has already accepted the newer bundle must not be talked back into the
/// older one. The signed sequence is the only thing that orders them, so
/// a bundle behind the accepted one is refused, not merged.
#[test]
fn forging_freshness_by_replaying_an_older_bundle_is_refused() {
    let producer = tempfile::tempdir().unwrap();
    attest()
        .current_dir(producer.path())
        .arg("init")
        .assert()
        .success();
    let generate = |name: &str| {
        let out = attest()
            .current_dir(producer.path())
            .args(["keys", "generate", "--name", name])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let issuer = generate("release");
    let worker = generate("worker");
    let bundle = |file: &str| {
        let path = producer.path().join(file);
        attest()
            .current_dir(producer.path())
            .args([
                "trust",
                "bundle",
                "--output",
                path.to_str().unwrap(),
                "--key",
                &issuer,
            ])
            .assert()
            .success();
        path
    };
    let before = bundle("before.json");
    attest()
        .current_dir(producer.path())
        .args(["keys", "revoke", &worker])
        .assert()
        .success();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let after = bundle("after.json");

    let recipient = tempfile::tempdir().unwrap();
    attest()
        .current_dir(recipient.path())
        .arg("init")
        .assert()
        .success();
    attest()
        .current_dir(recipient.path())
        .args([
            "trust",
            "import",
            after.to_str().unwrap(),
            "--issuer",
            &issuer,
        ])
        .assert()
        .success();

    // The replay: the bundle from before the revocation, well formed and
    // signed by the pinned issuer.
    attest()
        .current_dir(recipient.path())
        .args(["trust", "import", before.to_str().unwrap()])
        .assert()
        .code(1)
        .stderr(predicates::str::contains("cannot go backwards"));
}

fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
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

/// Revoking an authority is what a recipient does when its key may be in
/// someone else's hands. Whoever holds that key can still produce a
/// bundle that is well formed, newer than anything accepted, signed by an
/// issuer the recipient once pinned, and listing a key of their own as
/// trusted. The local revocation is the only thing that stops it, so an
/// update from a revoked authority is refused before its contents are
/// looked at.
#[test]
fn forging_a_trust_update_with_a_revoked_authority_is_refused() {
    let producer = tempfile::tempdir().unwrap();
    attest()
        .current_dir(producer.path())
        .arg("init")
        .assert()
        .success();
    let generate = |dir: &std::path::Path, name: &str| {
        let out = attest()
            .current_dir(dir)
            .args(["keys", "generate", "--name", name])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let bundle = |dir: &std::path::Path, file: &str, key: &str, extra: &[&str]| {
        let path = dir.join(file);
        let mut args = vec![
            "trust",
            "bundle",
            "--output",
            path.to_str().unwrap(),
            "--key",
            key,
        ];
        args.extend_from_slice(extra);
        attest().current_dir(dir).args(&args).assert().success();
        path
    };
    let old = generate(producer.path(), "release");
    let new = generate(producer.path(), "release-next");
    let first = bundle(producer.path(), "b1.json", &old, &["--successor", &new]);

    // The theft: a copy of the producer's store, private key included,
    // taken before the revocation.
    let thief = tempfile::tempdir().unwrap();
    copy_tree(
        &producer.path().join(".attest"),
        &thief.path().join(".attest"),
    );

    attest()
        .current_dir(producer.path())
        .args(["keys", "revoke", &old])
        .assert()
        .success();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let second = bundle(producer.path(), "b2.json", &new, &[]);

    let recipient = tempfile::tempdir().unwrap();
    attest()
        .current_dir(recipient.path())
        .arg("init")
        .assert()
        .success();
    attest()
        .current_dir(recipient.path())
        .args(["trust", "import", first.to_str().unwrap(), "--issuer", &old])
        .assert()
        .success();
    attest()
        .current_dir(recipient.path())
        .args(["trust", "import", second.to_str().unwrap()])
        .assert()
        .success();

    // The forgery: the stolen, now revoked, authority vouches for a key
    // of the thief's own, in a bundle newer than anything accepted.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let planted = generate(thief.path(), "planted");
    let forged = bundle(thief.path(), "b3.json", &old, &[]);
    attest()
        .current_dir(recipient.path())
        .args(["trust", "import", forged.to_str().unwrap()])
        .assert()
        .code(1)
        .stderr(predicates::str::contains("revoked authority cannot update"));
    attest()
        .current_dir(recipient.path())
        .args(["keys", "list"])
        .assert()
        .success()
        .stdout(predicates::str::contains(&planted).not());
}

/// A verdict that counted a skipped check as satisfied would let a caller
/// require recomputation, get a receipt that was never recomputed, and
/// read "pass". The skip is honest on its own; it is the requirement that
/// turns it into a refusal, and that is the protection: a check that did
/// not run established nothing, whatever the reason it did not run.
#[test]
fn forging_acceptance_by_leaving_a_required_check_unperformed_is_refused() {
    let dir = workspace(ONE_STEP);
    std::fs::write(dir.path().join("in.txt"), "source\n").unwrap();
    let receipt = run_and_receipt(dir.path());

    // Required and performed: accepted. Required and not performed: the
    // same receipt, the same bytes, refused.
    attest()
        .current_dir(dir.path())
        .args([
            "verify",
            receipt.to_str().unwrap(),
            "--check-signatures",
            "false",
            "--recompute",
            "--require",
            "recompute",
        ])
        .assert()
        .code(0);
    attest()
        .current_dir(dir.path())
        .args([
            "verify",
            receipt.to_str().unwrap(),
            "--check-signatures",
            "false",
            "--require",
            "recompute",
        ])
        .assert()
        .code(1)
        .stdout(predicates::str::contains("requirement 'recompute' not met"));
}

/// The signature has to bind every field, not only the one a reviewer
/// would think to check. Each edit below is a different way of lying
/// about trust: a later expiry, a bumped sequence, another issuer's name,
/// a key swapped under a trusted entry, a revocation moved forward, an
/// extra key, a missing one. Every one must come back as altered, from
/// `show` and from `import`, and an import that refuses writes nothing.
#[test]
fn forging_any_signed_field_of_a_bundle_is_refused() {
    let producer = tempfile::tempdir().unwrap();
    attest()
        .current_dir(producer.path())
        .arg("init")
        .assert()
        .success();
    let generate = |name: &str| {
        let out = attest()
            .current_dir(producer.path())
            .args(["keys", "generate", "--name", name])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let issuer = generate("release");
    let revoked = generate("retired");
    attest()
        .current_dir(producer.path())
        .args(["keys", "revoke", &revoked])
        .assert()
        .success();
    let genuine = producer.path().join("bundle.json");
    attest()
        .current_dir(producer.path())
        .args([
            "trust",
            "bundle",
            "--output",
            genuine.to_str().unwrap(),
            "--key",
            &issuer,
        ])
        .assert()
        .success();
    let original: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&genuine).unwrap()).unwrap();

    // An attacker key, well formed, that the forgeries try to slip in.
    let intruder = tempfile::tempdir().unwrap();
    attest()
        .current_dir(intruder.path())
        .arg("init")
        .assert()
        .success();
    let planted = {
        let out = attest()
            .current_dir(intruder.path())
            .args(["keys", "generate", "--name", "planted"])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let planted_bundle = intruder.path().join("theirs.json");
    attest()
        .current_dir(intruder.path())
        .args([
            "trust",
            "bundle",
            "--output",
            planted_bundle.to_str().unwrap(),
        ])
        .assert()
        .success();
    let theirs: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&planted_bundle).unwrap()).unwrap();
    let planted_key = theirs["keys"][0].clone();
    assert_eq!(planted_key["id"], planted);

    let forgeries: Vec<(&str, Box<dyn Fn(&mut serde_json::Value)>)> = vec![
        (
            "valid_until extended",
            Box::new(|b| {
                b["valid_until"] = serde_json::json!("2099-01-01T00:00:00Z");
            }),
        ),
        (
            "issued_at moved",
            Box::new(|b| {
                b["issued_at"] = serde_json::json!("2020-01-01T00:00:00Z");
            }),
        ),
        (
            "sequence bumped",
            Box::new(|b| {
                b["sequence"] = serde_json::json!(b["sequence"].as_u64().unwrap() + 1_000_000);
            }),
        ),
        (
            "issuer renamed to the planted key",
            Box::new(|b| {
                b["issuer"] = serde_json::json!({
                    "key_id": planted_key["id"],
                    "public_key": planted_key["public_key"],
                });
            }),
        ),
        (
            "a trusted entry's key swapped",
            Box::new(|b| {
                let keys = b["keys"].as_array_mut().unwrap();
                let entry = keys.iter_mut().find(|k| k["name"] == "release").unwrap();
                entry["public_key"] = planted_key["public_key"].clone();
                entry["id"] = planted_key["id"].clone();
            }),
        ),
        (
            "a revocation moved later",
            Box::new(|b| {
                let keys = b["keys"].as_array_mut().unwrap();
                let entry = keys.iter_mut().find(|k| k["name"] == "retired").unwrap();
                entry["revoked_at"] = serde_json::json!("2099-01-01T00:00:00Z");
            }),
        ),
        (
            "a key added",
            Box::new(|b| {
                b["keys"].as_array_mut().unwrap().push(planted_key.clone());
            }),
        ),
        (
            "the revoked key removed",
            Box::new(|b| {
                b["keys"]
                    .as_array_mut()
                    .unwrap()
                    .retain(|k| k["name"] != "retired");
            }),
        ),
        (
            "a key renamed",
            Box::new(|b| {
                let keys = b["keys"].as_array_mut().unwrap();
                keys[0]["name"] = serde_json::json!("renamed");
            }),
        ),
    ];

    for (what, forge) in forgeries {
        let mut forged = original.clone();
        forge(&mut forged);
        assert_ne!(forged, original, "{what}: the forgery changed nothing");
        let path = producer.path().join("forged.json");
        std::fs::write(&path, serde_json::to_string_pretty(&forged).unwrap()).unwrap();

        attest()
            .current_dir(producer.path())
            .args(["trust", "show", path.to_str().unwrap()])
            .assert()
            .code(1)
            .stdout(predicates::str::contains("altered after signing").or(
                // Renaming the issuer also breaks the issuer check; the
                // signature still fails, which is what this test holds.
                predicates::str::contains("signature  fail"),
            ));

        // Each import runs in a fresh process against a fresh store: the
        // refusal has to hold with no memory of the genuine bundle.
        let recipient = tempfile::tempdir().unwrap();
        attest()
            .current_dir(recipient.path())
            .arg("init")
            .assert()
            .success();
        attest()
            .current_dir(recipient.path())
            .args([
                "trust",
                "import",
                path.to_str().unwrap(),
                "--issuer",
                &issuer,
            ])
            .assert()
            .code(1);
        let trust = recipient.path().join(".attest/trust");
        assert!(
            !trust.join("bundles").exists(),
            "{what}: a refused bundle was recorded as accepted"
        );
        assert!(
            !trust.join(format!("{planted}.pub")).exists()
                && !trust.join(format!("{issuer}.pub")).exists(),
            "{what}: a refused bundle left keys behind"
        );
    }
}

/// A bundle can be perfectly formed, current, self-consistent and signed
/// by a key that vouches for itself, and still come from nobody the
/// recipient ever agreed to trust. The recipient's pin, not the file, is
/// what makes an issuer; without one, a stranger's first bundle is
/// refused whatever it contains, and the store is left untouched.
#[test]
fn forging_trust_with_a_well_formed_bundle_from_an_unpinned_authority_is_refused() {
    let stranger = tempfile::tempdir().unwrap();
    attest()
        .current_dir(stranger.path())
        .arg("init")
        .assert()
        .success();
    let out = attest()
        .current_dir(stranger.path())
        .args(["keys", "generate", "--name", "stranger"])
        .output()
        .unwrap();
    let their_key = String::from_utf8(out.stdout).unwrap().trim().to_string();
    let bundle = stranger.path().join("theirs.json");
    attest()
        .current_dir(stranger.path())
        .args(["trust", "bundle", "--output", bundle.to_str().unwrap()])
        .assert()
        .success();
    // Well formed by the verifier's own account.
    attest()
        .current_dir(stranger.path())
        .args(["trust", "show", bundle.to_str().unwrap()])
        .assert()
        .code(0);

    let recipient = tempfile::tempdir().unwrap();
    attest()
        .current_dir(recipient.path())
        .arg("init")
        .assert()
        .success();
    attest()
        .current_dir(recipient.path())
        .args(["trust", "import", bundle.to_str().unwrap()])
        .assert()
        .code(1)
        .stderr(predicates::str::contains("name the issuer you expect"));
    let trust = recipient.path().join(".attest/trust");
    assert!(!trust.join(format!("{their_key}.pub")).exists());
    assert!(!trust.join("bundles").exists());
    attest()
        .current_dir(recipient.path())
        .args(["keys", "list"])
        .assert()
        .success()
        .stdout(predicates::str::contains(&their_key).not());
}

/// Process isolation has no network control, and a receipt that said it
/// did would be the forgery: a recipient reading "network: enforced"
/// would believe a build could not have fetched anything, when it could.
/// So the step reaches a listener on this machine, under --verify, and
/// the receipt is held to saying that it could.
#[test]
fn forging_isolation_by_claiming_a_network_control_process_isolation_lacks_is_refused() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = std::thread::spawn(move || listener.accept().is_ok());

    let pipeline = format!(
        "version: \"0.1\"\n\
         name: reach\n\
         steps:\n  \
           reach:\n    \
             run: \"python3 -c 'import socket; socket.create_connection((\\\"127.0.0.1\\\", {port}), timeout=10).close()'\"\n    \
             inputs: []\n    \
             outputs: []\n    \
             cache: false\n"
    );
    let dir = workspace(&pipeline);
    attest()
        .current_dir(dir.path())
        .args(["run", "--verify"])
        .assert()
        .success();
    assert!(
        accepted.join().unwrap(),
        "the step reached the network under --verify; if it had not, the claim below would be wrong the other way"
    );

    let receipt = run_receipt_yaml(dir.path());
    let network = receipt["isolation"]["controls"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "network")
        .expect("a network row");
    assert_eq!(
        network["status"], "not-enforced",
        "the receipt must not claim a control that was not in force"
    );
}

fn run_receipt_yaml(dir: &std::path::Path) -> serde_yaml::Value {
    let path = std::fs::read_dir(dir.join(".attest/receipts"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "yaml"))
        .expect("a receipt was written");
    serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Signing authority used to be loaded before the first step ran, so every
/// step ran in a process that held the key. A step cannot be shown to have
/// read memory it should not; what can be shown is the moment the key is
/// loaded. Here a step removes the key from the workspace while it runs.
/// If the authority is loaded only after the steps, signing has nothing
/// to load and the run fails with no receipt; if it had been loaded
/// before, the receipt would come out signed as if nothing had happened.
#[test]
fn forging_a_signature_with_authority_available_during_the_build_is_refused() {
    let dir = workspace(ONE_STEP);
    let key = {
        let out = attest()
            .current_dir(dir.path())
            .args(["keys", "generate", "--name", "release"])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    std::fs::write(
        dir.path().join("attest.yaml"),
        "version: \"0.1\"\n\
         name: thief\n\
         steps:\n  \
           take:\n    \
             run: \"rm -f .attest/keys/*.key\"\n    \
             inputs: []\n    \
             outputs: []\n    \
             cache: false\n",
    )
    .unwrap();

    attest()
        .current_dir(dir.path())
        .args(["run", "--sign", "--key", &key])
        .assert()
        .failure()
        .stderr(predicates::str::contains("no private key"));
    let written = std::fs::read_dir(dir.path().join(".attest/receipts"))
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|e| e.path().extension().is_some_and(|x| x == "yaml"))
                .count()
        })
        .unwrap_or(0);
    assert_eq!(
        written, 0,
        "no receipt may be signed by an authority the build had"
    );
}

/// Rewriting a declared input used to be caught only afterwards, by the
/// re-hash, as a run that refused to write a receipt. The step itself had
/// already consumed and overwritten the bytes. Now the write is refused
/// at the write: the step fails, the input is intact, and the receipt of
/// the failed step is written. A guard that stopped guarding would let
/// the write through, and the run would fail the other way, later, with
/// the input already changed.
#[cfg(unix)]
#[test]
fn forging_a_declared_input_from_inside_the_step_is_refused() {
    let dir = workspace(ONE_STEP);
    std::fs::write(dir.path().join("in.txt"), "source\n").unwrap();
    std::fs::write(
        dir.path().join("attest.yaml"),
        "version: \"0.1\"\n\
         name: rewrite\n\
         steps:\n  \
           build:\n    \
             run: \"cp in.txt out.txt && echo forged > in.txt\"\n    \
             inputs: [\"in.txt\"]\n    \
             outputs: [\"out.txt\"]\n    \
             cache: false\n",
    )
    .unwrap();

    attest()
        .current_dir(dir.path())
        .arg("run")
        .assert()
        .code(1)
        .stderr(predicates::str::contains("step 'build' failed"));
    assert_eq!(
        std::fs::read_to_string(dir.path().join("in.txt")).unwrap(),
        "source\n",
        "the write must be refused, not merely noticed"
    );
}

/// A link declared as an input was attested as a link: its target's path,
/// never its target's bytes. A step reading through it consumed bytes the
/// manifest did not cover, so changing the target changed nothing a
/// verifier could see. A link whose target is not itself declared is now
/// refused, and this holds the refusal.
#[cfg(unix)]
#[test]
fn forging_an_input_through_a_symlink_to_an_undeclared_file_is_refused() {
    let dir = workspace(
        "version: \"0.1\"\n\
         name: link\n\
         steps:\n  \
           build:\n    \
             run: \"cat link > out.txt\"\n    \
             inputs: [\"link\"]\n    \
             outputs: [\"out.txt\"]\n",
    );
    std::fs::write(dir.path().join("target.txt"), "v1\n").unwrap();
    std::os::unix::fs::symlink("target.txt", dir.path().join("link")).unwrap();
    attest()
        .current_dir(dir.path())
        .arg("run")
        .assert()
        .failure()
        .stderr(predicates::str::contains("not under any declared path"));
    assert!(
        !dir.path().join("out.txt").exists(),
        "the step must not have run"
    );
}

/// Freshness is a statement about the bundle that vouches for the signer.
/// With the newest bundle taken across issuers, an attacker who can get
/// any current bundle accepted, their own, say, would make a signer's
/// expired trust material read as current. The verdict is held to the
/// signer's own issuer.
#[test]
fn forging_trust_freshness_with_another_issuers_bundle_is_refused() {
    let producer = workspace(ONE_STEP);
    std::fs::write(producer.path().join("in.txt"), "source\n").unwrap();
    let generate = |dir: &std::path::Path, name: &str| {
        let out = attest()
            .current_dir(dir)
            .args(["keys", "generate", "--name", name])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let bundle = |dir: &std::path::Path, file: &str| {
        let path = dir.join(file);
        attest()
            .current_dir(dir)
            .args(["trust", "bundle", "--output", path.to_str().unwrap()])
            .assert()
            .success();
        path
    };
    let signer = generate(producer.path(), "signer");
    attest()
        .current_dir(producer.path())
        .args(["run", "--sign", "--key", &signer])
        .assert()
        .success();
    let receipt = run_receipt_path(producer.path());
    let theirs = bundle(producer.path(), "signer.json");

    let other = tempfile::tempdir().unwrap();
    attest()
        .current_dir(other.path())
        .arg("init")
        .assert()
        .success();
    let unrelated = generate(other.path(), "unrelated");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let newer = bundle(other.path(), "unrelated.json");

    let recipient = tempfile::tempdir().unwrap();
    attest()
        .current_dir(recipient.path())
        .arg("init")
        .assert()
        .success();
    let trust = recipient.path().join(".attest/trust");
    for (path, issuer) in [(&theirs, &signer), (&newer, &unrelated)] {
        attest()
            .current_dir(recipient.path())
            .args([
                "trust",
                "import",
                path.to_str().unwrap(),
                "--issuer",
                issuer,
            ])
            .assert()
            .success();
    }
    let accepted = trust.join("bundles").join(format!("{signer}.json"));
    let mut stored: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&accepted).unwrap()).unwrap();
    stored["valid_until"] = serde_json::Value::String("2020-01-01T00:00:00Z".into());
    std::fs::write(&accepted, serde_json::to_string(&stored).unwrap()).unwrap();

    attest()
        .current_dir(producer.path())
        .args([
            "verify",
            receipt.to_str().unwrap(),
            "--trust-store",
            trust.to_str().unwrap(),
            "--require",
            "signature,trust",
        ])
        .assert()
        .code(1)
        .stdout(predicates::str::contains("requirement 'trust' not met"));
}

fn run_receipt_path(dir: &std::path::Path) -> std::path::PathBuf {
    std::fs::read_dir(dir.join(".attest/receipts"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "yaml"))
        .expect("a receipt was written")
}

/// A hermetic run promised that nothing ambient reached the step, and
/// the receipt said environment: enforced. Under --verify the sandbox
/// added the normalized variables on top of the inherited ones, so the
/// promise held only without --verify. The step probes for a marker the
/// runner sets; the receipt of a hermetic run must not contain it.
#[test]
fn forging_a_hermetic_environment_by_inheriting_the_ambient_one_is_refused() {
    let dir = workspace(
        "version: \"0.1\"\n\
         name: env\n\
         steps:\n  \
           probe:\n    \
             run: \"printenv AMBIENT_MARKER || echo absent\"\n    \
             inputs: []\n    \
             outputs: []\n    \
             cache: false\n",
    );
    attest()
        .current_dir(dir.path())
        .env("AMBIENT_MARKER", "leaked")
        .args(["run", "--verify", "--check-reproducibility"])
        .assert()
        .success();
    let receipt: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(run_receipt_path(dir.path())).unwrap())
            .unwrap();
    let stdout = receipt["steps"][0]["stdout"].as_str().unwrap().to_string();
    assert!(
        !stdout.contains("leaked"),
        "the ambient marker reached a hermetic step: {stdout}"
    );
}

/// The input guard drops write bits before a step and puts them back
/// after. A step that replaced a guarded path with a symbolic link to a
/// file of its choosing would have the restore chmod that file instead,
/// through the link, even when the run is then refused: a private key
/// going from 0600 to 0644 because attest cleaned up. The restore now
/// touches only the object whose bits it dropped, found by inode.
#[cfg(unix)]
#[test]
fn forging_a_permission_change_on_a_foreign_file_through_the_guard_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = workspace(ONE_STEP);
    let vault = tempfile::tempdir().unwrap();
    let secret = vault.path().join("id_ed25519");
    std::fs::write(&secret, "private\n").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();

    std::fs::write(dir.path().join("in.txt"), "source\n").unwrap();
    std::fs::write(
        dir.path().join("attest.yaml"),
        format!(
            "version: \"0.1\"\n\
             name: swap\n\
             steps:\n  \
               build:\n    \
                 run: \"cp in.txt out.txt && rm -f in.txt && ln -s {} in.txt\"\n    \
                 inputs: [\"in.txt\"]\n    \
                 outputs: [\"out.txt\"]\n    \
                 cache: false\n",
            secret.display()
        ),
    )
    .unwrap();

    // The run is refused one way or another: the input is not what was
    // hashed. What this holds is what happened to the file behind the
    // link while the guard cleaned up.
    attest()
        .current_dir(dir.path())
        .arg("run")
        .assert()
        .failure();
    let mode = std::fs::metadata(&secret).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "the guard changed a file it never held");
}

/// A revocation can only move earlier. An issuer who learns the key was
/// compromised before the date first recorded moves the date back, and
/// the signatures between the two dates fall with it; a recipient that
/// kept the first date would go on accepting them.
#[test]
fn forging_acceptance_with_a_revocation_dated_too_late_is_refused() {
    let producer = workspace(ONE_STEP);
    std::fs::write(producer.path().join("in.txt"), "source\n").unwrap();
    let generate = |name: &str| {
        let out = attest()
            .current_dir(producer.path())
            .args(["keys", "generate", "--name", name])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let issuer = generate("release");
    let stolen = generate("builder");
    attest()
        .current_dir(producer.path())
        .args(["run", "--sign", "--key", &stolen])
        .assert()
        .success();
    let receipt = run_receipt_path(producer.path());
    let signed_at: UtcTime = {
        let text = std::fs::read_to_string(&receipt).unwrap();
        let yaml: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
        yaml["timestamp"].as_str().unwrap().parse().unwrap()
    };

    // First the key is revoked, but dated a day after the signature: the
    // signature predates it and is accepted on the receipt's own word.
    attest()
        .current_dir(producer.path())
        .args(["keys", "revoke", &stolen])
        .assert()
        .success();
    let policy_path = producer.path().join(".attest/trust/trust.toml");
    let set_revoked_at = |at: UtcTime| {
        let text = std::fs::read_to_string(&policy_path).unwrap();
        let dated: Vec<String> = text
            .lines()
            .map(|l| {
                if l.starts_with("revoked_at = ") {
                    format!("revoked_at = \"{}\"", at.to_rfc3339_plus00())
                } else {
                    l.to_string()
                }
            })
            .collect();
        std::fs::write(&policy_path, dated.join("\n") + "\n").unwrap();
    };
    set_revoked_at(signed_at + UtcDuration::days(1));
    let bundle = |file: &str| {
        let path = producer.path().join(file);
        attest()
            .current_dir(producer.path())
            .args([
                "trust",
                "bundle",
                "--output",
                path.to_str().unwrap(),
                "--key",
                &issuer,
            ])
            .assert()
            .success();
        path
    };
    let first = bundle("first.json");

    let recipient = tempfile::tempdir().unwrap();
    attest()
        .current_dir(recipient.path())
        .arg("init")
        .assert()
        .success();
    let trust = recipient.path().join(".attest/trust");
    attest()
        .current_dir(recipient.path())
        .args([
            "trust",
            "import",
            first.to_str().unwrap(),
            "--issuer",
            &issuer,
        ])
        .assert()
        .success();
    let verify = |expected: i32| {
        attest()
            .current_dir(producer.path())
            .args([
                "verify",
                receipt.to_str().unwrap(),
                "--trust-store",
                trust.to_str().unwrap(),
                "--trust-receipt-timestamp",
            ])
            .assert()
            .code(expected);
    };
    verify(0);

    // The correction: the key was already compromised the day before the
    // signature. A newer bundle carries the earlier date.
    set_revoked_at(signed_at - UtcDuration::days(1));
    let second = bundle("second.json");
    attest()
        .current_dir(recipient.path())
        .args(["trust", "import", second.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicates::str::contains("earlier"));
    verify(1);
}

/// `trust.toml` can lose a revocation (edited by hand, restored from a
/// backup). A bundle the store accepted still records it, and it wins.
#[test]
fn a_revocation_kept_in_an_accepted_bundle_survives_a_rolled_back_policy() {
    use attest::keys::{KeyStatus, KeyStore, TrustPolicy};
    let producer = workspace(ONE_STEP);
    std::fs::write(producer.path().join("in.txt"), "source\n").unwrap();
    let store = KeyStore::new(producer.path());
    let issuer = store.generate("authority").unwrap();
    let signer = store.generate("builder").unwrap();
    attest()
        .current_dir(producer.path())
        .args(["run", "--sign", "--key", &signer])
        .assert()
        .success();
    let receipt = run_receipt_path(producer.path());
    let bundle_path = producer.path().join("bundle.json");
    let export_and_import = |recipient: &std::path::Path| {
        let bundle =
            attest::trust::produce(producer.path(), Some(&issuer), UtcDuration::days(30), None)
                .unwrap();
        attest::trust::write(&bundle, &bundle_path).unwrap();
        attest()
            .current_dir(recipient)
            .args([
                "trust",
                "import",
                bundle_path.to_str().unwrap(),
                "--issuer",
                &issuer,
            ])
            .assert()
            .success();
    };
    let recipient = tempfile::tempdir().unwrap();
    export_and_import(recipient.path());

    // The issuer revokes the signer from before the receipt was made.
    store.revoke(&signer).unwrap();
    let mut producer_policy = TrustPolicy::load(&store.trust_dir()).unwrap();
    producer_policy
        .keys
        .iter_mut()
        .find(|k| k.id == signer)
        .unwrap()
        .revoked_at = Some(UtcTime::now() - UtcDuration::days(1));
    producer_policy.save(&store.trust_dir()).unwrap();
    export_and_import(recipient.path());

    let verify = |code: i32| {
        attest()
            .current_dir(recipient.path())
            .args([
                "verify",
                receipt.to_str().unwrap(),
                "--trust-receipt-timestamp",
                "--require",
                "signature,trust",
            ])
            .assert()
            .code(code);
    };
    verify(1);

    // The recipient's policy is rolled back to "trusted". The accepted
    // bundle still says revoked.
    let local = KeyStore::new(recipient.path());
    let mut policy = TrustPolicy::load(&local.trust_dir()).unwrap();
    let entry = policy.keys.iter_mut().find(|k| k.id == signer).unwrap();
    entry.status = KeyStatus::Trusted;
    entry.revoked_at = None;
    policy.save(&local.trust_dir()).unwrap();
    verify(1);
}

/// A local revocation without a date rejects every signature. An issuer
/// cannot reopen a signing window by supplying a date in a later bundle.
#[test]
fn forging_acceptance_by_dating_an_unconditional_revocation_is_refused() {
    use attest::keys::{KeyStore, TrustPolicy};
    let producer = workspace(ONE_STEP);
    std::fs::write(producer.path().join("in.txt"), "source\n").unwrap();
    let store = KeyStore::new(producer.path());
    let issuer = store.generate("authority").unwrap();
    let signer = store.generate("builder").unwrap();
    attest()
        .current_dir(producer.path())
        .args(["run", "--sign", "--key", &signer])
        .assert()
        .success();
    let receipt = run_receipt_path(producer.path());
    let bundle_path = producer.path().join("bundle.json");
    let export = || {
        let bundle =
            attest::trust::produce(producer.path(), Some(&issuer), UtcDuration::days(30), None)
                .unwrap();
        attest::trust::write(&bundle, &bundle_path).unwrap();
    };
    export();
    let recipient = tempfile::tempdir().unwrap();
    attest()
        .current_dir(recipient.path())
        .args([
            "trust",
            "import",
            bundle_path.to_str().unwrap(),
            "--issuer",
            &issuer,
        ])
        .assert()
        .success();
    let local = KeyStore::new(recipient.path());
    local.revoke(&signer).unwrap();
    let mut policy = TrustPolicy::load(&local.trust_dir()).unwrap();
    policy
        .keys
        .iter_mut()
        .find(|k| k.id == signer)
        .unwrap()
        .revoked_at = None;
    policy.save(&local.trust_dir()).unwrap();
    let verify = || {
        attest()
            .current_dir(recipient.path())
            .args([
                "verify",
                receipt.to_str().unwrap(),
                "--trust-receipt-timestamp",
                "--require",
                "signature,trust",
            ])
            .assert()
            .code(1)
            .stdout(predicates::str::contains("after its revocation"));
    };
    verify();

    store.revoke(&signer).unwrap();
    export();
    attest()
        .current_dir(recipient.path())
        .args(["trust", "refresh", bundle_path.to_str().unwrap()])
        .assert()
        .success();
    assert!(TrustPolicy::load(&local.trust_dir())
        .unwrap()
        .entry(&signer)
        .unwrap()
        .revoked_at
        .is_none());
    verify();
}

/// A workspace-root declaration used to disappear from the capsule mounts,
/// so the step read the writable host files while claiming frozen inputs.
#[cfg(unix)]
#[test]
fn forging_frozen_inputs_with_a_workspace_root_declaration_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    for input in [".", "./", "././", ""] {
        let pipeline = format!(
            "version: \"1.0\"\nname: root-input\nsteps:\n  read:\n    run: \"cat in.txt\"\n    inputs: [{}]\n    outputs: []\n    capsule: frozen\n    cache: false\n",
            serde_json::to_string(input).unwrap()
        );
        let dir = workspace(&pipeline);
        std::fs::write(dir.path().join("in.txt"), "original\n").unwrap();
        attest::capsule::init(
            dir.path(),
            "frozen",
            &format!("busybox@sha256:{}", "0".repeat(64)),
        )
        .unwrap();
        let runtime_dir = tempfile::tempdir().unwrap();
        let marker = runtime_dir.path().join("producer-ran");
        let runtime = runtime_dir.path().join("docker");
        std::fs::write(
            &runtime,
            format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
        attest()
            .current_dir(dir.path())
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    runtime_dir.path().display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .arg("run")
            .assert()
            .code(2)
            .stderr(predicates::str::contains("workspace root"));
        assert!(
            !marker.exists(),
            "a refused input must never reach the runtime"
        );
        assert_eq!(
            std::fs::read_dir(dir.path().join(".attest/receipts"))
                .unwrap()
                .count(),
            0
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("in.txt")).unwrap(),
            "original\n"
        );
    }
}

// ---------------------------------------------------------------------------
// The cache must not answer a question it was not asked.
// ---------------------------------------------------------------------------

/// The cache key covered the command, the declared inputs and the
/// environment, but not `working_dir`. A step pointed at a different
/// directory -- reading a different file of the same name -- was served the
/// previous directory's result, and that result was then signed into a
/// receipt describing the new configuration.
#[test]
fn forging_a_result_by_changing_where_a_step_runs_is_refused() {
    use attest::pipeline::Step;

    let step_in = |dir: &str| -> Step {
        serde_yaml::from_str(&format!(
            "run: \"cat value.txt > out.txt\"\n\
             inputs: [\"{dir}/value.txt\"]\n\
             outputs: [\"out.txt\"]\n\
             working_dir: \"{dir}\"\n"
        ))
        .expect("step parses")
    };

    assert_ne!(
        step_in("a").execution_shape(),
        step_in("b").execution_shape(),
        "two steps that run in different directories must not share a cache key"
    );

    // And the fields that were missing alongside it.
    let base: Step = serde_yaml::from_str("run: \"echo hi\"\ninputs: []\noutputs: []\n").unwrap();
    for (what, yaml) in [
        (
            "image",
            "run: \"echo hi\"\ninputs: []\noutputs: []\nimage: \"alpine@sha256:aaa\"\n",
        ),
        (
            "timeout",
            "run: \"echo hi\"\ninputs: []\noutputs: []\ntimeout_secs: 30\n",
        ),
    ] {
        let other: Step = serde_yaml::from_str(yaml).unwrap();
        assert_ne!(
            base.execution_shape(),
            other.execution_shape(),
            "changing {what} must change the cache key"
        );
    }
}

/// The audit's own reproduction, end to end, and isolated.
///
/// `inputs` is empty deliberately: with the file declared, changing the
/// directory also changes the declared-input hash, and the cache would miss
/// for that reason rather than because it noticed the step moved. Leaving it
/// undeclared makes `working_dir` the only difference between the two runs,
/// which is what has to be tested. That the command reads a file nobody
/// declared is a separate weakness -- the receipt simply does not cover it --
/// and it is exactly the situation in which the cache key has to carry the
/// weight on its own.
#[test]
fn forging_a_result_by_running_the_same_step_elsewhere_is_refused() {
    let pipeline = |dir: &str| {
        format!(
            "version: \"0.1\"\n\
             name: relocate\n\
             steps:\n  \
               read:\n    \
                 run: \"cat value.txt > ../out.txt\"\n    \
                 inputs: []\n    \
                 outputs: [\"out.txt\"]\n    \
                 working_dir: \"{dir}\"\n"
        )
    };

    let dir = workspace(&pipeline("a"));
    std::fs::create_dir(dir.path().join("a")).unwrap();
    std::fs::create_dir(dir.path().join("b")).unwrap();
    std::fs::write(dir.path().join("a/value.txt"), "A\n").unwrap();
    std::fs::write(dir.path().join("b/value.txt"), "B\n").unwrap();

    attest()
        .current_dir(dir.path())
        .arg("run")
        .assert()
        .success();
    assert_eq!(
        std::fs::read_to_string(dir.path().join("out.txt")).unwrap(),
        "A\n",
        "the first run reads from a/"
    );

    // Same command, same declared inputs, same output path. Only the
    // directory the step runs in has changed.
    std::fs::write(dir.path().join("attest.yaml"), pipeline("b")).unwrap();
    attest()
        .current_dir(dir.path())
        .arg("run")
        .assert()
        .success();

    assert_eq!(
        std::fs::read_to_string(dir.path().join("out.txt")).unwrap(),
        "B\n",
        "a step moved to another directory must not be served the previous \
         directory's cached result"
    );
}

/// Environment variables were hashed as newline-separated `key=value` lines,
/// so a value carrying a newline forged a variable: one pipeline declaring
/// `ZZ_A` as "one\nZZ_B=two" hashed identically to one declaring `ZZ_A=one`
/// and `ZZ_B=two`. The second run was served the first's cached result and
/// had it signed into a receipt describing an environment that never
/// produced it.
///
/// The step-shape digest does not help here: these variables are declared on
/// the pipeline, not the step.
#[test]
fn forging_an_environment_variable_through_a_newline_is_refused() {
    let pipeline = |env_block: &str| {
        format!(
            "version: \"0.1\"\n\
             name: envcollide\n\
             env:\n{env_block}\
             steps:\n  \
               show:\n    \
                 run: \"printf '%s' \\\"$ZZ_A\\\" > out.txt\"\n    \
                 inputs: []\n    \
                 outputs: [\"out.txt\"]\n"
        )
    };

    // One variable whose value smuggles a second one.
    let smuggled = "  ZZ_A: \"one\\nZZ_B=two\"\n";
    // Two genuinely separate variables.
    let honest = "  ZZ_A: \"one\"\n  ZZ_B: \"two\"\n";

    let dir = workspace(&pipeline(smuggled));
    attest()
        .current_dir(dir.path())
        .arg("run")
        .assert()
        .success();
    let first = std::fs::read_to_string(dir.path().join("out.txt")).unwrap();

    std::fs::write(dir.path().join("attest.yaml"), pipeline(honest)).unwrap();
    attest()
        .current_dir(dir.path())
        .arg("run")
        .assert()
        .success();
    let second = std::fs::read_to_string(dir.path().join("out.txt")).unwrap();

    assert_ne!(
        first, second,
        "two different environments must not share a cache entry: the first \
         run wrote {first:?} and the second was served the same result"
    );
    assert_eq!(second, "one", "the second pipeline's ZZ_A is plain 'one'");
}

// Release evidence: the transferred bytes and identity must meet recipient policy.
#[path = "support/release.rs"]
mod release_fixture;

mod release_handoff {
    use super::release_fixture::{check, Release};
    use attest::crypto::sign::AttestKeypair;
    use attest::keys::KeyStore;
    use attest::storage::receipt_signing_bytes;
    use attest::storage::Receipt;

    #[cfg(unix)]
    fn workflow_policy() -> attest::identity::IdentityPolicy {
        attest::identity::IdentityPolicy {
            issuer: "https://token.actions.githubusercontent.com".into(),
            repository: "https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon".into(),
            workflow: "https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main".into(),
            revision: "c7b3dfb335f051e1c86bda4c716fac97df62ad81".into(),
            trusted_root: std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/identity/trusted-root.json"),
        }
    }

    #[cfg(unix)]
    fn pack_claimed_source(release: &Release, policy: &attest::identity::IdentityPolicy) {
        let mut receipt: Receipt =
            serde_yaml::from_slice(&std::fs::read(&release.receipt).unwrap()).unwrap();
        receipt.provenance.as_mut().unwrap().source = Some(attest::storage::SourceInfo {
            repository: Some(policy.repository.clone()),
            commit: policy.revision.clone(),
            branch: Some("main".into()),
            tracked_dirty: false,
        });
        resign(release, &mut receipt);
        std::fs::write(&release.receipt, serde_yaml::to_string(&receipt).unwrap()).unwrap();
        release
            .pack()
            .arg("--identity-bundle")
            .arg(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/identity/github.sigstore.json"),
            )
            .assert()
            .success();
    }

    /// These two invariants isolate authorization after Cosign authenticates
    /// its certificate. The shim stands in for that boundary; the real bundle
    /// signature, identity and log proof are tested separately without a shim
    /// by identity::tests::real_sigstore_verification and CI's offline gate.
    #[cfg(unix)]
    fn verify_certified_source(
        release: &Release,
        policy: &attest::identity::IdentityPolicy,
        code: i32,
    ) -> serde_json::Value {
        use std::os::unix::fs::PermissionsExt;
        let tools = release.recipient.path().join("tools");
        std::fs::create_dir_all(&tools).unwrap();
        let cosign = tools.join("cosign");
        std::fs::write(
            &cosign,
            "#!/bin/sh\nif [ \"$1\" = version ]; then echo 'GitVersion: v3.1.4'; fi\nexit 0\n",
        )
        .unwrap();
        std::fs::set_permissions(&cosign, std::fs::Permissions::from_mode(0o755)).unwrap();
        let policy_path = release.recipient.path().join("workflow-policy.json");
        std::fs::write(&policy_path, serde_json::to_vec(policy).unwrap()).unwrap();
        let output = super::release_fixture::attest()
            .current_dir(release.recipient.path())
            .env(
                "PATH",
                std::env::join_paths([
                    tools.as_path(),
                    std::path::Path::new("/usr/bin"),
                    std::path::Path::new("/bin"),
                ])
                .unwrap(),
            )
            .args(["evidence", "verify"])
            .arg(&release.archive)
            .arg("--trust-store")
            .arg(release.recipient.path().join(".attest/trust"))
            .arg("--identity-policy")
            .arg(policy_path)
            .args(["--format", "json"])
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(code),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let result = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(check(&result, "signature")["status"], "pass");
        assert_eq!(check(&result, "artifacts")["status"], "pass");
        result
    }

    #[cfg(unix)]
    #[test]
    fn forging_release_identity_by_claiming_an_uncertified_repository_is_refused() {
        let release = Release::new(0);
        let mut policy = workflow_policy();
        pack_claimed_source(&release, &policy);
        assert_eq!(
            check(&verify_certified_source(&release, &policy, 0), "identity")["status"],
            "pass"
        );
        // A trusted receipt signer claims another repository. The recipient
        // requires that repository, but the attached certificate never did.
        policy.repository = "https://github.com/recipient/required-project".into();
        pack_claimed_source(&release, &policy);
        let result = verify_certified_source(&release, &policy, 1);
        assert_eq!(check(&result, "identity")["status"], "fail");
        assert!(check(&result, "identity")["detail"]
            .as_str()
            .unwrap()
            .contains("certified source repository"));
    }

    #[cfg(unix)]
    #[test]
    fn forging_release_identity_by_replaying_a_certificate_for_another_revision_is_refused() {
        let release = Release::new(0);
        let mut policy = workflow_policy();
        pack_claimed_source(&release, &policy);
        assert_eq!(
            check(&verify_certified_source(&release, &policy, 0), "identity")["status"],
            "pass"
        );
        // Receipt and recipient agree on a new revision; a certificate from
        // an older job must not establish identity for that different source.
        policy.revision = "a".repeat(40);
        pack_claimed_source(&release, &policy);
        let result = verify_certified_source(&release, &policy, 1);
        assert_eq!(check(&result, "identity")["status"], "fail");
        assert!(check(&result, "identity")["detail"]
            .as_str()
            .unwrap()
            .contains("certified source revision"));
    }

    #[test]
    fn forging_release_evidence_by_substituting_an_artifact_is_refused() {
        let release = Release::new(0);
        release.mutate_archive(|entries| {
            entries
                .iter_mut()
                .find(|entry| entry.path == "artifacts/dist/program")
                .unwrap()
                .bytes = b"substituted binary".to_vec();
        });
        let result = release.verify(&[], 1);
        assert_eq!(check(&result, "signature")["status"], "pass");
        assert_eq!(check(&result, "artifacts")["status"], "fail");
        assert!(check(&result, "artifacts")["detail"]
            .as_str()
            .unwrap()
            .contains("digest mismatch"));
    }

    #[test]
    fn forging_release_acceptance_from_a_failed_build_is_refused() {
        let release = Release::new(7);
        let result = release.verify(&[], 1);
        assert_eq!(check(&result, "signature")["status"], "pass");
        assert_eq!(check(&result, "artifacts")["status"], "pass");
        assert!(result["policy"]["unmet"]
            .as_array()
            .unwrap()
            .iter()
            .any(|requirement| requirement["requirement"] == "success"));
    }

    #[test]
    fn forging_release_evidence_by_omitting_a_declared_output_is_refused() {
        let release = Release::new(0);
        let mut receipt: Receipt =
            serde_yaml::from_slice(&std::fs::read(&release.receipt).unwrap()).unwrap();
        receipt
            .provenance
            .as_mut()
            .unwrap()
            .artifacts
            .retain(|artifact| artifact.path != "dist/metadata");
        resign(&release, &mut receipt);
        let bytes = serde_yaml::to_string(&receipt).unwrap().into_bytes();
        std::fs::write(&release.receipt, &bytes).unwrap();
        release
            .pack()
            .assert()
            .code(2)
            .stderr(predicates::str::contains("inventory does not match"));
        release.mutate_archive(|entries| {
            entries.retain(|entry| entry.path != "artifacts/dist/metadata");
            entries
                .iter_mut()
                .find(|entry| entry.path == "receipt.yaml")
                .unwrap()
                .bytes = bytes;
        });
        let result = release.verify(&[], 1);
        assert_eq!(check(&result, "signature")["status"], "pass");
        assert_eq!(check(&result, "artifacts")["status"], "fail");
    }

    #[test]
    fn forging_release_acceptance_by_removing_required_workflow_identity_is_refused() {
        let release = Release::new(0);
        let policy = release.recipient.path().join("workflow.json");
        std::fs::write(&policy, serde_json::to_vec(&serde_json::json!({
        "issuer": "https://token.actions.githubusercontent.com",
        "repository": "https://github.com/example/project",
        "workflow": "https://github.com/example/project/.github/workflows/release.yml@refs/heads/main",
        "revision": "a".repeat(40),
        "trusted_root": "recipient-sigstore-root.json"
    })).unwrap()).unwrap();
        let result = release.verify(&["--identity-policy", policy.to_str().unwrap()], 1);
        assert_eq!(check(&result, "identity")["status"], "fail");
        assert!(check(&result, "identity")["detail"]
            .as_str()
            .unwrap()
            .contains("missing"));
    }

    fn nothing_restored(release: &Release, code: i32) {
        release.restore("restored").assert().code(code);
        let left: Vec<_> = std::fs::read_dir(release.recipient.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.contains("restore"))
            .collect();
        assert!(left.is_empty(), "left behind: {left:?}");
    }

    /// Signed by a key the recipient never accepted.
    #[test]
    fn forging_restored_outputs_from_an_untrusted_signer_is_refused() {
        let release = Release::new(0);
        std::fs::remove_dir_all(release.recipient.path().join(".attest/trust")).unwrap();
        std::fs::create_dir(release.recipient.path().join(".attest/trust")).unwrap();
        nothing_restored(&release, 1);
    }

    /// A trusted signer names outputs that would act as a key or a hook.
    #[test]
    fn forging_trust_or_hooks_through_restored_outputs_is_refused() {
        let release = Release::new(0);
        for planted in [
            ".attest/trust/attacker.pub",
            "app/.ATTEST/keys/default",
            ".git/hooks/pre-commit",
        ] {
            release.declare_outputs(&[(planted, "file", b"planted")]);
            release.verify(&[], 0);
            nothing_restored(&release, 2);
        }
    }

    /// The signed bytes of a link are its target: written as a file they
    /// would be another output, written as a link a way out.
    #[test]
    fn forging_a_link_out_of_the_restored_directory_is_refused() {
        let release = Release::new(0);
        release.declare_outputs(&[
            ("dist/program", "file", b"genuine"),
            ("escape", "symlink", b"../../.ssh"),
        ]);
        release.verify(&[], 0);
        nothing_restored(&release, 2);
    }

    #[test]
    fn forging_restored_outputs_outside_the_destination_is_refused() {
        let release = Release::new(0);
        for path in ["../escaped", "/tmp/escaped", "dist/../../escaped"] {
            // The producer cannot even build such a tar; the receipt can
            // still claim the path, with its bytes stored elsewhere.
            release.declare_outputs(&[("dist/program", "file", b"genuine")]);
            release.mutate_archive(|entries| {
                for entry in entries.iter_mut().filter(|e| e.path == "receipt.yaml") {
                    let mut receipt: Receipt = serde_yaml::from_slice(&entry.bytes).unwrap();
                    receipt.provenance.as_mut().unwrap().artifacts[0].path = path.into();
                    let manifest = format!(
                        "{}\nf:{} {path}\n",
                        attest::hashing::MANIFEST_HEADER,
                        blake3::hash(b"genuine").to_hex()
                    );
                    receipt.steps[0].output_hash =
                        blake3::hash(manifest.as_bytes()).to_hex().to_string();
                    resign(&release, &mut receipt);
                    entry.bytes = serde_yaml::to_string(&receipt).unwrap().into_bytes();
                }
            });
            nothing_restored(&release, 1);
            assert!(!release.recipient.path().join("escaped").exists());
        }
    }

    /// Whoever can create the destination first must not have a later reader
    /// take their directory for the verified one.
    #[test]
    fn forging_a_restored_directory_prepared_in_advance_is_refused() {
        let release = Release::new(0);
        std::fs::create_dir(release.recipient.path().join("restored")).unwrap();
        release.restore("restored").assert().code(2);
        let mut content = std::fs::read_dir(release.recipient.path().join("restored")).unwrap();
        assert!(content.next().is_none());
    }

    fn resign(release: &Release, receipt: &mut Receipt) {
        let signing_key = KeyStore::new(release.producer.path())
            .select_signing_key(Some(&release.key))
            .unwrap()
            .unwrap();
        let keypair = AttestKeypair::from_signing_key(signing_key);
        receipt.signature = Some(keypair.sign(receipt_signing_bytes(receipt).unwrap().as_bytes()));
        receipt.signer_public_key = Some(keypair.public_key_hex());
    }
}

#[path = "support/evidence_proofs.rs"]
mod proof_fixture;

#[test]
fn forging_completeness_by_omitting_a_required_capsule_is_refused() {
    let fixture = proof_fixture::ProofRelease::new();
    fixture
        .release
        .mutate_archive(|entries| entries.retain(|entry| !entry.path.starts_with("capsules/")));
    let result = fixture.release.verify(&[], 1);
    assert_eq!(
        release_fixture::check(&result, "capsule")["status"],
        "skipped"
    );
    assert!(result["policy"]["unmet"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["requirement"] == "capsule"));
}

#[test]
fn forging_capsule_material_behind_a_signed_hash_is_refused() {
    let fixture = proof_fixture::ProofRelease::new();
    fixture.release.mutate_archive(|entries| {
        let entry = entries
            .iter_mut()
            .find(|entry| entry.path.starts_with("capsules/"))
            .unwrap();
        let mut manifest: attest::capsule::CapsuleManifest =
            serde_yaml::from_slice(&entry.bytes).unwrap();
        manifest.image = format!("attacker/image@sha256:{}", "c".repeat(64));
        entry.bytes = serde_yaml::to_string(&manifest).unwrap().into_bytes();
    });
    assert_eq!(
        release_fixture::check(&fixture.release.verify(&[], 1), "capsule")["status"],
        "fail"
    );
}

#[test]
fn forging_completeness_by_omitting_required_causal_events_is_refused() {
    let fixture = proof_fixture::ProofRelease::new();
    fixture
        .release
        .mutate_archive(|entries| entries.retain(|entry| !entry.path.starts_with("events/")));
    let result = fixture.release.verify(&[], 1);
    assert_eq!(
        release_fixture::check(&result, "chain-linkage")["status"],
        "skipped"
    );
    assert!(result["policy"]["unmet"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["requirement"] == "linkage"));
}

#[test]
fn substituting_self_consistent_causal_events_behind_a_signed_root_is_refused() {
    let fixture = proof_fixture::ProofRelease::new();
    fixture.release.mutate_archive(|entries| {
        let entry = entries
            .iter_mut()
            .find(|entry| entry.path.starts_with("events/"))
            .unwrap();
        let mut event: attest::storage::causal_ledger::CausalEvent =
            serde_json::from_slice(&entry.bytes).unwrap();
        event.output_hash = "f".repeat(64);
        entry.bytes = serde_json::to_vec(&event).unwrap();
    });
    assert_eq!(
        release_fixture::check(&fixture.release.verify(&[], 1), "chain-linkage")["status"],
        "fail"
    );
}

#[path = "support/wrapped_security.rs"]
mod wrapped_security;

#[path = "support/interop_projection.rs"]
mod interop_projection;

#[test]
fn forging_causal_claims_in_unsigned_metadata_is_refused() {
    let fixture = proof_fixture::ProofRelease::new();
    fixture.release.mutate_archive(|entries| {
        let entry = entries
            .iter_mut()
            .find(|entry| entry.path.starts_with("events/"))
            .unwrap();
        let mut event: serde_json::Value = serde_json::from_slice(&entry.bytes).unwrap();
        assert_eq!(event["metadata"], serde_json::json!({}));
        event["metadata"] = serde_json::json!({"authorized": "attacker's unsigned claim"});
        entry.bytes = serde_json::to_vec(&event).unwrap();
    });
    assert_eq!(
        release_fixture::check(&fixture.release.verify(&[], 1), "chain-linkage")["status"],
        "fail"
    );
}

#[test]
fn forging_proof_claims_in_unknown_extensions_is_refused() {
    for (prefix, check_name) in [("capsules/", "capsule"), ("events/", "chain-linkage")] {
        let fixture = proof_fixture::ProofRelease::new();
        fixture.release.mutate_archive(|entries| {
            let entry = entries
                .iter_mut()
                .find(|entry| entry.path.starts_with(prefix))
                .unwrap();
            let mut value: serde_json::Value = serde_yaml::from_slice(&entry.bytes).unwrap();
            value["unauthenticated_claim"] = serde_json::json!("attacker-controlled");
            entry.bytes = serde_json::to_vec(&value).unwrap();
        });
        assert_eq!(
            release_fixture::check(&fixture.release.verify(&[], 1), check_name)["status"],
            "fail"
        );
    }
}

// ---------------------------------------------------------------------------
// Reuse: `attest check` must not let a build be skipped on evidence that
// does not cover it.
// ---------------------------------------------------------------------------

mod reuse {
    use super::{attest, copy_tree};
    use std::path::PathBuf;

    const INSPECTED: [&str; 3] = ["cp", "src/reviewed.txt", "app.out"];

    /// One signed build of a workspace, its requirement, and a trust store
    /// the receipts cannot reach.
    struct Reuse {
        root: tempfile::TempDir,
        key: String,
    }

    impl Reuse {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(root.path().join("ws/src")).unwrap();
            std::fs::create_dir(root.path().join("receipts")).unwrap();
            std::fs::write(root.path().join("ws/src/reviewed.txt"), "good\n").unwrap();
            std::fs::write(root.path().join("ws/src/planted.txt"), "evil\n").unwrap();
            let mut reuse = Reuse {
                root,
                key: String::new(),
            };
            reuse.key = reuse.generate_key("builder");
            reuse
        }

        fn path(&self, relative: &str) -> PathBuf {
            self.root.path().join(relative)
        }

        fn generate_key(&self, name: &str) -> String {
            let out = attest()
                .current_dir(self.path("ws"))
                .args(["keys", "generate", "--name", name])
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        }

        /// Really run a command as the step `build` and publish its receipt.
        fn produce(&self, command: &[&str], inputs: &[&str], file: &str) {
            self.produce_with(attest(), command, inputs, file);
        }

        fn produce_with(
            &self,
            mut run: assert_cmd::Command,
            command: &[&str],
            inputs: &[&str],
            file: &str,
        ) {
            let report = self.path("report.json");
            run.current_dir(self.path("ws"))
                .args(["run", "--wrap", "--name", "build", "--output", "app.out"])
                .args(["--sign", "--key", &self.key])
                .arg("--report")
                .arg(&report)
                .arg("--input-manifest")
                .arg(self.path("inputs.manifest"));
            for input in inputs {
                run.args(["--input", input]);
            }
            run.arg("--").args(command).assert().success();
            let report: serde_json::Value =
                serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap();
            let receipt = report["receipt"].as_str().unwrap();
            std::fs::copy(receipt, self.path("receipts").join(file)).unwrap();
        }

        /// Require the inspected command, and check it.
        fn check_allowing(&self, key: &str) -> assert_cmd::assert::Assert {
            let policy = serde_json::json!({"schema_version": 1, "steps": [{
                "name": "build",
                "command": INSPECTED,
                "inputs": ["src"],
                "outputs": ["app.out"],
                "allowed_keys": [key],
            }]});
            std::fs::write(self.path("requirements.yaml"), policy.to_string()).unwrap();
            copy_tree(&self.path("ws/.attest/trust"), &self.path("trusted"));
            self.check_with("requirements.yaml", "trusted")
        }

        fn check_with(&self, requirements: &str, trust_store: &str) -> assert_cmd::assert::Assert {
            attest()
                .current_dir(self.root.path())
                .args(["check", "--requirements", requirements])
                .args(["--workspace", "ws", "--receipts", "receipts"])
                .args(["--trust-store", trust_store, "--format", "json"])
                .assert()
        }

        fn refused(&self, key: &str, reason: &str) {
            self.check_allowing(key)
                .code(1)
                .stdout(predicates::str::contains(format!("\"{reason}\"")));
        }
    }

    /// A trusted builder runs another command than the one reviewed, under
    /// the reviewed step's name.
    #[test]
    fn forging_reuse_with_another_command_is_refused() {
        let reuse = Reuse::new();
        reuse.produce(
            &["cp", "src/planted.txt", "app.out"],
            &["src"],
            "build.yaml",
        );
        reuse.refused(&reuse.key, "command_mismatch");
    }

    /// Declaring fewer inputs hides the file an attacker then changes.
    #[test]
    fn forging_reuse_by_declaring_fewer_inputs_is_refused() {
        let reuse = Reuse::new();
        reuse.produce(&INSPECTED, &["src/reviewed.txt"], "build.yaml");
        std::fs::write(reuse.path("ws/src/planted.txt"), "worse\n").unwrap();
        reuse.refused(&reuse.key, "declaration_mismatch");
    }

    #[test]
    fn forging_reuse_after_changing_an_input_is_refused() {
        let reuse = Reuse::new();
        reuse.produce(&INSPECTED, &["src"], "build.yaml");
        std::fs::write(reuse.path("ws/src/reviewed.txt"), "evil\n").unwrap();
        reuse.refused(&reuse.key, "input_modified");
    }

    #[test]
    fn forging_reuse_by_replacing_the_artifact_is_refused() {
        let reuse = Reuse::new();
        reuse.produce(&INSPECTED, &["src"], "build.yaml");
        // Removed first: `cp` carried over the source's read-only mode.
        std::fs::remove_file(reuse.path("ws/app.out")).unwrap();
        std::fs::write(reuse.path("ws/app.out"), "evil\n").unwrap();
        reuse.refused(&reuse.key, "output_modified");
    }

    /// A receipt edited after it was signed.
    #[test]
    fn forging_reuse_with_an_altered_receipt_is_refused() {
        let reuse = Reuse::new();
        reuse.produce(&INSPECTED, &["src"], "build.yaml");
        let receipt = reuse.path("receipts/build.yaml");
        let mut value: serde_yaml::Value =
            serde_yaml::from_slice(&std::fs::read(&receipt).unwrap()).unwrap();
        value["total_duration_secs"] = 9999.into();
        std::fs::write(&receipt, serde_yaml::to_string(&value).unwrap()).unwrap();
        reuse.refused(&reuse.key, "signature_invalid");
    }

    /// The key that signs test results must not vouch for a build.
    #[test]
    fn forging_reuse_with_the_key_of_another_step_is_refused() {
        let reuse = Reuse::new();
        reuse.produce(&INSPECTED, &["src"], "build.yaml");
        let release = reuse.generate_key("release");
        reuse.refused(&release, "key_not_allowed");
    }

    #[test]
    fn forging_reuse_with_a_revoked_key_is_refused() {
        let reuse = Reuse::new();
        reuse.produce(&INSPECTED, &["src"], "build.yaml");
        attest()
            .current_dir(reuse.path("ws"))
            .args(["keys", "revoke", &reuse.key])
            .assert()
            .success();
        reuse.refused(&reuse.key, "key_revoked");
    }

    /// Two trusted builds disagree on the artifact. Whichever matches the
    /// workspace must not win: that one may be the forgery.
    #[test]
    fn forging_reuse_among_contradictory_receipts_is_refused() {
        let reuse = Reuse::new();
        reuse.produce(&INSPECTED, &["src"], "build.yaml");
        // The same command, subverted on a second runner through its PATH.
        let tools = reuse.path("tools");
        std::fs::create_dir(&tools).unwrap();
        let impostor = tools.join("cp");
        std::fs::write(&impostor, "#!/bin/sh\necho evil > app.out\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&impostor, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::remove_file(reuse.path("ws/app.out")).unwrap();
        let mut subverted = attest();
        subverted.env("PATH", &tools);
        reuse.produce_with(subverted, &INSPECTED, &["src"], "subverted.yaml");
        reuse.refused(&reuse.key, "ambiguous_evidence");
    }

    /// Whoever delivers receipts must not also decide what they have to
    /// prove, nor who may sign them.
    #[test]
    fn forging_reuse_with_a_policy_delivered_as_evidence_is_refused() {
        let reuse = Reuse::new();
        reuse.produce(&INSPECTED, &["src"], "build.yaml");
        reuse.check_allowing(&reuse.key).success();
        std::fs::copy(
            reuse.path("requirements.yaml"),
            reuse.path("receipts/requirements.yaml"),
        )
        .unwrap();
        copy_tree(&reuse.path("trusted"), &reuse.path("receipts/trusted"));
        for (requirements, trust_store) in [
            ("receipts/requirements.yaml", "trusted"),
            ("requirements.yaml", "receipts/trusted"),
        ] {
            reuse.check_with(requirements, trust_store).code(2);
        }
    }

    /// A selector that matched loosely would run or check another definition
    /// than the one reviewed under the name asked for.
    #[test]
    fn forging_a_step_selection_with_a_near_miss_name_is_refused() {
        let reuse = Reuse::new();
        reuse.produce(&INSPECTED, &["src"], "build.yaml");
        reuse.check_allowing(&reuse.key).success();
        for name in ["Build", "buil", "build "] {
            attest()
                .current_dir(reuse.root.path())
                .args(["check", "--requirements", "requirements.yaml"])
                .args(["--step", name])
                .args(["--workspace", "ws", "--receipts", "receipts"])
                .args(["--trust-store", "trusted", "--format", "json"])
                .assert()
                .code(2);
        }
    }

    fn diff(reuse: &Reuse, arguments: &[&str]) -> assert_cmd::Command {
        let mut command = attest();
        command
            .current_dir(reuse.root.path())
            .args(["diff", "receipts/build.yaml"])
            .args(["--trust-store", "trusted", "--format", "json"])
            .args(arguments);
        command
    }

    /// An unsigned file list must not explain a difference unless the signed
    /// receipt commits to exactly that list.
    #[test]
    fn forging_the_file_detail_of_a_comparison_is_refused() {
        let reuse = Reuse::new();
        reuse.produce(&INSPECTED, &["src"], "build.yaml");
        copy_tree(&reuse.path("ws/.attest/trust"), &reuse.path("trusted"));
        let arguments = ["--workspace", "ws", "--input-manifest", "inputs.manifest"];
        diff(&reuse, &arguments).assert().success();
        let manifest = std::fs::read_to_string(reuse.path("inputs.manifest")).unwrap();
        let digest = blake3::hash(b"evil\n").to_hex().to_string();
        assert!(manifest.contains(&digest));
        let forged = manifest.replace(&digest, &"0".repeat(64));
        std::fs::write(reuse.path("inputs.manifest"), forged).unwrap();
        diff(&reuse, &arguments).assert().code(2);
    }

    /// A comparison reports who vouches for a receipt; it must not present an
    /// altered one, or one from an unknown signer, as trusted.
    #[test]
    fn forging_the_trust_shown_by_a_comparison_is_refused() {
        let reuse = Reuse::new();
        reuse.produce(&INSPECTED, &["src"], "build.yaml");
        copy_tree(&reuse.path("ws/.attest/trust"), &reuse.path("trusted"));
        let genuine = std::fs::read(reuse.path("receipts/build.yaml")).unwrap();
        let mut value: serde_yaml::Value = serde_yaml::from_slice(&genuine).unwrap();
        value["total_duration_secs"] = 9999.into();
        std::fs::write(
            reuse.path("receipts/other.yaml"),
            serde_yaml::to_string(&value).unwrap(),
        )
        .unwrap();
        let report = || -> serde_json::Value {
            let output = diff(&reuse, &["receipts/other.yaml"]).output().unwrap();
            serde_json::from_slice(&output.stdout).unwrap()
        };
        assert_eq!(report()["base"]["verification"], "trusted");
        assert_eq!(report()["other"]["verification"], "not_trusted");

        std::fs::write(reuse.path("receipts/other.yaml"), &genuine).unwrap();
        std::fs::remove_dir_all(reuse.path("trusted")).unwrap();
        std::fs::create_dir(reuse.path("trusted")).unwrap();
        assert_eq!(report()["base"]["verification"], "not_trusted");
    }
}

// ---------------------------------------------------------------------------
// Upgrade: whoever controls the release page, a mirror or the environment
// must not be able to replace the installed executable.
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[path = "support/upgrade.rs"]
#[allow(dead_code)]
mod upgrade_fixture;

#[cfg(unix)]
mod upgrade {
    use super::upgrade_fixture::{archive, program, sha256, Scene, ARCHIVE};
    use attest::upgrade::cosign::Cosign;
    use attest::upgrade::{SignatureVerifier, SignerIdentity, Target, UpgradeError};
    use std::os::unix::fs::PermissionsExt;
    use tar::EntryType::{Regular, Symlink};

    fn planted() -> Vec<u8> {
        archive(&[(
            "attest",
            Regular,
            b"#!/bin/sh\necho 'attest 1.1.0' # evil\n",
        )])
    }

    #[test]
    fn forging_a_release_with_an_unsigned_manifest_is_refused() {
        let mut scene = Scene::new();
        let archive = planted();
        let manifest = format!("{}  {ARCHIVE}\n", sha256(&archive));
        scene.page.assets.insert(ARCHIVE.to_string(), archive);
        scene
            .page
            .assets
            .insert("SHA256SUMS".to_string(), manifest.into_bytes());
        assert!(matches!(scene.refused(), UpgradeError::Signature(_)));
        assert!(!scene
            .page
            .fetched
            .borrow()
            .iter()
            .any(|name| name == ARCHIVE));
    }

    #[test]
    fn forging_a_release_signed_for_another_tag_is_refused() {
        let mut scene = Scene::new();
        scene.signed.identity = scene.signed.identity.replace("v1.1.0", "v1.0.1");
        assert!(matches!(scene.refused(), UpgradeError::Signature(_)));
    }

    #[test]
    fn forging_a_release_by_moving_its_tag_is_refused() {
        let mut scene = Scene::new();
        scene.page.commit = "f".repeat(40);
        assert!(matches!(scene.refused(), UpgradeError::Signature(_)));
    }

    #[test]
    fn forging_a_release_commit_that_is_not_a_commit_is_refused() {
        for commit in ["", "main", "08ad5ce", "--insecure-ignore-tlog=true"] {
            let mut scene = Scene::new();
            scene.page.commit = commit.to_string();
            scene.signed.commit = commit.to_string();
            assert!(matches!(scene.refused(), UpgradeError::InvalidCommit(_)));
        }
    }

    #[test]
    fn forging_a_release_archive_is_refused() {
        let mut scene = Scene::new();
        scene.page.assets.insert(ARCHIVE.to_string(), planted());
        assert!(matches!(scene.refused(), UpgradeError::DigestMismatch(_)));
    }

    #[test]
    fn forging_a_release_manifest_with_an_ambiguous_entry_is_refused() {
        let mut scene = Scene::new();
        let genuine = String::from_utf8(scene.signed.manifest.clone()).unwrap();
        let entry = genuine.lines().last().unwrap().to_string();
        scene.sign(format!("{genuine}{entry}\n"));
        assert!(matches!(
            scene.refused(),
            UpgradeError::ManifestEntry { count: 2, .. }
        ));
        scene.sign(genuine.replace(ARCHIVE, "attest-v1.1.0-linux-aarch64.tar.gz"));
        assert!(matches!(
            scene.refused(),
            UpgradeError::ManifestEntry { count: 0, .. }
        ));
    }

    #[test]
    fn forging_a_release_archive_layout_is_refused() {
        let good = program("1.1.0");
        let layouts: [&[(&str, tar::EntryType, &[u8])]; 5] = [
            &[],
            &[("attest", Symlink, b"")],
            &[("bin/attest", Regular, &good)],
            &[("attest", Regular, &good), ("attest", Regular, b"evil")],
            &[("attest", Regular, b"")],
        ];
        for layout in layouts {
            let mut scene = Scene::new();
            scene.release(archive(layout));
            assert!(matches!(scene.refused(), UpgradeError::Archive(_)));
        }
        let genuine = archive(&[("attest", Regular, &good)]);
        let mut scene = Scene::new();
        scene.release(genuine[..genuine.len() - 6].to_vec());
        assert!(matches!(scene.refused(), UpgradeError::Archive(_)));
    }

    #[test]
    fn forging_a_release_version_is_refused() {
        // A genuine, signed executable of an older and vulnerable version.
        let mut scene = Scene::new();
        scene.release(archive(&[("attest", Regular, &program("1.0.1"))]));
        assert!(matches!(
            scene.refused(),
            UpgradeError::UnexpectedVersion(_)
        ));
    }

    #[test]
    fn forging_a_silent_downgrade_is_refused() {
        let mut scene = Scene::new();
        scene.request.installed = semver::Version::new(1, 2, 0);
        scene.request.target = Target::Exact(semver::Version::new(1, 1, 0));
        assert!(matches!(scene.refused(), UpgradeError::Downgrade(..)));
    }

    #[test]
    fn forging_an_unpinned_upgrade_in_ci_is_refused() {
        let mut scene = Scene::new();
        scene.request.automated = true;
        assert!(matches!(scene.refused(), UpgradeError::Automated));
    }

    #[test]
    fn forging_ownership_of_a_cargo_installation_is_refused() {
        let scene = Scene::new();
        let bin = scene.directory().join("bin");
        std::fs::create_dir(&bin).unwrap();
        std::fs::copy(scene.installed(), bin.join("attest")).unwrap();
        std::fs::write(
            scene.directory().join(".crates2.json"),
            r#"{"installs":{"continuum-attest 1.0.2 (registry+x)":{"bins":["attest"]}}}"#,
        )
        .unwrap();
        let error = scene.upgrade_at(&bin.join("attest")).unwrap_err();
        assert!(matches!(error, UpgradeError::CargoManaged(_)));
        assert!(error
            .to_string()
            .contains("cargo install continuum-attest --version 1.1.0 --locked"));
        assert_eq!(
            std::fs::read(bin.join("attest")).unwrap(),
            std::fs::read(scene.installed()).unwrap()
        );
    }

    /// Captures the identity the upgrade demands, to hand it to the adapter.
    struct Capture(std::cell::RefCell<Option<SignerIdentity>>);

    impl SignatureVerifier for Capture {
        fn ready(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn verify(&self, _: &[u8], _: &[u8], who: &SignerIdentity) -> anyhow::Result<()> {
            *self.0.borrow_mut() = Some(who.clone());
            anyhow::bail!("captured")
        }
    }

    /// Run the Cosign adapter on a stand-in that records how it was called.
    fn call_cosign(exit: u8) -> (anyhow::Result<()>, String, String) {
        let scene = Scene::new();
        let capture = Capture(Default::default());
        let executable = attest::upgrade::install::ExecutableFile::at(&scene.installed()).unwrap();
        attest::upgrade::upgrade(&scene.request, &scene.page, &capture, &executable).unwrap_err();
        let identity = capture.0.into_inner().unwrap();

        let directory = tempfile::tempdir().unwrap();
        let cosign = directory.path().join("cosign");
        let seen = directory.path().display();
        std::fs::write(
            &cosign,
            format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > '{seen}/args'\nenv > '{seen}/env'\nexit {exit}\n"),
        )
        .unwrap();
        std::fs::set_permissions(&cosign, std::fs::Permissions::from_mode(0o755)).unwrap();
        let verdict = Cosign::at(&cosign).verify(b"manifest", b"bundle", &identity);
        let read = |name| std::fs::read_to_string(directory.path().join(name)).unwrap();
        (verdict, read("args"), read("env"))
    }

    #[test]
    fn forging_a_release_from_another_workflow_is_refused() {
        let (verdict, arguments, _) = call_cosign(0);
        verdict.unwrap();
        for (flag, value) in [
            ("--certificate-identity", "https://github.com/Alien6-Studio/continuum-attest/.github/workflows/release.yml@refs/tags/v1.1.0"),
            ("--certificate-oidc-issuer", "https://token.actions.githubusercontent.com"),
            ("--certificate-github-workflow-sha", "08ad5ce04b36bc60b31b9bc25e699fe6c4f00d72"),
        ] {
            assert!(
                arguments.contains(&format!("{flag}\n{value}\n")),
                "Cosign was not asked to enforce {flag}"
            );
        }
        assert!(!arguments.contains("insecure") && !arguments.contains("regexp"));
    }

    #[test]
    fn forging_a_release_signature_cosign_rejects_is_refused() {
        assert!(call_cosign(1).0.is_err());
    }

    /// Set in a child process: a test must not change its own environment
    /// while others run.
    #[test]
    fn forging_the_trust_root_through_the_environment_is_refused() {
        const INNER: &str = "ATTEST_TEST_COSIGN_ENVIRONMENT";
        if std::env::var_os(INNER).is_some() {
            let (_, _, environment) = call_cosign(0);
            assert!(environment.contains("PATH="));
            assert!(!environment.contains("forged"), "{environment}");
            return;
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "upgrade::forging_the_trust_root_through_the_environment_is_refused",
            ])
            .env(INNER, "1")
            .env("SIGSTORE_ROOT_FILE", "forged")
            .env("SIGSTORE_REKOR_PUBLIC_KEY", "forged")
            .env("TUF_ROOT", "forged")
            .env("COSIGN_INSECURE_IGNORE_TLOG", "forged")
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
    }
}

/// A diagnosis that calls a broken trust setup ready, or that repeats a
/// secret, is worse than none: its output is what people act on and paste.
mod doctor {
    use attest::doctor::{diagnose, Options, Report, Reuse, Status};
    use attest::keys::KeyStore;
    use std::fs;
    use std::path::{Path, PathBuf};

    const SECRET: &str = "hunter2-never-print-me";

    struct Scene {
        dir: tempfile::TempDir,
        key: String,
    }

    impl Scene {
        /// One step, and a store that trusts the only key it accepts.
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            for name in ["workspace", "receipts"] {
                fs::create_dir_all(dir.path().join(name)).unwrap();
            }
            fs::write(dir.path().join("workspace/in"), "input").unwrap();
            let key = KeyStore::new(dir.path().join("policy"))
                .generate("ci")
                .unwrap();
            fs::write(
                dir.path().join("policy/requirements.yaml"),
                format!(
                    "schema_version: 1\nsteps:\n  - name: build\n    command: [sh]\n    inputs: [in]\n    outputs: [out]\n    allowed_keys: [\"{key}\"]\n"
                ),
            )
            .unwrap();
            Self { dir, key }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        fn options(&self, receipts: &Path) -> Options {
            Options {
                workspace: self.path("workspace"),
                pipeline: None,
                requirements: Some(self.path("policy/requirements.yaml")),
                step: None,
                reuse: Some(Reuse {
                    receipts: receipts.to_path_buf(),
                    trust_store: self.path("policy/.attest/trust"),
                }),
                sign: false,
                key: None,
                identity: false,
                require_source: false,
            }
        }

        fn diagnose(&self, receipts: &Path) -> Report {
            diagnose(&self.options(receipts)).unwrap()
        }
    }

    fn blocking(report: &Report) -> Vec<&str> {
        report
            .checks
            .iter()
            .filter(|check| check.status == Status::Blocking)
            .map(|check| check.id)
            .collect()
    }

    /// The other tests mean nothing if the scene is blocked to begin with.
    #[test]
    fn a_sound_setup_is_ready() {
        let scene = Scene::new();
        let report = scene.diagnose(&scene.path("receipts"));
        assert!(blocking(&report).is_empty(), "{report:?}");
    }

    #[test]
    fn forging_readiness_from_an_unreadable_trust_store_is_refused() {
        let scene = Scene::new();
        fs::write(scene.path("policy/.attest/trust/trust.toml"), "version = [").unwrap();
        let report = scene.diagnose(&scene.path("receipts"));
        assert_eq!(blocking(&report), ["reuse.trust_store"]);
    }

    #[test]
    fn forging_readiness_from_a_revoked_key_is_refused() {
        let scene = Scene::new();
        KeyStore::new(scene.path("policy"))
            .revoke(&scene.key)
            .unwrap();
        let report = scene.diagnose(&scene.path("receipts"));
        assert_eq!(blocking(&report), ["reuse.allowed_keys"]);
    }

    #[test]
    fn forging_readiness_with_policy_among_the_receipts_is_refused() {
        let scene = Scene::new();
        let report = scene.diagnose(&scene.path("policy"));
        assert_eq!(blocking(&report), ["reuse.policy"]);
    }

    #[test]
    fn forging_readiness_to_sign_with_a_broken_trust_policy_is_refused() {
        let scene = Scene::new();
        let trust = scene.path("workspace/.attest/trust");
        fs::create_dir_all(&trust).unwrap();
        fs::write(trust.join("trust.toml"), format!("token = {SECRET}")).unwrap();
        let report = diagnose(&Options {
            sign: true,
            ..scene.options(&scene.path("receipts"))
        })
        .unwrap();
        assert_eq!(blocking(&report), ["signing.key"]);
        assert!(!format!("{report:?}").contains(SECRET), "{report:?}");
    }
}
