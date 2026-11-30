//! Revocation applies to signatures made at or after `revoked_at`
//! (trust bundle specification, section 5: only a signature made *before*
//! the revocation can still be judged on its merits).

use attest::keys::{KeyStatus, KeyStore, TrustPolicy};
use attest::storage::{receipt_signing_bytes, Receipt, StepResult};
use attest::utc::UtcTime;
use attest::verify::{verify_receipt_bytes, VerifyOptions};
use attest::AttestKeypair;

fn at(h: u8, m: u8, s: u8) -> UtcTime {
    UtcTime::from_ymd_hms(2026, 6, 1, h, m, s).unwrap()
}

/// Verdict for a receipt stamped `signed` by a key revoked at `revoked`,
/// using the receipt's own timestamp as the signing time.
fn passes(signed: UtcTime, revoked: UtcTime) -> bool {
    let workspace = tempfile::tempdir().unwrap();
    let store = KeyStore::new(workspace.path());
    let key_id = store.generate("boundary").expect("key generated");
    let keypair = AttestKeypair::from_signing_key(
        store
            .select_signing_key(Some(&key_id))
            .expect("key selectable")
            .expect("key present"),
    );
    let mut receipt = Receipt {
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
        timestamp: signed,
        total_duration_secs: 0,
        signature: None,
        signer_public_key: None,
        attest_version: env!("CARGO_PKG_VERSION").to_string(),
        causal_events: Vec::new(),
        causal_chain_hash: None,
        reproducibility: None,
        provenance: None,
        timestamp_token: None,
        isolation: None,
    };
    let bytes = receipt_signing_bytes(&receipt).expect("canonical bytes");
    receipt.signature = Some(keypair.sign(bytes.as_bytes()));
    receipt.signer_public_key = Some(keypair.public_key_hex());

    let trust_dir = store.trust_dir();
    let mut policy = TrustPolicy::load(&trust_dir).expect("policy loads");
    let entry = policy.keys.iter_mut().find(|k| k.id == key_id).unwrap();
    entry.status = KeyStatus::Revoked;
    entry.revoked_at = Some(revoked);
    policy.save(&trust_dir).expect("policy saved");

    let opts = VerifyOptions {
        check_signatures: true,
        recompute: false,
        workspace: workspace.path().to_path_buf(),
        trust_store: Some(trust_dir),
        trust_receipt_timestamp: true,
        now: None,
        policy: Default::default(),
    };
    let yaml = serde_yaml::to_string(&receipt).unwrap();
    verify_receipt_bytes(yaml.as_bytes(), "boundary", &opts)
        .expect("verifies")
        .passed()
}

#[test]
fn a_signature_before_the_revocation_can_pass() {
    assert!(passes(at(12, 0, 0), at(12, 0, 1)));
}

#[test]
fn a_signature_at_the_revocation_instant_fails() {
    assert!(!passes(at(12, 0, 1), at(12, 0, 1)));
}

#[test]
fn a_signature_after_the_revocation_fails() {
    assert!(!passes(at(12, 0, 2), at(12, 0, 1)));
}
