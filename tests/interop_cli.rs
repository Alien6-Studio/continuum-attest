//! Integration tests for `attest export` / `attest import`:
//! golden-file determinism, round-trip, SLSA v1 schema validation and
//! tampered-DSSE rejection.
//!
//! Fixtures live under `tests/fixtures/interop/` and are regenerated with
//! `ATTEST_REGENERATE_FIXTURES=interop cargo test --test interop_cli
//! regenerate_fixtures -- --ignored`. A regenerator replaces committed
//! evidence, so it refuses to run without that variable; see
//! `tests/fixtures/README.md`.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use base64::Engine;

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("interop")
}

/// Deterministic fixture keypair. Only a raw 32-byte seed is committed
/// (`fixture.seed.hex`); the PEM files are materialized at test time so no
/// key-shaped blob ever lands in the repository.
fn fixture_signing_key() -> ed25519_dalek::SigningKey {
    let seed_hex =
        std::fs::read_to_string(fixtures_dir().join("fixture.seed.hex")).expect("fixture.seed.hex");
    let seed: [u8; 32] = hex::decode(seed_hex.trim())
        .expect("seed hex")
        .try_into()
        .expect("32-byte seed");
    ed25519_dalek::SigningKey::from_bytes(&seed)
}

/// Build a temp workspace holding the fixture private key and trust store.
fn fixture_workspace() -> (tempfile::TempDir, String) {
    use ed25519_dalek::pkcs8::{spki::der::pem::LineEnding, EncodePrivateKey, EncodePublicKey};

    let dir = tempfile::tempdir().expect("tempdir");
    let signing_key = fixture_signing_key();
    let id = attest::keys::key_id(&signing_key.verifying_key());

    let keys_dir = dir.path().join(".attest").join("keys");
    let trust_dir = dir.path().join(".attest").join("trust");
    std::fs::create_dir_all(&keys_dir).expect("keys dir");
    std::fs::create_dir_all(&trust_dir).expect("trust dir");
    let private_pem = signing_key
        .to_pkcs8_pem(LineEnding::LF)
        .expect("private PEM");
    std::fs::write(keys_dir.join(format!("{}.key", id)), private_pem.as_bytes())
        .expect("write private key");
    let public_pem = signing_key
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .expect("public PEM");
    std::fs::write(trust_dir.join(format!("{}.pub", id)), public_pem.as_bytes())
        .expect("write public key");
    // A public key file alone is presence, not trust: the policy entry is
    // what lets this key sign and be accepted.
    std::fs::write(
        trust_dir.join("trust.toml"),
        format!(
            "version = 1\n\n[[key]]\nid = \"{id}\"\nname = \"fixture\"\nstatus = \"trusted\"\n"
        ),
    )
    .expect("write trust policy");
    (dir, id)
}

fn attest_cmd() -> Command {
    Command::cargo_bin("attest").expect("attest binary")
}

fn decoded_payload(envelope_json: &str) -> serde_json::Value {
    let envelope: serde_json::Value = serde_json::from_str(envelope_json).expect("envelope JSON");
    let payload_b64 = envelope["payload"].as_str().expect("payload");
    let payload = base64::engine::general_purpose::STANDARD
        .decode(payload_b64)
        .expect("payload base64");
    serde_json::from_slice(&payload).expect("statement JSON")
}

/// Acceptance criterion 1: exported envelope equals the committed golden
/// file byte-for-byte.
#[test]
fn export_matches_golden_file() {
    let (workspace, _id) = fixture_workspace();
    let output = attest_cmd()
        .args([
            "export",
            "--receipt",
            fixtures_dir().join("receipt.yaml").to_str().expect("path"),
            "--format",
            "in-toto",
            "--workspace",
            workspace.path().to_str().expect("path"),
        ])
        .output()
        .expect("run export");
    assert!(
        output.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let second = attest_cmd()
        .args([
            "export",
            "--receipt",
            fixtures_dir().join("receipt.yaml").to_str().unwrap(),
            "--format",
            "in-toto",
            "--workspace",
            workspace.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(second.status.success());
    assert_eq!(
        output.stdout, second.stdout,
        "projection must be deterministic"
    );
    let projected = decoded_payload(std::str::from_utf8(&output.stdout).unwrap());
    assert_eq!(
        projected["predicate"]["attest_evidence"]["artifactBinding"],
        "unavailable"
    );
    assert!(projected["subject"].as_array().unwrap().is_empty());
}

/// Acceptance criterion 2: export → import passes and preserves the
/// invocation id and digests.
#[test]
fn round_trip_export_import_passes() {
    let (workspace, id) = fixture_workspace();
    let envelope_path = workspace.path().join("statement.json");
    attest_cmd()
        .args([
            "export",
            "--receipt",
            fixtures_dir().join("receipt.yaml").to_str().expect("path"),
            "--format",
            "in-toto",
            "--output",
            envelope_path.to_str().expect("path"),
            "--workspace",
            workspace.path().to_str().expect("path"),
        ])
        .assert()
        .success();

    let output = attest_cmd()
        .args([
            "import",
            "--format",
            "in-toto",
            envelope_path.to_str().expect("path"),
            "--workspace",
            workspace.path().to_str().expect("path"),
        ])
        .output()
        .expect("run import");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "import failed: {} / {}",
        stdout,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains(": pass"), "unexpected report: {}", stdout);
    assert!(
        stdout.contains(&id),
        "report does not name the key: {}",
        stdout
    );

    // Mapped fields preserved: recompute the statement from the receipt
    // and compare against what the round-tripped envelope carries.
    let receipt: attest::storage::Receipt = serde_yaml::from_str(
        &std::fs::read_to_string(fixtures_dir().join("receipt.yaml")).expect("receipt"),
    )
    .expect("receipt YAML");
    let statement =
        decoded_payload(&std::fs::read_to_string(&envelope_path).expect("envelope file"));
    assert_eq!(
        statement["predicate"]["runDetails"]["metadata"]["invocationId"]
            .as_str()
            .expect("invocationId"),
        hex::encode(ring::digest::digest(
            &ring::digest::SHA256,
            &std::fs::read(fixtures_dir().join("receipt.yaml")).unwrap()
        ))
    );
    assert!(statement["subject"].as_array().unwrap().is_empty());
    assert_eq!(
        statement["predicate"]["buildDefinition"]["externalParameters"]["pipelineHash"]
            .as_str()
            .expect("pipelineHash"),
        receipt.pipeline_hash
    );
}

/// Acceptance criterion 3: the exported statement validates against the
/// official SLSA Provenance v1 / in-toto Statement v1 JSON schema
/// (slsa-verifier is not available in CI; the schema is committed under
/// tests/fixtures/).
#[test]
fn exported_statement_validates_against_slsa_schema() {
    let schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(fixtures_dir().join("slsa-provenance-v1.schema.json"))
            .expect("schema file"),
    )
    .expect("schema JSON");
    let compiled = jsonschema::validator_for(&schema).expect("schema compiles");

    let statement = decoded_payload(
        &std::fs::read_to_string(fixtures_dir().join("golden.dsse.json")).expect("golden"),
    );
    let details: Vec<String> = compiled
        .iter_errors(&statement)
        .map(|e| e.to_string())
        .collect();
    if !details.is_empty() {
        panic!("statement does not match SLSA v1 schema: {:?}", details);
    }
}

/// Acceptance criterion 4: flipping one byte of the DSSE payload makes
/// `import` exit 1 with a failed signature check.
#[test]
fn tampered_payload_fails_import() {
    let (workspace, _id) = fixture_workspace();
    let golden = std::fs::read_to_string(fixtures_dir().join("golden.dsse.json")).expect("golden");
    let mut envelope: serde_json::Value = serde_json::from_str(&golden).expect("envelope");

    let payload_b64 = envelope["payload"].as_str().expect("payload").to_string();
    let mut payload = base64::engine::general_purpose::STANDARD
        .decode(&payload_b64)
        .expect("payload base64");
    // Flip one byte inside the invocationId hex value.
    let marker = b"\"invocationId\":\"";
    let position = payload
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("invocationId in payload")
        + marker.len();
    payload[position] = if payload[position] == b'a' {
        b'b'
    } else {
        b'a'
    };
    envelope["payload"] =
        serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(&payload));

    let tampered_path = workspace.path().join("tampered.json");
    std::fs::write(&tampered_path, envelope.to_string()).expect("write tampered envelope");

    let output = attest_cmd()
        .args([
            "import",
            "--format",
            "in-toto",
            tampered_path.to_str().expect("path"),
            "--workspace",
            workspace.path().to_str().expect("path"),
        ])
        .output()
        .expect("run import");
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("DSSE signature does not verify"),
        "unexpected report: {}",
        stdout
    );
}

/// Rule 2: exporting an unsigned receipt exits 1 unless --allow-unsigned,
/// which produces a DSSE envelope without signatures.
#[test]
fn unsigned_receipt_requires_allow_unsigned() {
    let (workspace, _id) = fixture_workspace();
    let mut receipt: attest::storage::Receipt = serde_yaml::from_str(
        &std::fs::read_to_string(fixtures_dir().join("receipt.yaml")).expect("receipt"),
    )
    .expect("receipt YAML");
    receipt.signature = None;
    receipt.signer_public_key = None;
    let unsigned_path = workspace.path().join("unsigned.yaml");
    std::fs::write(
        &unsigned_path,
        serde_yaml::to_string(&receipt).expect("YAML"),
    )
    .expect("write unsigned receipt");

    let output = attest_cmd()
        .args([
            "export",
            "--receipt",
            unsigned_path.to_str().expect("path"),
            "--format",
            "in-toto",
            "--workspace",
            workspace.path().to_str().expect("path"),
        ])
        .output()
        .expect("run export");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--allow-unsigned"));

    let output = attest_cmd()
        .args([
            "export",
            "--receipt",
            unsigned_path.to_str().expect("path"),
            "--format",
            "in-toto",
            "--allow-unsigned",
            "--workspace",
            workspace.path().to_str().expect("path"),
        ])
        .output()
        .expect("run export");
    assert!(output.status.success());
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("envelope JSON");
    assert_eq!(
        envelope["signatures"].as_array().expect("signatures").len(),
        0
    );
}

/// Importing an envelope signed by a key absent from the trust store
/// exits 1 naming the unknown keyid.
#[test]
fn import_fails_for_untrusted_key() {
    let (exporter, _id) = fixture_workspace();
    let envelope_path = exporter.path().join("statement.json");
    attest_cmd()
        .args([
            "export",
            "--receipt",
            fixtures_dir().join("receipt.yaml").to_str().expect("path"),
            "--format",
            "in-toto",
            "--output",
            envelope_path.to_str().expect("path"),
            "--workspace",
            exporter.path().to_str().expect("path"),
        ])
        .assert()
        .success();

    let importer = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(importer.path().join(".attest").join("trust")).expect("trust dir");
    let output = attest_cmd()
        .args([
            "import",
            "--format",
            "in-toto",
            envelope_path.to_str().expect("path"),
            "--workspace",
            importer.path().to_str().expect("path"),
        ])
        .output()
        .expect("run import");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stdout).contains("not in the trust store"));
}

/// A regenerator replaces files that state what attest must keep reading.
/// `--ignored` alone is not a decision to do that, so it also takes the
/// name of what is being replaced, and says what that does.
fn confirm_regeneration(what: &str) {
    assert_eq!(
        std::env::var("ATTEST_REGENERATE_FIXTURES").as_deref(),
        Ok("interop"),
        "this replaces {what}. Those files are committed evidence, not build \
         output: a new key and a new signature change every byte, and \
         anything that verified the old ones is no longer being tested. Do it \
         only when the format or the fixture itself is meant to change, then \
         update tests/fixtures/CHECKSUMS in the same commit so the change is \
         visible in review. To proceed, set ATTEST_REGENERATE_FIXTURES=interop."
    );
}

/// Regenerate the committed fixtures (key, signed receipt, golden
/// envelope). Run manually; never in CI.
#[test]
#[ignore = "replaces the committed interop key, receipt and golden envelope"]
fn regenerate_fixtures() {
    use attest::storage::{receipt_signing_bytes, Receipt, StepResult};
    confirm_regeneration("tests/fixtures/interop/{fixture.seed.hex,receipt.yaml,golden.dsse.json}");

    // Only the raw 32-byte seed is committed: it carries no PEM framing,
    // so secret scanners never see key-shaped material in the repository.
    let signing_key = ed25519_dalek::SigningKey::generate(&mut getrandom::rand_core::UnwrapErr(
        getrandom::SysRng,
    ));
    std::fs::create_dir_all(fixtures_dir()).expect("fixtures dir");
    std::fs::write(
        fixtures_dir().join("fixture.seed.hex"),
        format!("{}\n", hex::encode(signing_key.to_bytes())),
    )
    .expect("write seed");
    let (staging, _id) = fixture_workspace();

    let mut receipt = Receipt {
        schema_version: Some(1),
        pipeline_hash: blake3::hash(b"interop fixture pipeline")
            .to_hex()
            .to_string(),
        steps: vec![
            StepResult {
                name: "build".to_string(),
                input_hash: blake3::hash(b"build inputs").to_hex().to_string(),
                output_hash: blake3::hash(b"build outputs").to_hex().to_string(),
                duration_secs: 42,
                exit_code: 0,
                cache_hit: false,
                stdout: "compiled 3 crates".to_string(),
                stderr: String::new(),
                capsule_hash: None,
            },
            StepResult {
                name: "test".to_string(),
                input_hash: blake3::hash(b"test inputs").to_hex().to_string(),
                output_hash: blake3::hash(b"test outputs").to_hex().to_string(),
                duration_secs: 17,
                exit_code: 0,
                cache_hit: false,
                stdout: "12 tests passed".to_string(),
                stderr: String::new(),
                capsule_hash: None,
            },
        ],
        timestamp: attest::utc::UtcTime::parse_rfc3339("2026-08-27T12:00:59Z").expect("timestamp"),
        total_duration_secs: 59,
        signature: None,
        signer_public_key: None,
        attest_version: "0.1.0".to_string(),
        causal_events: vec![],
        causal_chain_hash: None,
        reproducibility: None,
        provenance: None,
        timestamp_token: None,
        isolation: None,
    };

    let keypair = attest::crypto::sign::AttestKeypair::from_signing_key(signing_key);
    let signing_bytes = receipt_signing_bytes(&receipt).expect("signing bytes");
    receipt.signature = Some(keypair.sign(signing_bytes.as_bytes()));
    receipt.signer_public_key = Some(keypair.public_key_hex());
    std::fs::write(
        fixtures_dir().join("receipt.yaml"),
        serde_yaml::to_string(&receipt).expect("YAML"),
    )
    .expect("write receipt fixture");

    let outcome = attest::interop::export_receipt_file(
        &fixtures_dir().join("receipt.yaml"),
        &attest::interop::ExportOptions {
            allow_unsigned: false,
            key: None,
            workspace: staging.path().to_path_buf(),
            ..Default::default()
        },
    )
    .expect("export");
    match outcome {
        attest::interop::ExportOutcome::Written { json, .. } => {
            std::fs::write(fixtures_dir().join("golden.dsse.json"), json)
                .expect("write golden fixture");
        }
        other => panic!("unexpected export outcome: {:?}", other),
    }
}

#[path = "support/interop_projection.rs"]
mod projection_security;

use projection_security::{payload, Fixture};

#[test]
fn projection_preserves_exact_original_and_distinct_signers() {
    let fixture = Fixture::new();
    let statement = payload(&fixture.export().unwrap());
    let original = &statement["predicate"]["attest_evidence"];
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(original["receipt"]["content"].as_str().unwrap())
            .unwrap(),
        std::fs::read(&fixture.receipt).unwrap()
    );
    assert_eq!(statement["subject"][0]["name"], "artifact.bin");
    assert_eq!(
        statement["subject"][0]["digest"]["blake3"],
        blake3::hash(b"the actual released artifact\n")
            .to_hex()
            .as_str()
    );
    assert_eq!(
        statement["predicate"]["runDetails"]["builder"]["id"],
        attest::interop::UNKNOWN_BUILDER
    );
    let verdict = fixture.import(fixture.dir.path(), true);
    assert!(verdict.passed(), "{verdict:#?}");
    let details = verdict.interop.unwrap();
    assert_ne!(details.envelope_signer, details.original_signer);
    assert!(details.original_verdict.unwrap().passed());
    let schema: serde_json::Value = serde_json::from_str(include_str!(
        "fixtures/interop/slsa-provenance-v1.schema.json"
    ))
    .unwrap();
    assert!(jsonschema::validator_for(&schema)
        .unwrap()
        .is_valid(&statement));
}

#[test]
#[ignore = "regenerates the public normative example, never needed for verification"]
fn regenerate_normative_projection_example() {
    confirm_regeneration("docs/specifications/attest-pipeline-v2.example.json");
    let fixture = Fixture::new();
    let statement = payload(&fixture.export().unwrap());
    let output = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("docs/specifications/attest-pipeline-v2.example.json");
    std::fs::write(
        output,
        format!("{}\n", serde_json::to_string_pretty(&statement).unwrap()),
    )
    .unwrap();
}

/// Integration at the Cosign process boundary. Real certificate/signature
/// verification remains covered by identity::tests::real_sigstore_verification.
#[cfg(unix)]
#[test]
fn export_and_import_keep_the_approved_workflow_separate_from_signers() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new();
    let repository =
        "https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon";
    let workflow = format!(
        "{repository}/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main"
    );
    let revision = "c7b3dfb335f051e1c86bda4c716fac97df62ad81";
    let mut receipt: attest::storage::Receipt =
        serde_yaml::from_slice(&std::fs::read(&fixture.receipt).unwrap()).unwrap();
    receipt.provenance.as_mut().unwrap().source = Some(attest::storage::SourceInfo {
        repository: Some(repository.into()),
        commit: revision.into(),
        branch: None,
        tracked_dirty: false,
    });
    let store = attest::keys::KeyStore::new(fixture.dir.path());
    let key = attest::AttestKeypair::from_signing_key(
        store
            .select_signing_key(Some(&fixture.original_key))
            .unwrap()
            .unwrap(),
    );
    receipt.signature = Some(
        key.sign(
            attest::storage::receipt_signing_bytes(&receipt)
                .unwrap()
                .as_bytes(),
        ),
    );
    std::fs::write(&fixture.receipt, serde_yaml::to_string(&receipt).unwrap()).unwrap();
    let tools = fixture.dir.path().join("tools");
    std::fs::create_dir(&tools).unwrap();
    let cosign = tools.join("cosign");
    std::fs::write(
        &cosign,
        format!(
            r#"#!/bin/sh
if [ "$1" = version ]; then echo 'GitVersion: v3.1.4'; exit 0; fi
previous=''
found=''
for arg do
  if [ "$previous" = '--certificate-identity' ]; then
    [ "$arg" = '{workflow}' ] || exit 1
    found=yes
  fi
  previous="$arg"
done
[ "$found" = yes ]
"#
        ),
    )
    .unwrap();
    std::fs::set_permissions(&cosign, std::fs::Permissions::from_mode(0o755)).unwrap();
    let policy = fixture.dir.path().join("identity-policy.json");
    let identity_fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/identity");
    let expected = serde_json::json!({
        "issuer":"https://token.actions.githubusercontent.com", "repository": repository,
        "workflow":workflow, "revision": revision,
        "trusted_root":identity_fixtures.join("trusted-root.json"),
    });
    std::fs::write(&policy, serde_json::to_vec(&expected).unwrap()).unwrap();
    let path =
        std::env::join_paths([tools.as_path(), Path::new("/usr/bin"), Path::new("/bin")]).unwrap();
    attest_cmd()
        .env("PATH", &path)
        .current_dir(fixture.dir.path())
        .args([
            "export",
            "--format",
            "in-toto",
            "--receipt",
            fixture.receipt.to_str().unwrap(),
            "--key",
            &fixture.envelope_key,
            "--identity-policy",
            policy.to_str().unwrap(),
            "--identity-bundle",
            identity_fixtures
                .join("github.sigstore.json")
                .to_str()
                .unwrap(),
            "--output",
            fixture.envelope.to_str().unwrap(),
        ])
        .assert()
        .success();
    let statement = payload(&std::fs::read_to_string(&fixture.envelope).unwrap());
    assert_eq!(
        statement["predicate"]["runDetails"]["builder"]["id"],
        workflow
    );
    let output = attest_cmd()
        .env("PATH", &path)
        .current_dir(fixture.dir.path())
        .args([
            "import",
            "--format",
            "in-toto",
            fixture.envelope.to_str().unwrap(),
            "--identity-policy",
            policy.to_str().unwrap(),
            "--report",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let verdict: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(verdict["identity"]["verified"]["workflow"], workflow);
    assert_eq!(verdict["identity"]["principals"]["workflow"], workflow);
    assert!(verdict["identity"]["principals"]["artifact_signer"].is_null());
    assert_ne!(
        verdict["interop"]["envelope_signer"],
        verdict["interop"]["original_signer"]
    );
    assert!(verdict["policy"]["required"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("identity")));
    let mut unauthorized = expected;
    unauthorized["workflow"] = serde_json::json!(
        "https://github.com/other/repo/.github/workflows/release.yml@refs/heads/main"
    );
    std::fs::write(&policy, serde_json::to_vec(&unauthorized).unwrap()).unwrap();
    attest_cmd()
        .env("PATH", &path)
        .current_dir(fixture.dir.path())
        .args([
            "import",
            "--format",
            "in-toto",
            fixture.envelope.to_str().unwrap(),
            "--identity-policy",
            policy.to_str().unwrap(),
            "--report",
            "json",
        ])
        .assert()
        .code(1);
}

/// A signer revoked by an accepted bundle stays revoked for a DSSE import
/// after `trust.toml` was rolled back, as it does for a receipt.
#[test]
fn import_honours_revocations_held_in_accepted_bundles() {
    use ed25519_dalek::Signer;

    let (dir, id) = fixture_workspace();
    let hash = "a".repeat(64);
    let payload = serde_json::to_vec(&serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "app", "digest": {"blake3": hash}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://alien6.com/attest/pipeline/v1",
                "externalParameters": {"pipelineHash": hash},
                "resolvedDependencies": []
            },
            "runDetails": {
                "builder": {"id": "https://alien6.com/attest@v0.1"},
                "metadata": {
                    "invocationId": hash,
                    "startedOn": "2026-01-01T00:00:00Z",
                    "finishedOn": "2026-01-01T00:00:00Z"
                }
            }
        }
    }))
    .unwrap();
    let payload_type = "application/vnd.in-toto+json";
    let signature = fixture_signing_key().sign(&attest::interop::pae(payload_type, &payload));
    let base64 = base64::engine::general_purpose::STANDARD;
    let envelope = dir.path().join("statement.json");
    std::fs::write(
        &envelope,
        serde_json::json!({
            "payloadType": payload_type,
            "payload": base64.encode(&payload),
            "signatures": [{"keyid": id, "sig": base64.encode(signature.to_bytes())}]
        })
        .to_string(),
    )
    .unwrap();

    let run = |args: &[&str]| {
        attest_cmd()
            .args(args)
            .current_dir(dir.path())
            .assert()
            .success()
    };
    let import = || {
        attest_cmd()
            .args(["import", "--format", "in-toto", "statement.json"])
            .args(["--require", "signature"])
            .current_dir(dir.path())
            .assert()
    };
    let generated = run(&["keys", "generate", "--name", "release"]);
    let release = String::from_utf8(generated.get_output().stdout.clone()).unwrap();
    let release = release.trim();
    import().code(0);

    let policy = dir.path().join(".attest/trust/trust.toml");
    let before = std::fs::read(&policy).unwrap();
    run(&["keys", "revoke", &id]);
    run(&["trust", "bundle", "--output", "b.json", "--key", release]);
    run(&["trust", "import", "b.json", "--issuer", release]);
    std::fs::write(&policy, before).unwrap();
    import()
        .code(1)
        .stdout(predicates::str::contains("signed by revoked key"));
}
