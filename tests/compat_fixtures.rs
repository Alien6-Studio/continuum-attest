//! Issue #32: what earlier releases wrote is still read, and what this
//! release does not read is refused by name.
//!
//! `tests/fixtures/compat/v<release>/` holds a receipt, an archive, a trust
//! store and, where the release had them, a trust bundle and an evidence
//! archive, each written by that release's own binary. This test reads them
//! with the current code. Nothing here regenerates them: the current code
//! cannot write what an old release wrote, only show that it still reads it.
//! See `tests/fixtures/compat/README.md`.

use attest::archive::{read_archive, verify_archive, write_archive, ArchiveEntry};
use attest::verify::{
    verify_receipt_bytes, CheckStatus, Policy, ReceiptVerdict, Requirement, VerifyOptions,
};
use std::path::{Path, PathBuf};

/// Releases with material here, oldest first.
const RELEASES: [&str; 5] = ["v0.1.0", "v0.2.0", "v0.3.0", "v0.3.1", "v1.0.1"];
/// Releases that could issue a trust bundle.
const WITH_BUNDLE: [&str; 4] = ["v0.2.0", "v0.3.0", "v0.3.1", "v1.0.1"];
/// Releases that could pack evidence, and the format each wrote.
const WITH_EVIDENCE: [(&str, &str); 3] = [
    ("v0.3.0", "attest-evidence/v1"),
    ("v0.3.1", "attest-evidence/v2"),
    ("v1.0.1", "attest-evidence/v2"),
];

fn fixture(release: &str, file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/compat")
        .join(release)
        .join(file)
}

/// Inside the month the release's bundle is valid for.
fn clock(release: &str) -> attest::utc::UtcTime {
    let instant = match release {
        "v1.0.1" => "2027-01-10T00:00:00Z",
        _ => "2026-12-10T00:00:00Z",
    };
    instant.parse().unwrap()
}

fn options(
    release: &str,
    trust_store: PathBuf,
    workspace: &Path,
    recompute: bool,
) -> VerifyOptions {
    VerifyOptions {
        check_signatures: true,
        recompute,
        workspace: workspace.to_path_buf(),
        trust_store: Some(trust_store),
        trust_receipt_timestamp: false,
        now: Some(clock(release)),
        policy: Policy::default(),
    }
}

fn status(verdict: &ReceiptVerdict, name: &str) -> CheckStatus {
    verdict
        .checks
        .iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no {name} check in {:?}", verdict.checks))
        .status
}

fn describe(verdict: &ReceiptVerdict) -> String {
    verdict
        .checks
        .iter()
        .map(|c| format!("{} {:?}: {}", c.name, c.status, c.detail))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Rewrite `manifest.json` of an archive into a copy, leaving every other
/// entry as the release wrote it.
fn with_manifest(source: &Path, manifest: Vec<u8>, target: &Path) {
    let entries = read_archive(source)
        .unwrap()
        .into_iter()
        .map(|entry| ArchiveEntry {
            bytes: if entry.path == "manifest.json" {
                manifest.clone()
            } else {
                entry.bytes
            },
            path: entry.path,
        })
        .collect();
    write_archive(entries, target).unwrap();
}

#[test]
fn a_receipt_from_each_release_verifies_and_recomputes() {
    for release in RELEASES {
        // Recomputation runs in a copy: the committed workspace is evidence.
        let scratch = tempfile::tempdir().unwrap();
        for file in ["attest.yaml", "in.txt", "out.txt"] {
            std::fs::copy(
                fixture(release, "workspace").join(file),
                scratch.path().join(file),
            )
            .unwrap();
        }
        let receipt = std::fs::read(fixture(release, "receipt.yaml")).unwrap();
        let verdict = verify_receipt_bytes(
            &receipt,
            "receipt.yaml",
            &options(release, fixture(release, "trust"), scratch.path(), true),
        )
        .unwrap();

        assert!(verdict.passed(), "{release}:\n{}", describe(&verdict));
        for name in ["schema", "consistency", "signature", "recompute"] {
            assert_eq!(
                status(&verdict, name),
                CheckStatus::Pass,
                "{release}: {name}\n{}",
                describe(&verdict)
            );
        }
        assert_eq!(
            status(&verdict, "timestamp"),
            CheckStatus::Skipped,
            "{release}: these receipts carry no timestamp token"
        );
    }
}

#[test]
fn an_archive_from_each_release_verifies_with_its_chain() {
    for release in RELEASES {
        let scratch = tempfile::tempdir().unwrap();
        let verdict = verify_archive(
            &fixture(release, "archive.attest.tar.zst"),
            &options(release, fixture(release, "trust"), scratch.path(), false),
        )
        .unwrap();

        assert!(!verdict.partial, "{release}: the archive is complete");
        assert_eq!(verdict.receipts.len(), 1, "{release}");
        let receipt = &verdict.receipts[0];
        assert!(receipt.passed(), "{release}:\n{}", describe(receipt));
        for name in ["signature", "chain-linkage"] {
            assert_eq!(
                status(receipt, name),
                CheckStatus::Pass,
                "{release}: {name}\n{}",
                describe(receipt)
            );
        }
    }
}

/// A recipient who starts from nothing but the bundle and the issuer's key
/// id ends up trusting the key the receipt was signed with.
#[test]
fn a_bundle_from_each_release_is_accepted_and_carries_trust() {
    for release in WITH_BUNDLE {
        let path = fixture(release, "bundle.json");
        let bundle = attest::trust::read(&path).unwrap();
        let failed: Vec<_> = attest::trust::examine(&bundle, clock(release))
            .into_iter()
            .filter(|c| !c.passed)
            .map(|c| format!("{}: {}", c.name, c.detail))
            .collect();
        assert!(failed.is_empty(), "{release}: {failed:?}");

        let recipient = tempfile::tempdir().unwrap();
        attest::trust::import(
            recipient.path(),
            &path,
            Some(&bundle.issuer.key_id),
            clock(release),
        )
        .unwrap();

        let receipt = std::fs::read(fixture(release, "receipt.yaml")).unwrap();
        let verdict = verify_receipt_bytes(
            &receipt,
            "receipt.yaml",
            &options(
                release,
                recipient.path().join(".attest/trust"),
                recipient.path(),
                false,
            ),
        )
        .unwrap();
        assert!(verdict.passed(), "{release}:\n{}", describe(&verdict));
        assert_eq!(status(&verdict, "signature"), CheckStatus::Pass);
        assert_eq!(
            verdict.trust_material.as_ref().map(|m| m.state.as_str()),
            Some("current"),
            "{release}: the bundle is inside its validity window"
        );
    }
}

/// The recipient's own requirements, without the completeness 0.3.1 added.
fn handoff_policy() -> Policy {
    Policy {
        required: vec![
            Requirement::Signature,
            Requirement::Success,
            Requirement::Artifacts,
        ],
    }
}

fn evidence_verdict(release: &str, policy: &Policy) -> ReceiptVerdict {
    attest::evidence::verify_with_policy(
        &fixture(release, "evidence.tar.zst"),
        &fixture(release, "trust"),
        None,
        None,
        policy,
    )
    .unwrap()
}

#[test]
fn evidence_from_each_release_that_packed_it_is_read() {
    for (release, format) in WITH_EVIDENCE {
        let manifest = read_archive(&fixture(release, "evidence.tar.zst"))
            .unwrap()
            .into_iter()
            .find(|e| e.path == "manifest.json")
            .unwrap();
        let manifest: serde_json::Value = serde_json::from_slice(&manifest.bytes).unwrap();
        assert_eq!(
            manifest["format"], format,
            "{release} wrote the format this test says it did"
        );

        let verdict = evidence_verdict(release, &handoff_policy());
        assert!(verdict.passed(), "{release}:\n{}", describe(&verdict));
        for name in ["signature", "artifacts"] {
            assert_eq!(
                status(&verdict, name),
                CheckStatus::Pass,
                "{release}: {name}\n{}",
                describe(&verdict)
            );
        }
    }
}

/// `attest-evidence/v1` carried the receipt and its artifacts but not the
/// causal events the receipt names. It is still read, and a recipient who
/// asks for the signature, a successful run and matching artifacts gets a
/// pass. The default requirements now include chain linkage, which v1
/// cannot show: the verdict fails, and says linkage is what is missing.
/// `attest-evidence/v2` carries the events and meets the default.
#[test]
fn v1_evidence_cannot_show_the_linkage_the_default_now_requires() {
    let default = attest::evidence::default_policy();

    let v1 = evidence_verdict("v0.3.0", &default);
    assert!(!v1.passed(), "{}", describe(&v1));
    assert_eq!(status(&v1, "chain-linkage"), CheckStatus::Skipped);
    let unmet: Vec<Requirement> = v1
        .policy
        .as_ref()
        .map(|p| p.unmet.iter().map(|u| u.requirement).collect())
        .unwrap_or_default();
    assert_eq!(unmet, [Requirement::Linkage], "{}", describe(&v1));

    for release in ["v0.3.1", "v1.0.1"] {
        let v2 = evidence_verdict(release, &default);
        assert!(v2.passed(), "{release}:\n{}", describe(&v2));
        assert_eq!(status(&v2, "chain-linkage"), CheckStatus::Pass, "{release}");
    }
}

// What follows is the other half of compatibility: a version this release
// does not read is refused, and the refusal says which version it was. Each
// case starts from material a release really wrote and changes only the
// version it declares, so the refusal can only come from that.

#[test]
fn an_archive_of_a_later_format_is_refused_by_name() {
    let scratch = tempfile::tempdir().unwrap();
    let source = fixture("v0.3.1", "archive.attest.tar.zst");
    let manifest = read_archive(&source)
        .unwrap()
        .into_iter()
        .find(|e| e.path == "manifest.json")
        .unwrap();
    let mut manifest: serde_json::Value = serde_json::from_slice(&manifest.bytes).unwrap();
    assert_eq!(manifest["format"], "attest-archive/v1");
    manifest["format"] = "attest-archive/v2".into();
    let later = scratch.path().join("later.attest.tar.zst");
    with_manifest(&source, serde_json::to_vec(&manifest).unwrap(), &later);

    let Err(err) = verify_archive(
        &later,
        &options("v0.3.1", fixture("v0.3.1", "trust"), scratch.path(), false),
    ) else {
        panic!("an attest-archive/v2 archive reached a verdict");
    };
    let message = format!("{err:#}");
    assert!(
        message.contains("unsupported archive format 'attest-archive/v2'")
            && message.contains("attest-archive/v1"),
        "{message}"
    );
}

#[test]
fn evidence_of_a_later_format_is_refused_by_name() {
    let scratch = tempfile::tempdir().unwrap();
    let later = scratch.path().join("later.tar.zst");
    with_manifest(
        &fixture("v0.3.1", "evidence.tar.zst"),
        br#"{"format":"attest-evidence/v4"}"#.to_vec(),
        &later,
    );

    let Err(err) = attest::evidence::verify(&later, &fixture("v0.3.1", "trust"), None, None) else {
        panic!("attest-evidence/v4 reached a verdict");
    };
    let message = format!("{err:#}");
    assert!(
        message.contains("unsupported evidence format attest-evidence/v4"),
        "{message}"
    );
}

/// The bundle's signature covers its schema version, so a recipient sees
/// two things wrong; the one that names the version must be among them.
#[test]
fn a_bundle_of_a_later_schema_is_refused_by_name() {
    let scratch = tempfile::tempdir().unwrap();
    let source = std::fs::read_to_string(fixture("v0.3.1", "bundle.json")).unwrap();
    let mut bundle: serde_json::Value = serde_json::from_str(&source).unwrap();
    assert_eq!(bundle["schema_version"], 1);
    bundle["schema_version"] = 2.into();
    let issuer = bundle["issuer"]["key_id"].as_str().unwrap().to_string();
    let later = scratch.path().join("later.json");
    std::fs::write(&later, serde_json::to_vec_pretty(&bundle).unwrap()).unwrap();

    let Err(err) = attest::trust::import(scratch.path(), &later, Some(&issuer), clock("v0.3.1"))
    else {
        panic!("a schema 2 bundle was imported");
    };
    let message = format!("{err:#}");
    assert!(
        message.contains("unsupported bundle schema 2; this verifier reads 1"),
        "{message}"
    );
    assert!(
        !scratch.path().join(".attest/trust").exists(),
        "a refused bundle leaves no trust behind"
    );
}

#[test]
fn a_capsule_of_a_later_format_is_refused_by_name() {
    let mut capsule = attest::capsule::CapsuleManifest::new(
        "build",
        &format!("docker.io/library/alpine@sha256:{}", "a".repeat(64)),
    )
    .unwrap();
    capsule.validate().unwrap();
    capsule.format = "attest-capsule/v2".into();

    let message = format!("{:#}", capsule.validate().unwrap_err());
    assert!(
        message.contains("unsupported format 'attest-capsule/v2'")
            && message.contains("attest-capsule/v1"),
        "{message}"
    );
}

#[test]
fn a_log_configuration_of_a_later_format_is_refused() {
    let config = attest::publication::note::LogConfig {
        format: "attest-log/v2".into(),
        origin: "log.example".into(),
        verifier_key: String::new(),
        read_url: None,
        submit_url: None,
        tls_ca: None,
    };
    let message = format!("{:#}", config.validate().unwrap_err());
    assert!(
        message.contains("unsupported log configuration format"),
        "{message}"
    );
}
