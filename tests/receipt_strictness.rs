//! Receipt fields the signature covers must not be extendable by a reader
//! that ignores them: an unknown field is refused, never dropped.

use attest::storage::ExecutionDescriptor;

#[test]
fn native_execution_refuses_unknown_fields() {
    let parsed: Result<ExecutionDescriptor, _> =
        serde_json::from_str(r#"{"mode":"native","extra":1}"#);
    assert!(
        parsed.is_err(),
        "extra field under mode=native was accepted"
    );
}

#[test]
fn wrapped_execution_refuses_unknown_fields() {
    let parsed: Result<ExecutionDescriptor, _> =
        serde_json::from_str(r#"{"mode":"wrapped","command":["true"],"extra":1}"#);
    assert!(
        parsed.is_err(),
        "extra field under mode=wrapped was accepted"
    );
}

#[test]
fn native_execution_keeps_its_signed_form() {
    let written = serde_json::to_string(&ExecutionDescriptor::Native {}).unwrap();
    assert_eq!(written, r#"{"mode":"native"}"#);
    let read: ExecutionDescriptor = serde_json::from_str(&written).unwrap();
    assert_eq!(read, ExecutionDescriptor::Native {});
}

/// A receipt that does not name a released schema version is refused by the
/// schema check, whatever else it contains.
#[test]
fn receipt_without_a_released_schema_version_fails_the_schema_check() {
    let original = std::fs::read_to_string("tests/fixtures/compat/v0.3.1/receipt.yaml").unwrap();
    assert!(original.starts_with("schema_version: 3\n"));
    let body = original.trim_start_matches("schema_version: 3\n");
    for (label, text) in [
        ("absent", body.to_string()),
        ("below", format!("schema_version: 2\n{body}")),
        ("zero", format!("schema_version: 0\n{body}")),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("receipt.yaml");
        std::fs::write(&path, text).unwrap();
        let out = assert_cmd::Command::cargo_bin("attest")
            .unwrap()
            .args([
                "verify",
                path.to_str().unwrap(),
                "--check-signatures",
                "false",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).to_string()
            + &String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{label}: accepted\n{stdout}");
        assert!(
            stdout.contains("schema") && stdout.contains("schema_version"),
            "{label}: no schema failure reported\n{stdout}"
        );
    }
}
