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
