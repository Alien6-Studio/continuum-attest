//! A bundle of a later schema may carry fields this reader does not know.
//! It is refused as a newer format, never described as a damaged file.

fn read_text(text: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bundle.json");
    std::fs::write(&path, text).unwrap();
    format!("{:#}", attest::trust::read(&path).unwrap_err())
}

#[test]
fn a_later_schema_with_a_new_field_asks_for_an_upgrade() {
    let message = read_text(r#"{"schema_version": 2, "a_field_from_the_future": true}"#);
    assert!(message.contains("schema 2"), "{message}");
    assert!(message.contains("Upgrade"), "{message}");
    assert!(!message.contains("is not a trust bundle"), "{message}");
}

#[test]
fn a_damaged_bundle_is_still_called_one() {
    let message = read_text("{ not json");
    assert!(message.contains("is not a trust bundle"), "{message}");
}

#[test]
fn schema_one_with_an_unknown_field_is_still_refused_as_damaged() {
    let message = read_text(r#"{"schema_version": 1, "extra": true}"#);
    assert!(message.contains("is not a trust bundle"), "{message}");
}
