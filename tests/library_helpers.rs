//! The small library helpers: paths, strings, time, hashes, environment,
//! validation and the in-memory execution receipt.

use attest::storage::receipt::{ExecutionStatus, ExecutionSummary, Receipt, StepResult};
use attest::util::{
    env_utils, error_utils, fs_utils, hash_utils, string_utils, time_utils, validation,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

#[test]
fn a_missing_directory_is_created_and_a_file_in_its_place_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let nested = dir.path().join("a/b/c");
    fs_utils::ensure_dir_exists(&nested).unwrap();
    assert!(nested.is_dir());
    fs_utils::ensure_dir_exists(&nested).expect("an existing directory is fine");

    let file = dir.path().join("file");
    std::fs::write(&file, b"12345").unwrap();
    let error = fs_utils::ensure_dir_exists(&file).unwrap_err().to_string();
    assert!(error.contains("not a directory"), "{error}");
}

#[test]
fn file_questions_are_answered_from_the_file_system() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("Report.TXT");
    std::fs::write(&file, b"12345").unwrap();

    assert_eq!(fs_utils::get_file_extension(&file).as_deref(), Some("txt"));
    assert_eq!(fs_utils::get_file_extension("Makefile"), None);
    assert!(fs_utils::is_file_readable(&file));
    assert!(!fs_utils::is_file_readable(dir.path()));
    assert!(!fs_utils::is_file_readable(dir.path().join("absent")));
    assert_eq!(fs_utils::get_file_size(&file).unwrap(), 5);
    assert!(fs_utils::get_file_size(dir.path().join("absent")).is_err());
    assert_eq!(
        fs_utils::normalize_path(r"a\b\c.txt"),
        PathBuf::from("a/b/c.txt")
    );
}

#[test]
fn strings_are_truncated_only_when_too_long() {
    assert_eq!(string_utils::truncate_string("short", 5), "short");
    assert_eq!(string_utils::truncate_string("longer text", 8), "longe...");
    assert_eq!(string_utils::truncate_string("longer", 3), "...");
}

#[test]
fn patterns_are_matched_without_regard_to_case() {
    assert!(string_utils::contains_any_ignore_case(
        "Connection REFUSED",
        &["timeout", "refused"]
    ));
    assert!(!string_utils::contains_any_ignore_case(
        "fine",
        &["timeout", "refused"]
    ));
}

#[test]
fn file_names_lose_separators_and_control_characters() {
    assert_eq!(
        string_utils::sanitize_filename("a/b\\c:d*e?f\"g<h>i|j\nk"),
        "a_b_c_d_e_f_g_h_i_j_k"
    );
    assert_eq!(string_utils::sanitize_filename("step-1.log"), "step-1.log");
}

#[test]
fn versions_are_extracted_with_or_without_their_prefix() {
    let extracted = |text| string_utils::extract_version(text);
    assert_eq!(extracted("v1.2.3").as_deref(), Some("1.2.3"));
    assert_eq!(extracted(" V2.0 ").as_deref(), Some("2.0"));
    assert_eq!(extracted("3.4.5").as_deref(), Some("3.4.5"));
    assert_eq!(extracted("latest"), None);
}

#[test]
fn durations_read_in_their_largest_units() {
    let shown = |millis| time_utils::format_duration(Duration::from_millis(millis));
    assert_eq!(shown(3_661_000), "1h 1m 1s");
    assert_eq!(shown(65_000), "1m 5s");
    assert_eq!(shown(2_500), "2.5s");
    assert_eq!(shown(250), "250ms");
}

#[test]
fn an_age_limit_is_measured_from_now() {
    let now = time_utils::current_timestamp();
    assert!(time_utils::current_timestamp_millis() / 1000 >= u128::from(now));
    assert!(time_utils::is_within_age_limit(now, 60));
    assert!(!time_utils::is_within_age_limit(now - 3600, 60));
}

#[test]
fn hashes_are_blake3_of_the_bytes() {
    let expected = blake3::hash(b"hello").to_hex().to_string();
    assert_eq!(hash_utils::hash_string("hello"), expected);
    assert_eq!(hash_utils::hash_strings(&["he", "llo"]), expected);
    assert_eq!(hash_utils::short_hash("hello"), expected[..8]);

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("f");
    std::fs::write(&file, "hello").unwrap();
    assert_eq!(hash_utils::hash_file(&file).unwrap(), expected);
    assert!(hash_utils::hash_file(dir.path().join("absent")).is_err());
}

#[test]
fn sensitive_variables_are_redacted_by_name() {
    let env: HashMap<String, String> = [
        ("DB_PASSWORD", "p"),
        ("api_token", "t"),
        ("SIGNING_KEY", "k"),
        ("EDITOR", "vi"),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_string(), value.to_string()))
    .collect();

    let shown = env_utils::sanitize_env_vars(&env);
    for name in ["DB_PASSWORD", "api_token", "SIGNING_KEY"] {
        assert_eq!(shown[name], "***REDACTED***", "{name}");
    }
    assert_eq!(shown["EDITOR"], "vi");
}

#[test]
fn the_environment_answers_with_a_default_when_a_variable_is_unset() {
    assert_eq!(
        env_utils::get_env_or_default("ATTEST_TEST_SURELY_UNSET", "fallback"),
        "fallback"
    );
    assert!(!env_utils::get_current_user().is_empty());

    let ci = std::env::var("CI").is_ok_and(|value| value == "true" || value == "1")
        || ["GITHUB_ACTIONS", "GITLAB_CI", "JENKINS_URL"]
            .iter()
            .any(|name| std::env::var(name).is_ok());
    assert_eq!(env_utils::is_ci_environment(), ci);
}

#[test]
fn semantic_versions_have_three_plain_numbers() {
    for good in ["0.0.0", "1.20.3"] {
        assert!(validation::is_valid_semver(good), "{good}");
    }
    for bad in ["1.2", "1.2.3.4", "1..3", "1.2.x", "01.2.3"] {
        assert!(!validation::is_valid_semver(bad), "{bad}");
    }
}

#[test]
fn email_addresses_need_a_local_part_and_a_dotted_domain() {
    assert!(validation::is_valid_email("someone@example.com"));
    for bad in [
        "",
        "example.com",
        "a@b@example.com",
        "@example.com",
        "someone@",
        "someone@localhost",
        "some one@example.com",
    ] {
        assert!(!validation::is_valid_email(bad), "{bad}");
    }
}

#[test]
fn image_names_and_identifiers_are_checked_by_character() {
    assert!(validation::is_valid_container_image(
        "registry.example.com/team/app:1.0"
    ));
    for bad in ["", "-app", "app-", "app image"] {
        assert!(!validation::is_valid_container_image(bad), "{bad}");
    }

    assert!(validation::is_valid_identifier("build_step-1"));
    for bad in ["", "1build", "build step"] {
        assert!(!validation::is_valid_identifier(bad), "{bad}");
    }
}

#[test]
fn errors_carry_their_operation_and_can_be_recognised() {
    let error = error_utils::create_error_with_context("read the store", "Permission denied");
    assert_eq!(
        error_utils::error_to_string(&error),
        "Failed to read the store: Permission denied"
    );
    assert!(error_utils::is_error_type(&error, "permission"));
    assert!(!error_utils::is_error_type(&error, "timeout"));
}

fn step(name: &str, exit_code: i32, cache_hit: bool) -> StepResult {
    StepResult::new(
        name.to_string(),
        "in".to_string(),
        "out".to_string(),
        exit_code,
        cache_hit,
        "stdout".to_string(),
        String::new(),
    )
}

#[test]
fn a_receipt_counts_its_steps_and_succeeds_only_without_failures() {
    let mut receipt = Receipt::new("pipeline".to_string());
    assert_eq!(receipt.status, ExecutionStatus::InProgress);
    assert!(!receipt.is_successful());
    assert_eq!(receipt.summary().total_duration_secs, 0);

    receipt.add_step_result(step("build", 0, true));
    receipt.add_step_result(step("lint", 0, false));
    receipt.complete(ExecutionStatus::Success);
    assert!(receipt.end_time.is_some());
    assert!(receipt.is_successful());

    receipt.add_step_result(step("test", 1, false));
    receipt.add_step_result(step("docs", 0, false));
    assert!(
        !receipt.is_successful(),
        "a failed step outweighs the status"
    );

    let summary = receipt.summary();
    assert_eq!(
        (
            summary.total_steps,
            summary.successful_steps,
            summary.failed_steps,
            summary.cache_hits
        ),
        (4, 3, 1, 1)
    );
    assert_eq!(summary.cache_hit_rate(), 25.0);
    assert_eq!(summary.success_rate(), 75.0);
}

#[test]
fn rates_of_an_empty_execution_are_zero() {
    let summary = ExecutionSummary {
        total_steps: 0,
        successful_steps: 0,
        failed_steps: 0,
        cache_hits: 0,
        total_duration_secs: 0,
        status: ExecutionStatus::Cancelled,
    };
    assert_eq!(summary.cache_hit_rate(), 0.0);
    assert_eq!(summary.success_rate(), 0.0);
}

#[test]
fn a_step_result_ends_its_duration_after_it_starts() {
    let result = step("build", 0, false).with_duration(90);
    assert_eq!(result.duration_secs, 90);
    assert_eq!((result.end_time - result.start_time).whole_seconds(), 90);
    assert!(result.is_successful());
    assert!(!step("build", 2, false).is_successful());
}

#[test]
fn a_receipt_survives_a_round_trip_through_yaml_and_json() {
    let mut receipt = Receipt::new("pipeline".to_string());
    // The ambient environment is not this test's business.
    receipt.environment = HashMap::from([("LANG".to_string(), "C".to_string())]);
    receipt.add_step_result(step("build", 0, false).with_duration(3));
    receipt.complete(ExecutionStatus::Failed);
    assert!(!receipt.is_signed());
    receipt.sign("signature".to_string());
    assert!(receipt.is_signed());

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipt.yaml");
    receipt.to_file(&path).unwrap();
    assert_eq!(Receipt::from_file(&path).unwrap(), receipt);
    assert_eq!(
        Receipt::from_json(&receipt.to_json().unwrap()).unwrap(),
        receipt
    );

    std::fs::write(&path, "not: a receipt").unwrap();
    assert!(Receipt::from_file(&path).is_err());
    assert!(Receipt::from_file(dir.path().join("absent")).is_err());
    assert!(Receipt::from_json("{").is_err());
}
