//! What a pipeline says about itself: its exports to other CI formats and the
//! findings of its comprehensive validation.

use attest::pipeline::exports::{ExportFormat, ExportOptions, MultiFormatExporter};
use attest::pipeline::{Pipeline, Step};
use std::collections::HashMap;

fn pipeline(yaml: &str) -> Pipeline {
    serde_yaml::from_str(yaml).expect("the pipeline parses")
}

/// A pipeline whose single step `s` has the given fields.
fn with_step(fields: &str) -> Pipeline {
    let indented: String = fields.lines().map(|l| format!("    {l}\n")).collect();
    pipeline(&format!(
        "version: '1.0'\nname: demo\nsteps:\n  s:\n{indented}"
    ))
}

/// Every finding, whatever its severity, as text.
fn findings(pipeline: &Pipeline) -> Vec<String> {
    let result = pipeline.validate_comprehensive();
    result
        .errors
        .iter()
        .chain(&result.warnings)
        .chain(&result.info)
        .map(|finding| finding.message.clone())
        .collect()
}

#[track_caller]
fn assert_finding(pipeline: &Pipeline, expected: &str) {
    let found = findings(pipeline);
    assert!(
        found.iter().any(|message| message.contains(expected)),
        "no finding says {expected:?}: {found:#?}"
    );
}

#[track_caller]
fn assert_no_finding(pipeline: &Pipeline, unexpected: &str) {
    let found = findings(pipeline);
    assert!(
        !found.iter().any(|message| message.contains(unexpected)),
        "a finding says {unexpected:?}: {found:#?}"
    );
}

fn two_steps() -> Pipeline {
    pipeline(
        "version: '1.0'\nname: demo\nsteps:\n  build:\n    run: make all\n    image: rust:1.89\n  check:\n    run: make check\n    needs: [build]\n",
    )
}

fn export(format: ExportFormat) -> String {
    MultiFormatExporter::export(
        &two_steps(),
        ExportOptions {
            format,
            output_file: None,
            template_dir: None,
            variables: HashMap::new(),
            include_cache: false,
            include_signatures: false,
            target_environment: None,
        },
    )
    .expect("the export succeeds")
}

#[test]
fn docker_compose_export_has_one_service_per_step() {
    let text = export(ExportFormat::DockerCompose);
    let parsed: serde_yaml::Value = serde_yaml::from_str(&text).expect("valid YAML");
    assert_eq!(parsed["services"]["build"]["image"], "rust:1.89");
    assert_eq!(parsed["services"]["build"]["command"], "make all");
    assert_eq!(parsed["services"]["check"]["command"], "make check");
}

#[test]
fn gitlab_export_has_one_job_per_step() {
    let text = export(ExportFormat::GitLabCI);
    let parsed: serde_yaml::Value = serde_yaml::from_str(&text).expect("valid YAML");
    assert_eq!(parsed["build"]["script"][0], "make all");
    assert_eq!(parsed["check"]["script"][0], "make check");
}

#[test]
fn github_export_runs_every_step() {
    let text = export(ExportFormat::GitHubActions);
    assert!(text.contains("name: demo"), "{text}");
    assert!(text.contains("make all"), "{text}");
    assert!(text.contains("make check"), "{text}");
    serde_yaml::from_str::<serde_yaml::Value>(&text).expect("valid YAML");
}

#[test]
fn makefile_export_has_one_target_per_step() {
    let text = export(ExportFormat::Makefile);
    assert!(text.contains(".PHONY: all clean"), "{text}");
    assert!(text.contains("\tmake all"), "{text}");
    assert!(text.contains("\tmake check"), "{text}");
}

#[test]
fn jenkins_export_has_one_stage_per_step() {
    let text = export(ExportFormat::Jenkins);
    assert!(text.contains("stage('build')"), "{text}");
    assert!(text.contains("make check"), "{text}");
}

#[test]
fn a_sound_pipeline_is_valid() {
    let result = two_steps().validate_comprehensive();
    assert!(result.is_valid);
    assert!(result.errors.is_empty());
    assert!(two_steps().validate().is_ok());
}

#[test]
fn an_empty_pipeline_is_refused() {
    let empty = pipeline("version: ''\nname: ''\nsteps: {}\n");
    assert!(!empty.validate_comprehensive().is_valid);
    assert_finding(&empty, "Pipeline version is required");
    assert_finding(&empty, "Pipeline name is empty");
    assert_finding(&empty, "Pipeline must contain at least one step");
    assert!(empty
        .validate()
        .unwrap_err()
        .to_string()
        .contains("version is required"));

    let no_steps = pipeline("version: '1.0'\nsteps: {}\n");
    assert_finding(&no_steps, "Consider adding a descriptive pipeline name");
    assert!(no_steps
        .validate()
        .unwrap_err()
        .to_string()
        .contains("at least one step"));
}

#[test]
fn a_newer_schema_asks_for_an_upgrade() {
    let newer = pipeline("schema_version: 9999\nversion: '1.0'\nsteps:\n  s:\n    run: 'true'\n");
    let refusal = newer.validate().unwrap_err().to_string();
    assert!(refusal.contains("upgrade attest"), "{refusal}");
}

#[test]
fn the_shape_of_name_and_version_is_checked() {
    let long = "x".repeat(60);
    let odd = pipeline(&format!(
        "version: beta\nname: {long}\nsteps:\n  s:\n    run: 'true'\n"
    ));
    assert_finding(&odd, "Version should start with a number");
    assert_finding(&odd, "Pipeline name is very long");
}

#[test]
fn dependencies_are_checked() {
    assert_finding(&with_step("run: 'true'\nneeds: [absent]"), "unknown step");
    assert_finding(
        &with_step("run: 'true'\nneeds: [s]"),
        "cannot depend on itself",
    );

    let mut many = String::from("version: '1.0'\nsteps:\n");
    let names: Vec<String> = (0..11).map(|n| format!("d{n}")).collect();
    for name in &names {
        many.push_str(&format!("  {name}:\n    run: 'true'\n"));
    }
    many.push_str(&format!(
        "  last:\n    run: 'true'\n    needs: [{}]\n",
        names.join(", ")
    ));
    let many = pipeline(&many);
    assert_finding(&many, "many dependencies");
    assert_finding(&many, "can be parallelized");
}

#[test]
fn a_long_chain_is_called_linear_then_deep() {
    let chain = |length: usize| {
        let mut yaml = String::from("version: '1.0'\nsteps:\n");
        for n in 0..length {
            yaml.push_str(&format!("  s{n}:\n    run: 'true'\n"));
            if n > 0 {
                yaml.push_str(&format!("    needs: [s{}]\n", n - 1));
            }
        }
        pipeline(&yaml)
    };
    assert_no_finding(&chain(3), "Linear pipeline detected");
    assert_finding(&chain(8), "Linear pipeline detected");
    assert_no_finding(&chain(8), "Very deep pipeline");
    assert_finding(&chain(25), "Very deep pipeline");
}

#[test]
fn risky_commands_are_reported() {
    for (command, expected) in [
        ("echo ${USER_INPUT}", "Potential shell injection"),
        ("curl https://example.invalid/x", "Network access detected"),
        ("chmod 777 out", "File permission changes detected"),
        ("find / -name x", "System-wide search detected"),
        ("rm -rf /", "Potentially dangerous command detected"),
        ("cp a /usr/local/bin", "Hardcoded system paths detected"),
    ] {
        assert_finding(&with_step(&format!("run: '{command}'")), expected);
        assert_no_finding(&with_step("run: make"), expected);
    }
    assert_finding(&with_step("run: ''"), "Step has empty run command");
}

#[test]
fn paths_outside_the_workspace_are_refused() {
    let input = with_step("run: make\ninputs: [/etc/hosts]");
    assert_finding(&input, "Absolute input path not allowed: /etc/hosts");
    let output = with_step("run: make\noutputs: [/tmp/out]");
    assert_finding(&output, "Absolute output path not allowed: /tmp/out");

    let step = |pipeline: &Pipeline| -> Step { pipeline.steps["s"].clone() };
    for (pipeline, expected) in [
        (input, "absolute input path"),
        (output, "absolute output path"),
        (with_step("run: ''"), "empty run command"),
    ] {
        let refusal = step(&pipeline).validate("s").unwrap_err().to_string();
        assert!(refusal.contains(expected), "{refusal}");
    }
}

#[test]
fn secrets_in_the_environment_are_reported() {
    let global =
        pipeline("version: '1.0'\nenv:\n  DEPLOY_TOKEN: x\nsteps:\n  s:\n    run: 'true'\n");
    assert_finding(
        &global,
        "Sensitive global environment variable: DEPLOY_TOKEN",
    );

    let local = with_step("run: make\nenv:\n  API_SECRET: abcdefghijklmnopqrstuvwxyz0123");
    assert_finding(
        &local,
        "Sensitive environment variable name detected: API_SECRET",
    );
    assert_finding(&local, "Potential hardcoded secret");
    assert_no_finding(
        &with_step("run: make\nenv:\n  MODE: fast"),
        "Potential hardcoded secret",
    );
}

#[test]
fn limits_and_images_are_reported() {
    assert_finding(
        &with_step("run: make\ntimeout_secs: 90000"),
        "Very long timeout",
    );
    assert_finding(
        &with_step("run: make\ntimeout_secs: 2"),
        "Very short timeout",
    );
    assert_finding(
        &with_step("run: make\nimage: alpine:latest"),
        "Using 'latest' tag",
    );
    assert_finding(
        &with_step("run: make\nimage: alpine"),
        "Consider specifying explicit image tag",
    );
}

#[test]
fn caching_and_outputs_are_reported() {
    assert_finding(
        &with_step("run: make\ncache: false\ninputs: [a, b, c, d, e, f]"),
        "Caching disabled for step with many inputs",
    );
    assert_finding(
        &with_step("run: make\noutputs: [node_modules]"),
        "Large directory in outputs",
    );
}

#[test]
fn attestation_settings_are_reported() {
    let unsigned = pipeline(
        "version: '1.0'\nsteps:\n  s:\n    run: 'true'\nattestation:\n  sign_all_steps: false\n  verify_dependencies: true\n  require_reproducible: true\n",
    );
    assert_finding(&unsigned, "Requiring reproducible builds without signing");
    assert_finding(&unsigned, "no dependencies found");

    let signed = pipeline(
        "version: '1.0'\nsteps:\n  s:\n    run: 'true'\nattestation:\n  sign_all_steps: true\n  verify_dependencies: false\n  require_reproducible: false\n",
    );
    assert_finding(&signed, "no specific attestation configuration");

    let step = with_step(
        "run: date\nattestation:\n  type: slsa\n  reproducible: true\n  generate_slsa: true\n  verify_chain: false",
    );
    assert_finding(&step, "uses date command");
    assert_finding(&step, "SLSA generation enabled but no outputs declared");
    assert_no_finding(&step, "Attestation type 'slsa' used by");
    let settings = "    run: make\n    attestation:\n      type: slsa\n      reproducible: false\n      generate_slsa: false\n      verify_chain: false\n";
    assert_finding(
        &pipeline(&format!(
            "version: '1.0'\nsteps:\n  a:\n{settings}  b:\n{settings}"
        )),
        "Attestation type 'slsa' used by 2 steps",
    );
    assert_finding(
        &with_step(
            "run: make\nattestation:\n  type: ''\n  reproducible: false\n  generate_slsa: false\n  verify_chain: false",
        ),
        "Attestation type is required",
    );
}

#[test]
fn the_shorthand_exports_match_the_exporter() {
    let pipeline = two_steps();
    for (shorthand, format) in [
        (
            pipeline.export_docker_compose(),
            ExportFormat::DockerCompose,
        ),
        (pipeline.export_gitlab_ci(), ExportFormat::GitLabCI),
        (
            pipeline.export_github_actions(),
            ExportFormat::GitHubActions,
        ),
        (pipeline.export_makefile(), ExportFormat::Makefile),
        (pipeline.export_jenkins(), ExportFormat::Jenkins),
    ] {
        assert_eq!(shorthand.expect("the export succeeds"), export(format));
    }
}
