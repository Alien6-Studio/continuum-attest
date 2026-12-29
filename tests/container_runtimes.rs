//! What the container sandboxes ask of docker, podman, ctr and cosign.
//!
//! Each tool is a shim that records its arguments, so the tests check the
//! command lines, which is where the isolation is decided, without a runtime.
#![cfg(unix)]

use attest::crypto::image_verification::{
    verify_container_signature, verify_container_signature_with_config, EnforcementLevel,
    ImageVerificationConfig, ImageVerifier,
};
use attest::sandbox::container::{
    ContainerRunConfig, ContainerRuntimeTrait, ContainerSandbox, ContainerUtils, ContainerdRuntime,
    DockerRuntime, PodmanRuntime, ResourceLimits,
};
use attest::sandbox::enhanced_container::EnhancedContainerSandbox;
use attest::sandbox::{
    ContainerConfig, ContainerRuntime, IsolationLevel, NetworkPolicy, Sandbox, SandboxConfig,
    SecurityLevel, VolumeMount,
};
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Every shim appends its arguments to `<tool>.log`, one per line, and closes
/// the call with a separator. An image name selects the behaviour, so tests
/// can run in parallel against the same shims.
const RUNTIME: &str = r#"#!/bin/sh
log="$(dirname "$0")/$(basename "$0").log"
{ printf '%s\n' "$@"; echo '===='; } | tee -a "$log" > /dev/null
case "$1" in
  version) exit 0 ;;
  inspect)
    case "$*" in
      *with-digest*) echo '[registry/with-digest@sha256:abc123]'; exit 0 ;;
    esac
    exit 1 ;;
  logs)
    echo 'seccomp: killed pid=42 syscall=ptrace' >&2
    echo 'seccomp denied something' >&2
    echo 'ordinary line' >&2
    exit 0 ;;
esac
case "$*" in
  *failing-image*) echo 'boom' >&2; exit 7 ;;
esac
echo 'ran'
"#;

const COSIGN: &str = r#"#!/bin/sh
log="$(dirname "$0")/cosign.log"
{ printf '%s\n' "$@"; echo '===='; } | tee -a "$log" > /dev/null
case "$*" in
  *unsigned*) echo 'no matching signatures' >&2; exit 1 ;;
  *garbled*) echo 'not json' ;;
  *no-entries*) echo '[]' ;;
  *not-a-list*) echo '{}' ;;
  *) echo '[{"optional":{"Subject":"ci@example.com","Issuer":"https://issuer.example"},"bundle":{"Payload":"entry"}}]' ;;
esac
"#;

/// Install the shims and put them first on PATH, once for the process.
fn shims() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap().keep();
        for (name, body) in [
            ("docker", RUNTIME),
            ("podman", RUNTIME),
            ("ctr", RUNTIME),
            ("cosign", COSIGN),
        ] {
            let path = dir.join(name);
            std::fs::write(&path, body).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = std::env::var("PATH").unwrap_or_default();
        std::env::set_var("PATH", format!("{}:{path}", dir.display()));
        dir
    })
}

/// The recorded calls of `tool` that mention `marker`.
fn calls(tool: &str, marker: &str) -> Vec<Vec<String>> {
    let log = std::fs::read_to_string(shims().join(format!("{tool}.log"))).unwrap_or_default();
    log.split("====\n")
        .map(|call| call.lines().map(str::to_string).collect::<Vec<_>>())
        .filter(|call| call.iter().any(|arg| arg.contains(marker)))
        .collect()
}

fn has_pair(call: &[String], option: &str, value: &str) -> bool {
    call.windows(2)
        .any(|pair| pair[0] == option && pair[1] == value)
}

fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

fn volume(host: &str, container: &str, read_only: bool) -> VolumeMount {
    VolumeMount {
        host_path: PathBuf::from(host),
        container_path: PathBuf::from(container),
        read_only,
    }
}

fn container(image: &str, runtime: ContainerRuntime) -> ContainerConfig {
    ContainerConfig {
        image: image.to_string(),
        volumes: vec![],
        environment: HashMap::new(),
        working_dir: None,
        user: None,
        entrypoint: None,
        runtime,
    }
}

fn run_config(image: &str) -> ContainerRunConfig {
    ContainerRunConfig {
        container_id: format!("id-{image}"),
        image: image.to_string(),
        command: "make".to_string(),
        args: args(&["all"]),
        environment: env(&[("LANG", "C")]),
        working_dir: Some(PathBuf::from("/workspace")),
        volumes: vec![
            volume("/tmp/in", "/in", true),
            volume("/tmp/out", "/out", false),
        ],
        user: Some("1000:1000".to_string()),
        entrypoint: Some(args(&["/entry"])),
        network_mode: "none".to_string(),
        temp_dir: PathBuf::from("/tmp"),
        resource_limits: ResourceLimits {
            memory_mb: Some(512),
            cpu_cores: Some(1.5),
            timeout_secs: Some(30),
        },
    }
}

#[tokio::test]
async fn docker_and_podman_receive_the_whole_configuration() {
    shims();
    let docker: Box<dyn ContainerRuntimeTrait> = Box::new(DockerRuntime::new().unwrap());
    let podman: Box<dyn ContainerRuntimeTrait> = Box::new(PodmanRuntime::new().unwrap());
    for runtime in [docker, podman] {
        let name = runtime.runtime_name();
        let image = format!("full-config-{name}");
        assert!(runtime.is_available().unwrap());

        let result = runtime.run_container(&run_config(&image)).await.unwrap();
        assert_eq!((result.exit_code, result.stdout.as_str()), (0, "ran\n"));

        let recorded = calls(name, &image);
        let call = &recorded[0];
        assert_eq!(call[..2], ["run", "--rm"], "{name}");
        for (option, value) in [
            ("--name", format!("id-{image}").as_str()),
            ("--network", "none"),
            ("--memory", "512m"),
            ("--cpus", "1.5"),
            ("-e", "LANG=C"),
            ("-v", "/tmp/in:/in:ro"),
            ("-v", "/tmp/out:/out"),
            ("-w", "/workspace"),
            ("--user", "1000:1000"),
        ] {
            assert!(
                has_pair(call, option, value),
                "{name} {option} {value}: {call:?}"
            );
        }
        assert_eq!(call[call.len() - 3..], [image.as_str(), "make", "all"]);

        runtime
            .remove_container(&format!("id-{image}"))
            .await
            .unwrap();
        assert_eq!(
            calls(name, &image).last().unwrap()[..],
            ["rm", "-f", format!("id-{image}").as_str()]
        );
    }
    assert!(has_pair(
        &calls("docker", "full-config-docker")[0],
        "--entrypoint",
        "/entry"
    ));
}

#[tokio::test]
async fn containerd_runs_and_deletes_through_ctr() {
    shims();
    let runtime = ContainerdRuntime::new().unwrap();
    assert_eq!(runtime.runtime_name(), "containerd");
    assert!(runtime.is_available().unwrap());
    let result = runtime
        .run_container(&run_config("ctr-image"))
        .await
        .unwrap();
    assert_eq!(result.exit_code, 0);
    runtime.remove_container("id-ctr-image").await.unwrap();
    assert_eq!(
        calls("ctr", "ctr-image"),
        [
            args(&["run", "--rm", "ctr-image", "id-ctr-image", "make", "all"]),
            args(&["container", "delete", "id-ctr-image"]),
        ]
    );
}

#[tokio::test]
async fn a_failing_container_reports_its_exit_code_and_stderr() {
    shims();
    let result = DockerRuntime::new()
        .unwrap()
        .run_container(&run_config("failing-image"))
        .await
        .unwrap();
    assert_eq!((result.exit_code, result.stderr.as_str()), (7, "boom\n"));
}

#[tokio::test]
async fn a_container_step_runs_without_network_once_its_image_is_verified() {
    shims();
    let mut config = container("signed-step", ContainerRuntime::Docker);
    config.environment = env(&[("FROM_CONFIG", "1")]);
    let sandbox = ContainerSandbox::new(config).unwrap();
    assert!(sandbox.check_runtime_available().unwrap());
    let (enabled, verification) = sandbox.get_verification_status();
    assert!(enabled && verification.unwrap().require_signatures);
    assert!(sandbox.verify_image().await.unwrap().is_valid);

    let result = sandbox
        .execute("make", &args(&["all"]), &env(&[("STEP", "1")]), None)
        .await
        .unwrap();
    assert_eq!(result.exit_code, 0);

    let recorded = calls("docker", "signed-step");
    let run = recorded.iter().find(|call| call[0] == "run").unwrap();
    assert!(has_pair(run, "--network", "none"), "{run:?}");
    assert!(has_pair(run, "-e", "FROM_CONFIG=1"), "{run:?}");
    assert!(has_pair(run, "-e", "STEP=1"), "{run:?}");
}

#[tokio::test]
async fn an_unsigned_image_is_never_run() {
    shims();
    for runtime in [ContainerRuntime::Podman, ContainerRuntime::Containerd] {
        let sandbox = ContainerSandbox::new(container("unsigned-step", runtime)).unwrap();
        let error = sandbox
            .execute("make", &[], &HashMap::new(), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("Image verification error for unsigned-step"),
            "{error}"
        );
    }
    for tool in ["podman", "ctr"] {
        assert!(calls(tool, "unsigned-step")
            .iter()
            .all(|call| call[0] != "run"));
    }
}

#[tokio::test]
async fn verification_can_be_configured_per_sandbox() {
    shims();
    let verification = ImageVerificationConfig {
        require_signatures: false,
        ..Default::default()
    };
    for runtime in [
        ContainerRuntime::Docker,
        ContainerRuntime::Podman,
        ContainerRuntime::Containerd,
    ] {
        let sandbox = ContainerSandbox::new_with_verification(
            container("unsigned-but-allowed", runtime),
            verification.clone(),
        )
        .unwrap();
        let verified = sandbox.verify_image().await.unwrap();
        assert_eq!(verified.messages, ["Signature verification disabled"]);
        let result = sandbox.execute("make", &[], &HashMap::new(), None).await;
        assert_eq!(result.unwrap().exit_code, 0);
    }
}

#[test]
fn the_ready_made_configurations_do_not_run_as_root() {
    shims();
    assert!(ContainerUtils::is_container_runtime_available());
    assert!(matches!(
        ContainerUtils::detect_runtime(),
        Some(ContainerRuntime::Docker)
    ));
    let default = ContainerUtils::default_container_config("image");
    assert_eq!(default.user.as_deref(), Some("1000:1000"));
    assert_eq!(default.working_dir, Some(PathBuf::from("/workspace")));

    let secure = ContainerUtils::secure_attest_config("image");
    assert_eq!(secure.user.as_deref(), Some("65534:65534"));
    assert_eq!(secure.environment["ATTEST_CONTAINER_MODE"], "1");
    assert_eq!(secure.environment["HOME"], "/tmp");
}

/// Run one hardened step and return the `run` call it produced.
async fn hardened_run(
    config: ContainerConfig,
    level: SecurityLevel,
    network: NetworkPolicy,
) -> Vec<String> {
    let tool = match config.runtime {
        ContainerRuntime::Docker => "docker",
        ContainerRuntime::Podman => "podman",
        ContainerRuntime::Containerd => "ctr",
    };
    let image = config.image.clone();
    let mut sandbox = EnhancedContainerSandbox::new(config, level, network).unwrap();
    let result = sandbox
        .execute_secure(
            "make",
            &args(&["all"]),
            &env(&[("STEP", "1"), ("LD_PRELOAD", "/evil.so"), ("PATH", "/evil")]),
            Some(Path::new("/workspace")),
        )
        .await
        .unwrap();
    assert_eq!((result.exit_code, result.stdout.as_str()), (0, "ran\n"));
    calls(tool, &image)
        .into_iter()
        .find(|call| call[0] == "run")
        .unwrap()
}

#[tokio::test]
async fn hardening_grows_with_the_security_level() {
    shims();
    for (image, runtime, privileges) in [
        (
            "level-docker",
            ContainerRuntime::Docker,
            "no-new-privileges:true",
        ),
        (
            "level-podman",
            ContainerRuntime::Podman,
            "no-new-privileges",
        ),
    ] {
        for (level, name, memory, cpus) in [
            (SecurityLevel::Minimal, "minimal", "1024m", "2"),
            (SecurityLevel::Standard, "standard", "512m", "1"),
            (SecurityLevel::Maximum, "maximum", "256m", "0.5"),
        ] {
            let config = container(&format!("{image}-{name}"), runtime.clone());
            let call = hardened_run(config, level, NetworkPolicy::Disabled).await;
            assert!(
                call.iter().any(|arg| arg.starts_with("seccomp=")),
                "{call:?}"
            );
            assert!(has_pair(&call, "--network", "none"));
            assert!(has_pair(&call, "--memory", memory));
            assert!(has_pair(&call, "--cpus", cpus));
            assert!(has_pair(&call, "--user", "65534:65534"));
            assert!(has_pair(&call, "-w", "/workspace"));
            assert!(has_pair(
                &call,
                "-e",
                &format!("ATTEST_SECURITY_LEVEL={name}")
            ));
            assert!(has_pair(&call, "-e", "STEP=1"));
            assert!(
                !call.iter().any(|arg| arg.contains("/evil")),
                "loader and path overrides must not reach the container: {call:?}"
            );

            let hardened = name != "minimal";
            assert_eq!(has_pair(&call, "--security-opt", privileges), hardened);
            assert_eq!(has_pair(&call, "--cap-drop", "ALL"), hardened);
            assert_eq!(call.iter().any(|arg| arg == "--read-only"), hardened);

            let bounded = name == "maximum" && image == "level-docker";
            assert_eq!(has_pair(&call, "--pids-limit", "100"), bounded);
            assert_eq!(has_pair(&call, "--ulimit", "nofile=1024:1024"), bounded);
        }
    }
}

#[tokio::test]
async fn only_safe_volumes_are_mounted_and_never_writable() {
    shims();
    let mut config = container("volumes-image", ContainerRuntime::Docker);
    config.volumes = vec![
        volume("/tmp/sources", "/src", false),
        volume("/etc", "/host-etc", true),
        volume("/home/someone", "/home", true),
    ];
    let call = hardened_run(config, SecurityLevel::Standard, NetworkPolicy::Restricted).await;
    assert!(has_pair(&call, "--network", "bridge"));
    let mounts: Vec<_> = call
        .windows(2)
        .filter(|pair| pair[0] == "-v")
        .map(|pair| pair[1].as_str())
        .collect();
    assert_eq!(mounts.len(), 2, "{mounts:?}");
    assert_eq!(mounts[0], "/tmp/sources:/src:ro");
    assert!(mounts[1].ends_with(":/workspace"), "{mounts:?}");
}

#[tokio::test]
async fn containerd_falls_back_to_a_plain_run() {
    shims();
    let config = container("plain-ctr", ContainerRuntime::Containerd);
    let call = hardened_run(config, SecurityLevel::Standard, NetworkPolicy::Full).await;
    assert_eq!(call[..3], ["run", "--rm", "plain-ctr"]);
    assert_eq!(call[call.len() - 2..], ["make", "all"]);
}

#[tokio::test]
async fn blocked_system_calls_are_counted_and_reported() {
    shims();
    let mut sandbox = EnhancedContainerSandbox::new(
        container("noisy-image", ContainerRuntime::Docker),
        SecurityLevel::Maximum,
        NetworkPolicy::Disabled,
    )
    .unwrap();
    assert_eq!(sandbox.get_violation_stats().0, 0);
    sandbox
        .execute_secure("make", &[], &HashMap::new(), None)
        .await
        .unwrap();
    assert_eq!(
        sandbox.get_violation_stats(),
        (2, args(&["ptrace", "unknown"]))
    );

    let report: serde_json::Value =
        serde_json::from_str(&sandbox.export_security_report().unwrap()).unwrap();
    assert_eq!(report["security_level"], "maximum");
    assert_eq!(report["network_policy"], "disabled");
    let violations = report["seccomp"]["violations"].to_string();
    assert!(
        violations.contains("ptrace") && violations.contains("42"),
        "{violations}"
    );
}

fn sandbox_config(level: IsolationLevel, image: Option<&str>) -> SandboxConfig {
    SandboxConfig {
        isolation_level: level,
        container_config: image.map(|image| container(image, ContainerRuntime::Docker)),
        security_level: SecurityLevel::Standard,
        ..Default::default()
    }
}

#[tokio::test]
async fn the_sandbox_hands_container_steps_to_the_right_runtime() {
    shims();
    let mut plain = Sandbox::new(sandbox_config(
        IsolationLevel::Container,
        Some("via-container"),
    ))
    .unwrap();
    let result = plain
        .execute("make", &[], &HashMap::new(), None)
        .await
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert!(result.deterministic_timestamp.is_some());
    assert!(!plain.has_enhanced_security());

    let mut strict = Sandbox::new(sandbox_config(
        IsolationLevel::StrictContainer,
        Some("via-strict"),
    ))
    .unwrap();
    let result = strict
        .execute("make", &[], &HashMap::new(), None)
        .await
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert!(strict.has_enhanced_security());
    assert!(strict.get_violation_stats().0 >= 2);
    assert!(strict.export_security_report().unwrap().is_some());

    let run = |image| {
        calls("docker", image)
            .into_iter()
            .find(|call| call[0] == "run")
            .unwrap()
    };
    assert!(!has_pair(&run("via-container"), "--cap-drop", "ALL"));
    assert!(has_pair(&run("via-strict"), "--cap-drop", "ALL"));
}

#[tokio::test]
async fn isolation_that_cannot_be_provided_is_an_error() {
    shims();
    for level in [IsolationLevel::Container, IsolationLevel::StrictContainer] {
        let error = Sandbox::new(sandbox_config(level, None)).err().unwrap();
        assert!(
            error.to_string().contains("Container config required"),
            "{error}"
        );
    }
    let mut vm = Sandbox::new(sandbox_config(IsolationLevel::VM, None)).unwrap();
    let error = vm
        .execute("true", &[], &HashMap::new(), None)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("not yet implemented"), "{error}");
}

#[tokio::test]
async fn a_verified_image_reports_its_digest_and_signer() {
    shims();
    let verifier = ImageVerifier::new(ImageVerificationConfig::default()).unwrap();
    let result = verifier
        .verify_image_signature("with-digest")
        .await
        .unwrap();
    assert!(result.is_valid);
    assert_eq!(result.image_digest, "sha256:abc123");
    let signature = result.signature_info.unwrap();
    assert_eq!(signature.signer, "ci@example.com");
    assert_eq!(
        signature.oidc_issuer.as_deref(),
        Some("https://issuer.example")
    );
    assert_eq!(signature.transparency_log_entry.as_deref(), Some("entry"));

    let call = &calls("cosign", "with-digest")[0];
    assert_eq!(call[..3], ["verify", "--output", "json"]);
    assert!(has_pair(call, "--rekor-url", "https://rekor.sigstore.dev"));

    assert!(verify_container_signature("plain-reference").await.unwrap());
    let batch = verifier
        .verify_images_batch(&args(&["batch-one", "batch-two"]))
        .await
        .unwrap();
    assert_eq!(batch.len(), 2);
    assert_eq!(
        batch[1].image_digest, "batch-two",
        "no digest: the reference"
    );
}

#[tokio::test]
async fn trusted_keys_replace_the_keyless_identity() {
    shims();
    let config = ImageVerificationConfig {
        trusted_keys: args(&["one.pub", "two.pub"]),
        verify_transparency_log: false,
        ..Default::default()
    };
    verify_container_signature_with_config("keyed-image", config)
        .await
        .unwrap();
    let call = &calls("cosign", "keyed-image")[0];
    assert!(has_pair(call, "--key", "one.pub") && has_pair(call, "--key", "two.pub"));
    assert!(call.iter().any(|arg| arg == "--insecure-ignore-tlog"));
    assert!(!call
        .iter()
        .any(|arg| arg.starts_with("--certificate-identity")));
}

#[tokio::test]
async fn a_failed_verification_blocks_only_under_strict_enforcement() {
    shims();
    let mut verifier = ImageVerifier::new(ImageVerificationConfig::default()).unwrap();
    for image in ["unsigned", "garbled", "no-entries"] {
        let error = verifier.verify_image_signature(image).await.unwrap_err();
        assert!(
            error.to_string().contains("verification failed for"),
            "{image}: {error}"
        );
    }
    assert!(!verifier
        .verify_images_batch(&args(&["unsigned"]))
        .await
        .is_ok());

    for level in [EnforcementLevel::Warn, EnforcementLevel::Audit] {
        let config = ImageVerificationConfig {
            enforcement_level: level,
            ..Default::default()
        };
        verifier.update_config(config).unwrap();
        let result = verifier.verify_image_signature("unsigned").await.unwrap();
        assert!(result.is_valid && result.signature_info.is_none());
        assert!(
            result
                .messages
                .iter()
                .any(|m| m.contains("no matching signatures")),
            "{:?}",
            result.messages
        );
    }

    let result = verifier.verify_image_signature("not-a-list").await.unwrap();
    assert_eq!(result.signature_info.unwrap().signer, "unknown");
}
