//! The policies a sandbox applies: fixed time and environment, seccomp
//! profiles, and filesystem rules.

use attest::sandbox::deterministic::{DeterministicEnv, DeterministicTime};
use attest::sandbox::filesystem_security::{
    AccessMode, FilesystemSecurityManager, FilesystemSecurityPolicy,
};
use attest::sandbox::seccomp::{
    ArgOp, SeccompAction, SeccompManager, SeccompProfile, SeccompViolation, SecurityLevel,
    SyscallArg, SyscallRule, ViolationDetector,
};
use attest::utc::UtcTime;
use std::collections::{HashMap, HashSet};
use std::path::Path;

fn instant() -> UtcTime {
    UtcTime::from_ymd_hms(2025, 3, 4, 5, 6, 7).unwrap()
}

#[test]
fn virtual_time_only_moves_when_told_to() {
    let time = DeterministicTime::new(None).unwrap();
    let start = UtcTime::from_ymd_hms(2024, 1, 1, 0, 0, 0).unwrap();
    assert_eq!(time.current_time(), start);
    time.advance_time(90);
    assert_eq!(
        time.current_time().unix_seconds(),
        start.unix_seconds() + 90
    );
    time.reset_time();
    assert_eq!(time.current_time(), start);
}

#[test]
fn a_fixed_timestamp_never_moves() {
    let time = DeterministicTime::new(Some(instant())).unwrap();
    time.advance_time(90);
    assert_eq!(time.current_time(), instant());
    let seconds = instant().unix_seconds();
    assert_eq!(time.deterministic_seed(), seconds as u64);
    assert_eq!(time.temp_dir_name("build"), format!("build_{seconds}"));
}

#[test]
fn the_time_variables_describe_one_instant() {
    let env = DeterministicTime::new(Some(instant()))
        .unwrap()
        .environment_variables();
    let seconds = instant().unix_seconds().to_string();
    for (name, value) in [
        ("SOURCE_DATE_EPOCH", seconds.as_str()),
        ("ATTEST_FIXED_TIMESTAMP", &seconds),
        ("BUILD_TIMESTAMP", &seconds),
        ("ATTEST_YEAR", "2025"),
        ("ATTEST_MONTH", "03"),
        ("ATTEST_DAY", "04"),
        ("ATTEST_HOUR", "05"),
        ("ATTEST_MINUTE", "06"),
        ("ATTEST_SECOND", "07"),
        ("BUILD_DATE", "2025-03-04"),
        ("BUILD_TIME", "05:06:07"),
        ("ATTEST_ISO_DATETIME", "2025-03-04T05:06:07Z"),
    ] {
        assert_eq!(env.get(name).map(String::as_str), Some(value), "{name}");
    }
}

#[test]
fn sanitizing_removes_what_varies_and_keeps_the_rest() {
    let mut env: HashMap<String, String> = ["RANDOM", "PWD", "HOSTNAME", "SHLVL", "KEPT", "LANG"]
        .into_iter()
        .map(|name| (name.to_string(), "before".to_string()))
        .collect();
    DeterministicEnv::sanitize_environment(&mut env);
    for removed in ["RANDOM", "PWD", "HOSTNAME", "SHLVL"] {
        assert!(!env.contains_key(removed), "{removed} is still there");
    }
    assert_eq!(env["KEPT"], "before");
    assert_eq!(env["LANG"], "C");
    assert_eq!(env["LC_ALL"], "C");
    assert_eq!(env["TZ"], "UTC");
}

#[test]
fn the_minimal_environment_ignores_the_caller() {
    let mut env = DeterministicEnv::minimal_environment();
    assert_eq!(env["USER"], "attest");
    assert_eq!(env["HOME"], "/tmp/attest-home");
    assert_eq!(env["TZ"], "UTC");
    DeterministicEnv::setup_deterministic_random(&mut env, 42);
    assert_eq!(env["PYTHONHASHSEED"], "42");
    assert_eq!(env["ATTEST_RANDOM_SEED"], "42");
}

#[test]
fn each_security_level_has_its_profile() {
    let mut manager = SeccompManager::new();
    let mut names = manager.list_profiles();
    names.sort_unstable();
    assert_eq!(names, ["maximum", "minimal", "standard"]);
    for (level, name) in [
        (SecurityLevel::Minimal, "minimal"),
        (SecurityLevel::Standard, "standard"),
        (SecurityLevel::Maximum, "maximum"),
    ] {
        assert_eq!(manager.get_profile_for_level(level).unwrap().name, name);
    }

    assert!(manager.get_current_profile().is_none());
    manager.set_profile("standard").unwrap();
    assert!(manager.set_profile("absent").is_err());
    assert_eq!(manager.get_current_profile().unwrap().name, "standard");
}

fn custom_profile() -> SeccompProfile {
    let rule = |syscall: &str, action, args| SyscallRule {
        syscall: syscall.to_string(),
        action,
        args,
        comment: None,
    };
    let ops = [
        ArgOp::NotEqual,
        ArgOp::LessThan,
        ArgOp::LessEqual,
        ArgOp::Equal,
        ArgOp::GreaterEqual,
        ArgOp::GreaterThan,
    ];
    let args = ops
        .into_iter()
        .map(|op| SyscallArg {
            index: 1,
            value: 7,
            op,
        })
        .collect();
    SeccompProfile {
        name: "custom".to_string(),
        default_action: SeccompAction::Kill,
        rules: vec![
            rule("read", SeccompAction::Allow, args),
            rule("ptrace", SeccompAction::Trap, vec![]),
            rule("open", SeccompAction::Trace, vec![]),
            rule("close", SeccompAction::Log, vec![]),
            rule("mount", SeccompAction::Kill, vec![]),
        ],
        architectures: vec!["SCMP_ARCH_X86_64".to_string()],
        description: "for the test".to_string(),
    }
}

#[test]
fn a_custom_profile_is_loaded_counted_and_rendered() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("custom.json");
    std::fs::write(&source, serde_json::to_vec(&custom_profile()).unwrap()).unwrap();

    let mut manager = SeccompManager::default();
    manager.load_profile_from_file(&source).unwrap();

    let stats = manager.get_profile_stats("custom").unwrap();
    assert_eq!(stats.total_rules, 5);
    assert_eq!(stats.allowed_syscalls, 1);
    assert_eq!(stats.blocked_syscalls, 2);
    assert_eq!(stats.traced_syscalls, 2);
    assert_eq!(stats.default_action, SeccompAction::Kill);
    assert!(manager.get_profile_stats("absent").is_none());

    let rendered: serde_json::Value =
        serde_json::from_str(&manager.generate_container_profile("custom").unwrap()).unwrap();
    assert_eq!(rendered["defaultAction"], "SCMP_ACT_KILL");
    let actions: Vec<_> = rendered["syscalls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|call| call["action"].as_str().unwrap())
        .collect();
    assert_eq!(
        actions,
        [
            "SCMP_ACT_ALLOW",
            "SCMP_ACT_TRAP",
            "SCMP_ACT_TRACE",
            "SCMP_ACT_LOG",
            "SCMP_ACT_KILL"
        ]
    );
    let ops: Vec<_> = rendered["syscalls"][0]["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|arg| arg["op"].as_str().unwrap())
        .collect();
    assert_eq!(
        ops,
        [
            "SCMP_CMP_NE",
            "SCMP_CMP_LT",
            "SCMP_CMP_LE",
            "SCMP_CMP_EQ",
            "SCMP_CMP_GE",
            "SCMP_CMP_GT"
        ]
    );

    let copy = directory.path().join("copy.json");
    manager.save_profile_to_file("custom", &copy).unwrap();
    let copied: SeccompProfile = serde_json::from_slice(&std::fs::read(&copy).unwrap()).unwrap();
    assert_eq!(copied.name, "custom");
    assert_eq!(copied.rules.len(), 5);
}

#[test]
fn unusable_profiles_are_refused() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.json");
    let mut manager = SeccompManager::new();
    assert!(manager.generate_container_profile("absent").is_err());
    assert!(manager.save_profile_to_file("absent", &path).is_err());
    assert!(!path.exists());
    assert!(manager.load_profile_from_file(&path).is_err());
    std::fs::write(&path, "{").unwrap();
    assert!(manager.load_profile_from_file(&path).is_err());
    assert!(manager
        .save_profile_to_file("minimal", directory.path())
        .is_err());
}

#[test]
fn the_detector_keeps_the_latest_violations() {
    let mut detector = ViolationDetector::new(2);
    for pid in 1..=3 {
        detector.record_violation(SeccompViolation {
            timestamp: instant(),
            pid,
            syscall: "ptrace".to_string(),
            action: SeccompAction::Kill,
            context: "test".to_string(),
        });
    }
    assert_eq!(detector.violations_count(), 2);
    let pids: Vec<_> = detector.get_violations().iter().map(|v| v.pid).collect();
    assert_eq!(pids, [2, 3]);
    let exported: serde_json::Value =
        serde_json::from_str(&detector.export_violations().unwrap()).unwrap();
    assert_eq!(exported[1]["pid"], 3);
    detector.clear_violations();
    assert_eq!(detector.violations_count(), 0);
}

#[test]
fn system_paths_are_closed_and_the_workspace_is_open() {
    let mut manager = FilesystemSecurityManager::with_default_policy();
    let mut check = |path: &str, mode| manager.check_path_access(Path::new(path), mode).unwrap();
    assert!(check("/workspace/out.txt", AccessMode::ReadWrite));
    assert!(check("/tmp/out.txt", AccessMode::ReadWrite));
    assert!(!check("/etc/passwd", AccessMode::ReadOnly));
    assert!(!check("/proc/self", AccessMode::ReadOnly));
    assert!(!check("/workspace/tool.EXE", AccessMode::ReadOnly));
    assert!(!check("../outside", AccessMode::ReadOnly));

    let contexts: Vec<_> = manager
        .get_violations()
        .iter()
        .map(|violation| violation.context.clone())
        .collect();
    assert_eq!(contexts.len(), 4, "{contexts:?}");
    assert!(contexts[0].contains("Access denied by policy rule"));
    assert!(contexts[2].contains("Forbidden file extension: exe"));
    assert!(contexts[3].contains("Path traversal detected"));

    let exported: serde_json::Value =
        serde_json::from_str(&manager.export_violations().unwrap()).unwrap();
    assert_eq!(exported.as_array().unwrap().len(), 4);
    manager.clear_violations();
    assert!(manager.get_violations().is_empty());
}

#[test]
fn an_extension_allowlist_excludes_everything_else() {
    let mut manager = FilesystemSecurityManager::new(FilesystemSecurityPolicy {
        allowed_extensions: Some(HashSet::from(["rs".to_string()])),
        ..FilesystemSecurityPolicy::default()
    });
    assert!(manager
        .check_path_access(Path::new("/workspace/a.rs"), AccessMode::ReadWrite)
        .unwrap());
    assert!(!manager
        .check_path_access(Path::new("/workspace/a.py"), AccessMode::ReadWrite)
        .unwrap());
}

#[test]
fn sizes_are_limited_per_file_and_in_total() {
    let mut manager = FilesystemSecurityManager::new(FilesystemSecurityPolicy {
        max_file_size: Some(10),
        max_disk_usage: Some(25),
        ..FilesystemSecurityPolicy::default()
    });
    let file = Path::new("/workspace/a");
    assert!(manager.check_file_size(file, 10).unwrap());
    assert!(!manager.check_file_size(file, 11).unwrap());
    assert!(manager.track_disk_usage(file, 20).unwrap());
    assert!(!manager.track_disk_usage(Path::new("/tmp/b"), 6).unwrap());
    assert_eq!(manager.get_violations().len(), 2);
}

#[test]
fn the_strict_policy_is_tighter_than_the_default() {
    let mut strict = FilesystemSecurityManager::with_strict_policy();
    let mut default = FilesystemSecurityManager::with_default_policy();
    let file = Path::new("/workspace/a");
    let size = 50 * 1024 * 1024;
    assert!(default.check_file_size(file, size).unwrap());
    assert!(!strict.check_file_size(file, size).unwrap());
    assert!(strict
        .get_policy_summary()
        .contains("Path traversal protection: true"));
}

#[test]
fn system_directories_are_mounted_read_only() {
    let mounts = FilesystemSecurityManager::with_default_policy().generate_mount_restrictions();
    assert!(mounts.contains(&"/etc:/etc:ro".to_string()));
    assert!(mounts.contains(&"/usr:/usr:ro".to_string()));
    assert!(mounts
        .iter()
        .filter(|mount| mount.starts_with("tmpfs:"))
        .all(|mount| mount.contains("noexec,nosuid")));
}
