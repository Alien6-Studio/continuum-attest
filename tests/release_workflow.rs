//! What the release workflows can reach from a branch and from a tag.
//!
//! release.yml serves two purposes: a `v*` tag publishes, and a dispatch from
//! a branch rehearses. This evaluates the workflow the way GitHub does -- a
//! job runs when its condition holds and everything it needs ran -- and then
//! looks at what the jobs that run are able to do.

use serde_yaml::Value;
use std::collections::BTreeSet;
use std::path::Path;

/// `None` in the published crate, which ships without `.github`.
fn workflow(name: &str) -> Option<Value> {
    let github = Path::new(env!("CARGO_MANIFEST_DIR")).join(".github");
    if !github.exists() {
        return None;
    }
    let path = github.join("workflows").join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    Some(serde_yaml::from_str(&text).unwrap_or_else(|e| panic!("{path:?}: {e}")))
}

/// The one condition release.yml uses, and its negation. Anything else stops
/// the test: a new condition has to be understood here before it is trusted.
fn holds(condition: Option<&Value>, git_ref: &str) -> bool {
    let Some(condition) = condition else {
        return true;
    };
    let text = condition.as_str().expect("a textual condition");
    let text = text
        .trim()
        .trim_start_matches("${{")
        .trim_end_matches("}}")
        .trim();
    match text {
        "startsWith(github.ref, 'refs/tags/v')" => git_ref.starts_with("refs/tags/v"),
        "!startsWith(github.ref, 'refs/tags/v')" => !git_ref.starts_with("refs/tags/v"),
        other => panic!("condition not covered by this test: {other}"),
    }
}

fn names(value: Option<&Value>) -> Vec<String> {
    match value {
        None => Vec::new(),
        Some(Value::String(name)) => vec![name.clone()],
        Some(value) => serde_yaml::from_value(value.clone()).expect("a list of job names"),
    }
}

/// The jobs that run for this ref when every job that runs succeeds.
fn reachable(workflow: &Value, git_ref: &str) -> BTreeSet<String> {
    let jobs = workflow["jobs"].as_mapping().expect("jobs");
    let mut running = BTreeSet::new();
    loop {
        let before = running.len();
        for (name, job) in jobs {
            let ready = names(job.get("needs"))
                .iter()
                .all(|need| running.contains(need));
            if ready && holds(job.get("if"), git_ref) {
                running.insert(name.as_str().expect("a job name").to_owned());
            }
        }
        if running.len() == before {
            return running;
        }
    }
}

fn text(value: &Value) -> String {
    serde_yaml::to_string(value).expect("YAML")
}

/// Scopes a job can write, its own block or the workflow's default.
fn writable(workflow: &Value, job: &Value) -> Vec<String> {
    let permissions = job
        .get("permissions")
        .or_else(|| workflow.get("permissions"))
        .expect("explicit permissions");
    let scopes = permissions
        .as_mapping()
        .expect("permissions listed by scope");
    scopes
        .iter()
        .filter(|(_, access)| access.as_str() == Some("write"))
        .map(|(scope, _)| scope.as_str().expect("a scope").to_owned())
        .collect()
}

const BRANCHES: [&str; 3] = [
    "refs/heads/release/1.0.2",
    "refs/heads/a/b/c",
    // A branch named like a tag is still a branch.
    "refs/heads/v1.0.2",
];

#[test]
fn a_branch_reaches_nothing_that_signs_or_publishes() {
    let Some(release) = workflow("release.yml") else {
        return;
    };
    for git_ref in BRANCHES {
        for name in reachable(&release, git_ref) {
            let job = &release["jobs"][name.as_str()];
            assert!(
                job.get("environment").is_none(),
                "{git_ref}: {name} has an environment"
            );

            let content = text(job);
            for forbidden in [
                "secrets.",
                "secrets[",
                "ATTEST_ENTERPRISE",
                "action-gh-release",
                "attest-build-provenance",
                "gh release",
            ] {
                assert!(
                    !content.contains(forbidden),
                    "{git_ref}: {name} uses {forbidden}"
                );
            }
            for line in content
                .lines()
                .filter(|line| line.contains("cargo publish"))
            {
                assert!(
                    line.contains("--dry-run"),
                    "{git_ref}: {name} publishes: {line}"
                );
            }

            // `adoption` signs a file of its own with its GitHub identity.
            let allowed: &[&str] = if name == "adoption" {
                &["id-token"]
            } else {
                &[]
            };
            assert_eq!(writable(&release, job), allowed, "{git_ref}: {name}");
        }
    }
}

#[test]
fn a_branch_rehearses_what_a_tag_runs() {
    let Some(release) = workflow("release.yml") else {
        return;
    };
    let all: BTreeSet<String> = release["jobs"]
        .as_mapping()
        .expect("jobs")
        .keys()
        .map(|name| name.as_str().expect("a job name").to_owned())
        .collect();
    let only = |excluded: &[&str]| -> BTreeSet<String> {
        all.iter()
            .filter(|name| !excluded.contains(&name.as_str()))
            .cloned()
            .collect()
    };
    assert_eq!(reachable(&release, BRANCHES[0]), only(&["sign", "publish"]));
    assert_eq!(reachable(&release, "refs/tags/v1.0.2"), only(&["rehearse"]));
}

/// Nothing starts before the sources were found consistent.
#[test]
fn every_release_job_waits_for_the_preflight() {
    let Some(release) = workflow("release.yml") else {
        return;
    };
    let jobs = release["jobs"].as_mapping().expect("jobs");
    for (name, job) in jobs {
        let mut pending = names(job.get("needs"));
        let mut before = BTreeSet::new();
        while let Some(need) = pending.pop() {
            pending.extend(names(release["jobs"][need.as_str()].get("needs")));
            before.insert(need);
        }
        let name = name.as_str().expect("a job name");
        assert!(
            name == "preflight" || before.contains("preflight"),
            "{name}"
        );
    }
}

/// crates.io: only a tag is checked out, and it is checked before any step
/// that holds a credential.
#[test]
fn the_crate_is_published_from_a_checked_tag() {
    let Some(publish) = workflow("publish-crate.yml") else {
        return;
    };
    let steps = publish["jobs"]["publish"]["steps"]
        .as_sequence()
        .expect("steps");
    let position = |wanted: &str| steps.iter().position(|step| text(step).contains(wanted));

    let checkout = position("actions/checkout").expect("a checkout");
    let git_ref = steps[checkout]["with"]["ref"].as_str().expect("a ref");
    assert!(git_ref.starts_with("refs/tags/"), "{git_ref}");

    let check = position("--require-stable").expect("the preflight");
    for credential in ["secrets.", "crates-io-auth-action"] {
        let used = position(credential).expect(credential);
        assert!(checkout < check && check < used, "{credential}");
    }
}
