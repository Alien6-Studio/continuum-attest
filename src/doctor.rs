//! Explain, before a build is spent on it, why its evidence would be
//! incomplete, unsigned or impossible to verify.
//!
//! Every answer comes from the code a run, a signature or a check would use,
//! so the diagnosis cannot drift from the behaviour it predicts. Nothing is
//! written or fetched, and no project command runs. A finding never quotes
//! a command, an environment value or a parser's view of a file: any of them
//! can hold a secret, and this output is made to be pasted into an issue.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;

use crate::check::{overlap, require_independent, require_readable_trust_store, Requirements};
use crate::keys::{KeyStore, TrustPolicy};
use crate::pipeline::Pipeline;
use crate::provenance::{GitDiagnostic, Inspection};
use crate::verify::{KeyTrust, VerifyOptions};

/// JSON Schema for what `attest doctor --format json` prints.
pub const REPORT_JSON_SCHEMA: &str = include_str!("../schemas/doctor-result-v1.schema.json");

/// The report format this version writes.
pub const REPORT_VERSION: u32 = 1;

/// What the operator intends to do. Each selected operation turns its own
/// prerequisites into requirements; the others stay optional.
pub struct Options {
    pub workspace: PathBuf,
    /// Pipeline file. Without one and without requirements, the workspace's
    /// `attest.yaml` is used if it exists.
    pub pipeline: Option<PathBuf>,
    pub requirements: Option<PathBuf>,
    /// Look at this step of the requirements only.
    pub step: Option<String>,
    pub reuse: Option<Reuse>,
    pub sign: bool,
    pub key: Option<String>,
    /// A workflow identity will be attached, which takes Cosign.
    pub identity: bool,
    /// The evidence must name its commit and repository.
    pub require_source: bool,
}

/// Where `attest check` would look for evidence and for trust.
pub struct Reuse {
    pub receipts: PathBuf,
    pub trust_store: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Ready,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Ok,
    /// Does not prevent the selected operation.
    Warning,
    /// Prevents the selected operation.
    Blocking,
    /// Could not be established here. Never counted as a success.
    NotChecked,
}

#[derive(Debug, Serialize)]
pub struct Finding {
    /// Stable: scripts may match on it.
    pub id: &'static str,
    /// The step concerned, when the check is about one.
    pub step: Option<String>,
    pub status: Status,
    pub reason: String,
    pub remediation: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub verdict: Verdict,
    pub checks: Vec<Finding>,
}

/// Look at everything the selected operation depends on. An error means the
/// diagnosis itself was impossible, not that something is wrong.
pub fn diagnose(options: &Options) -> Result<Report> {
    let workspace = std::fs::canonicalize(&options.workspace)
        .with_context(|| format!("cannot read workspace {}", options.workspace.display()))?;
    anyhow::ensure!(
        workspace.is_dir(),
        "workspace {} is not a directory",
        options.workspace.display()
    );

    let mut findings = Findings::default();
    findings.git(
        &crate::provenance::inspect(&workspace),
        options.require_source,
    );
    let steps = findings.steps(options, &workspace);
    for step in steps.iter().filter(|step| step.selected) {
        findings.step(step, &steps, &workspace);
    }
    findings.signing(options, &steps, &workspace);
    if let Some(reuse) = &options.reuse {
        findings.reuse(options, reuse, &steps, &workspace);
    }
    findings.cosign(options.identity);

    let blocked = findings
        .0
        .iter()
        .any(|finding| finding.status == Status::Blocking);
    Ok(Report {
        schema_version: REPORT_VERSION,
        verdict: if blocked {
            Verdict::Blocked
        } else {
            Verdict::Ready
        },
        checks: findings.0,
    })
}

/// One step, whichever file declares it.
struct Step {
    name: String,
    selected: bool,
    program: Program,
    inputs: Vec<String>,
    outputs: Vec<String>,
    /// `None` when the file does not say who may vouch for the step.
    allowed_keys: Option<Vec<String>>,
}

enum Program {
    /// The first word of an argument vector.
    Named(String),
    /// A shell line: finding its programs would mean interpreting it.
    Shell,
    Capsule,
}

#[derive(Default)]
struct Findings(Vec<Finding>);

impl Findings {
    fn add(
        &mut self,
        id: &'static str,
        step: Option<&Step>,
        status: Status,
        reason: impl Into<String>,
        remediation: Option<&str>,
    ) {
        self.0.push(Finding {
            id,
            step: step.map(|step| step.name.clone()),
            status,
            reason: reason.into(),
            remediation: remediation.map(str::to_string),
        });
    }

    fn git(&mut self, git: &Inspection, required: bool) {
        // In the order Git is asked: once one fails, the next ones have no
        // answer, which is not the same as a bad one.
        let failed = match git.diagnostic {
            GitDiagnostic::GitUnavailable => 0,
            GitDiagnostic::WorkspaceNotRepository => 1,
            GitDiagnostic::RevisionUnavailable | GitDiagnostic::RevisionReadFailed => 2,
            GitDiagnostic::RepositoryUnavailable
            | GitDiagnostic::RepositoryUnsupported
            | GitDiagnostic::RepositoryReadFailed => 3,
            GitDiagnostic::Complete => 4,
        };
        let commit = git.commit.as_deref().unwrap_or_default();
        let origin = git.repository.as_deref().unwrap_or_default();
        let successes = [
            ("git.available", "git was found on PATH".to_string()),
            (
                "git.worktree",
                "the workspace is in a Git repository".to_string(),
            ),
            ("git.revision", format!("HEAD is commit {commit}")),
            ("git.origin", format!("the origin is {origin}")),
        ];
        for (position, (id, success)) in successes.into_iter().enumerate() {
            // A repository that Git would not read may still not be one.
            let unsettled = position == 1 && git.diagnostic == GitDiagnostic::RevisionReadFailed;
            if position > failed || unsettled {
                self.add(
                    id,
                    None,
                    Status::NotChecked,
                    "not established, because an earlier Git check did not pass",
                    None,
                );
            } else if position < failed {
                self.add(id, None, Status::Ok, success, None);
            } else if let Some((reason, remediation)) = git.diagnostic.explain() {
                let reason = reason.trim_end_matches('.');
                self.add(id, None, severity(required), reason, Some(remediation));
            }
        }
        match (&git.commit, &git.branch) {
            (Some(_), Some(_)) => self.add(
                "git.branch",
                None,
                Status::Ok,
                "a branch is checked out and will be recorded",
                None,
            ),
            (Some(_), None) => self.add(
                "git.branch",
                None,
                Status::Ok,
                "HEAD is detached, as in most CI checkouts; the commit is recorded, without a branch",
                None,
            ),
            (None, _) => self.add(
                "git.branch",
                None,
                Status::NotChecked,
                "not established, because an earlier Git check did not pass",
                None,
            ),
        }
        let context = match git.ci.as_ref().map(|ci| ci.provider.as_str()) {
            Some("github") => "a GitHub Actions job",
            Some(_) => "a GitLab CI job",
            None => "no GitHub Actions or GitLab CI job was recognized",
        };
        self.add(
            "ci.context",
            None,
            Status::Ok,
            format!("{context}; CI variables never replace what Git cannot say"),
            None,
        );
    }

    /// Read the selected declaration, and check that a run can store its
    /// receipt.
    fn steps(&mut self, options: &Options, workspace: &Path) -> Vec<Step> {
        if let Some(path) = &options.requirements {
            self.storage(workspace, false);
            return self.required_steps(path, options.step.as_deref());
        }
        let default = workspace.join("attest.yaml");
        let Some(path) = options
            .pipeline
            .clone()
            .or_else(|| default.exists().then_some(default))
        else {
            self.storage(workspace, false);
            self.add(
                "config.pipeline",
                None,
                Status::NotChecked,
                "the workspace has no attest.yaml and no requirements were named, so no step was looked at",
                Some("Name a file with --config or --requirements."),
            );
            return Vec::new();
        };
        self.storage(workspace, true);
        self.pipeline_steps(&path)
    }

    fn storage(&mut self, workspace: &Path, initialized: bool) {
        const ID: &str = "workspace.storage";
        let store = workspace.join(".attest");
        if initialized && !store.is_dir() {
            self.add(
                ID,
                None,
                Status::Blocking,
                "the workspace has no .attest directory, which a pipeline run needs",
                Some("Run `attest init` in the workspace."),
            );
            return;
        }
        // An earlier job running as another user can leave either behind.
        let places = [store.clone(), store.join("receipts")];
        match places
            .iter()
            .map(|place| creatable(place))
            .find(|found| *found != Access::Granted)
        {
            None => self.add(
                ID,
                None,
                Status::Ok,
                "receipts can be stored in .attest",
                None,
            ),
            Some(Access::Unknown) => self.add(ID, None, Status::NotChecked, UNKNOWN_ACCESS, None),
            Some(_) => self.add(
                ID,
                None,
                Status::Blocking,
                "this user cannot write to .attest, where a run stores its receipt",
                Some("Give the user running attest write access to the workspace, or run in a writable copy of it."),
            ),
        }
    }

    fn pipeline_steps(&mut self, path: &Path) -> Vec<Step> {
        const ID: &str = "config.pipeline";
        let pipeline = match path.is_file().then(|| Pipeline::read(path)) {
            Some(Ok(pipeline)) => pipeline,
            failure => {
                let reason = if failure.is_none() {
                    "the pipeline file does not exist or is not a file"
                } else {
                    "the pipeline file cannot be read, or is not a valid pipeline"
                };
                self.add(
                    ID,
                    None,
                    Status::Blocking,
                    reason,
                    Some("Check the path and its content; `attest run --pipeline FILE` prints the exact error before it runs any step."),
                );
                return Vec::new();
            }
        };
        self.add(ID, None, Status::Ok, "the pipeline file is valid", None);
        let paths = |paths: &[PathBuf]| {
            paths
                .iter()
                .map(|path| path.to_string_lossy().into_owned())
                .collect()
        };
        pipeline
            .steps
            .iter()
            .map(|(name, step)| Step {
                name: name.clone(),
                selected: true,
                program: if step.capsule.is_some() {
                    Program::Capsule
                } else {
                    Program::Shell
                },
                inputs: paths(&step.inputs),
                outputs: paths(&step.outputs),
                allowed_keys: None,
            })
            .collect()
    }

    fn required_steps(&mut self, path: &Path, selected: Option<&str>) -> Vec<Step> {
        const ID: &str = "config.requirements";
        let Ok(requirements) = Requirements::read(path) else {
            self.add(
                ID,
                None,
                Status::Blocking,
                "the requirements file cannot be read, or is not valid",
                Some("Check the path and its content; `attest step show --requirements FILE NAME` prints the exact error."),
            );
            return Vec::new();
        };
        if let Some(Err(error)) = selected.map(|name| requirements.step(name)) {
            self.add(
                ID,
                None,
                Status::Blocking,
                error.to_string(),
                Some("Name a step that the requirements define."),
            );
            return Vec::new();
        }
        self.add(ID, None, Status::Ok, "the requirements file is valid", None);
        requirements
            .steps
            .into_iter()
            .map(|step| Step {
                selected: selected.is_none_or(|name| name == step.name),
                // Validation refuses an empty command.
                program: Program::Named(step.command.into_iter().next().unwrap_or_default()),
                name: step.name,
                inputs: step.inputs,
                outputs: step.outputs,
                allowed_keys: Some(step.allowed_keys),
            })
            .collect()
    }

    fn step(&mut self, step: &Step, all: &[Step], workspace: &Path) {
        self.program(step, all, workspace);

        let mut sound = true;
        for input in &step.inputs {
            let path = workspace.join(input);
            if path.exists() {
                match access(&path, false) {
                    Access::Granted => {}
                    Access::Unknown => {
                        sound = false;
                        self.add(
                            "step.inputs",
                            Some(step),
                            Status::NotChecked,
                            UNKNOWN_ACCESS,
                            None,
                        );
                    }
                    Access::Refused => {
                        sound = false;
                        self.add(
                            "step.inputs",
                            Some(step),
                            Status::Blocking,
                            format!("this user cannot read the declared input '{input}'"),
                            Some("Give the user running attest read access to it."),
                        );
                    }
                }
                continue;
            }
            match producer(input, step, all) {
                // Part of the same run: it will be there in time.
                Some(other) if other.selected => {}
                Some(other) => {
                    sound = false;
                    self.add(
                        "step.inputs",
                        Some(step),
                        Status::Blocking,
                        format!(
                            "the declared input '{input}' is produced by step '{}', which has not run here",
                            other.name
                        ),
                        Some("Run that step first, or restore its outputs."),
                    );
                }
                None => {
                    sound = false;
                    self.add(
                        "step.inputs",
                        Some(step),
                        Status::Blocking,
                        format!("the declared input '{input}' does not exist"),
                        Some("Check the spelling and the checkout, including submodules and Git LFS files."),
                    );
                }
            }
        }
        if sound {
            self.add(
                "step.inputs",
                Some(step),
                Status::Ok,
                "every declared input is there, or is produced by an earlier step",
                None,
            );
        }

        let mut sound = true;
        for output in &step.outputs {
            let parent = workspace.join(output);
            let parent = parent.parent().unwrap_or(workspace);
            match creatable(parent) {
                Access::Granted => {}
                Access::Unknown => {
                    sound = false;
                    self.add(
                        "step.outputs",
                        Some(step),
                        Status::NotChecked,
                        UNKNOWN_ACCESS,
                        None,
                    );
                }
                Access::Refused => {
                    sound = false;
                    self.add(
                        "step.outputs",
                        Some(step),
                        Status::Blocking,
                        format!(
                            "this user cannot create the declared output '{output}' in its directory"
                        ),
                        Some("Give the user running attest write access to that directory."),
                    );
                }
            }
        }
        if sound {
            self.add(
                "step.outputs",
                Some(step),
                Status::Ok,
                "every declared output can be created; one that does not exist yet is normal",
                None,
            );
        }
    }

    fn program(&mut self, step: &Step, all: &[Step], workspace: &Path) {
        const ID: &str = "step.program";
        let name = match &step.program {
            Program::Named(name) => name,
            Program::Shell => {
                self.add(
                    ID,
                    Some(step),
                    Status::NotChecked,
                    "the command is a shell line; the programs it calls are not looked up",
                    None,
                );
                return;
            }
            Program::Capsule => {
                if ["docker", "podman"]
                    .iter()
                    .any(|name| which::which(name).is_ok())
                {
                    self.add(
                        ID,
                        Some(step),
                        Status::NotChecked,
                        "Docker or Podman is on PATH; whether it can run the capsule was not tried",
                        None,
                    );
                } else {
                    self.add(
                        ID,
                        Some(step),
                        Status::Blocking,
                        "the step runs in a capsule, and neither docker nor podman is on PATH",
                        Some("Install Docker or Podman on the runner."),
                    );
                }
                return;
            }
        };
        let found = std::env::var_os("PATH")
            .is_some_and(|path| which::which_in(name, Some(path), workspace).is_ok())
            || (name.contains('/') && which::which_in(name, None::<&str>, workspace).is_ok());
        if found {
            self.add(ID, Some(step), Status::Ok, "the program was found", None);
        } else if name.contains('/')
            && producer(name, step, all).is_some_and(|other| other.selected)
        {
            self.add(
                ID,
                Some(step),
                Status::Ok,
                "the program is produced by an earlier step",
                None,
            );
        } else {
            self.add(
                ID,
                Some(step),
                Status::Blocking,
                "the program, which is the first word of the step's command, was not found or is not executable",
                Some("Install it in the runner or build image, or correct PATH."),
            );
        }
    }

    fn signing(&mut self, options: &Options, steps: &[Step], workspace: &Path) {
        const ID: &str = "signing.key";
        let severity = severity(options.sign);
        let store = KeyStore::new(workspace);
        // Before the selection below, which does not read the policy when there
        // is no key, and would report a broken one as a mere absence of keys.
        if TrustPolicy::load(&store.trust_dir()).is_err() {
            self.add(
                ID,
                None,
                severity,
                "the workspace's trust policy, .attest/trust/trust.toml, cannot be read or is inconsistent",
                Some("Restore .attest/trust from a good copy; `attest keys list` prints the exact error."),
            );
            return;
        }
        let key = match store.select_signing_key(options.key.as_deref()) {
            Err(error) => {
                self.add(
                    ID,
                    None,
                    severity,
                    error.to_string(),
                    Some("Choose a trusted key with --key, as listed by `attest keys list`, and check that ATTEST_KEYS_DIR names the directory holding its private half."),
                );
                return;
            }
            Ok(None) => {
                self.add(
                    ID,
                    None,
                    Status::Warning,
                    "there is no managed signing key; signing would fall back to a key generated in this workspace, which nobody else trusts",
                    Some("Create one with `attest keys generate --name NAME`, or point ATTEST_KEYS_DIR at the directory holding yours."),
                );
                return;
            }
            Ok(Some(key)) => crate::keys::key_id(&key.verifying_key()),
        };
        self.add(
            ID,
            None,
            Status::Ok,
            format!("key {key} is available and trusted here"),
            None,
        );
        for step in steps.iter().filter(|step| step.selected) {
            let Some(allowed) = &step.allowed_keys else {
                continue;
            };
            if allowed.contains(&key) {
                self.add(
                    "signing.allowed",
                    Some(step),
                    Status::Ok,
                    "the requirements accept this key for the step",
                    None,
                );
            } else {
                self.add(
                    "signing.allowed",
                    Some(step),
                    Status::Warning,
                    format!("the requirements do not accept key {key} for this step: its receipt would never prove the step"),
                    Some("Sign with a key listed in allowed_keys, or have the owner of the requirements add this one."),
                );
            }
        }
    }

    fn reuse(&mut self, options: &Options, reuse: &Reuse, steps: &[Step], workspace: &Path) {
        let readable = std::fs::read_dir(&reuse.receipts).is_ok();
        if readable {
            self.add(
                "reuse.receipts",
                None,
                Status::Ok,
                "the receipts directory can be read; an empty one is normal before the first run",
                None,
            );
        } else {
            self.add(
                "reuse.receipts",
                None,
                Status::Blocking,
                "the receipts directory does not exist or cannot be read",
                Some("Create it before the first run, and check the cache or artifact step that fills it."),
            );
        }

        let verify = VerifyOptions {
            check_signatures: true,
            recompute: false,
            workspace: workspace.to_path_buf(),
            trust_store: Some(reuse.trust_store.clone()),
            trust_receipt_timestamp: false,
            now: None,
            policy: Default::default(),
        };
        let trusted = require_readable_trust_store(&verify, &reuse.trust_store)
            .and_then(|()| trusted_keys(&verify, &reuse.trust_store));
        match &trusted {
            Ok(_) => self.add(
                "reuse.trust_store",
                None,
                Status::Ok,
                "the trust store can be read",
                None,
            ),
            Err(_) => self.add(
                "reuse.trust_store",
                None,
                Status::Blocking,
                "the trust store does not exist, cannot be read or is inconsistent",
                Some("Check the path, its permissions and its content; `attest check` prints the exact error."),
            ),
        }

        if readable {
            let policy = [
                ("the requirements file", options.requirements.as_deref()),
                ("the trust store", Some(reuse.trust_store.as_path())),
            ];
            let refused = policy
                .into_iter()
                .filter_map(|(what, path)| Some((what, path?)))
                .filter(|(_, path)| path.exists())
                .find(|(what, path)| require_independent(what, path, &reuse.receipts).is_err());
            match refused {
                Some((what, _)) => self.add(
                    "reuse.policy",
                    None,
                    Status::Blocking,
                    format!("{what} is inside the receipts directory: whoever adds a receipt could also decide what it is worth"),
                    Some("Keep the requirements, the trust store and the receipts in separate directories."),
                ),
                None => self.add(
                    "reuse.policy",
                    None,
                    Status::Ok,
                    "the requirements and the trust store are outside the receipts directory",
                    None,
                ),
            }
        }

        for step in steps.iter().filter(|step| step.selected) {
            if let (Ok(trusted), Some(allowed)) = (&trusted, &step.allowed_keys) {
                if allowed.iter().any(|key| trusted.contains(key)) {
                    self.add(
                        "reuse.allowed_keys",
                        Some(step),
                        Status::Ok,
                        "the trust store trusts a key that the requirements accept",
                        None,
                    );
                } else {
                    self.add(
                        "reuse.allowed_keys",
                        Some(step),
                        Status::Blocking,
                        "the trust store trusts none of the keys that the requirements accept, so no receipt can prove this step",
                        Some("Import the public key with `attest keys import` into the trust store, or correct allowed_keys."),
                    );
                }
            }
            self.add(
                "reuse.decision",
                Some(step),
                Status::NotChecked,
                "whether a receipt proves this step is decided by `attest check`, not here",
                None,
            );
        }
    }

    fn cosign(&mut self, required: bool) {
        const ID: &str = "cosign.available";
        let found = crate::identity::cosign_binary();
        if !required {
            match found {
                Ok(_) => self.add(ID, None, Status::Ok, "cosign was found on PATH", None),
                Err(_) => self.add(
                    ID,
                    None,
                    Status::Warning,
                    "cosign is not on PATH; only workflow identities, image signatures and `attest upgrade` need it",
                    Some("Install Cosign 3 or newer to use them."),
                ),
            }
            return;
        }
        match found.and_then(|binary| crate::identity::check_cosign_version(&binary)) {
            Ok(()) => self.add(ID, None, Status::Ok, "cosign 3 or newer is on PATH", None),
            Err(_) => self.add(
                ID,
                None,
                Status::Blocking,
                "a workflow identity needs cosign 3 or newer on PATH",
                Some("Install Cosign 3 or newer on the runner."),
            ),
        }
        self.add(
            "identity.service",
            None,
            Status::NotChecked,
            "the CI identity token and the Sigstore services can only be tried by signing",
            Some("On GitHub the job needs `id-token: write`; on GitLab it needs an `id_tokens` entry."),
        );
    }
}

/// Ids of the keys a store trusts now, managed or loose.
fn trusted_keys(options: &VerifyOptions, store: &Path) -> Result<Vec<String>> {
    let mut keys: BTreeMap<String, String> = crate::keys::trust_dir_public_keys(store)?
        .into_iter()
        .collect();
    for hex in crate::verify::loose_keys(store)? {
        // 32 bytes that are not a key trust nobody.
        if let Ok(id) = crate::keys::key_id_from_hex(&hex) {
            keys.entry(id).or_insert(hex);
        }
    }
    let mut trusted = Vec::new();
    for (id, hex) in keys {
        if matches!(
            crate::verify::key_trust_status(options, &hex)?,
            KeyTrust::Trusted
        ) {
            trusted.push(id);
        }
    }
    Ok(trusted)
}

/// The other step that declares `path`, or something above or below it, as
/// an output.
fn producer<'a>(path: &str, step: &Step, all: &'a [Step]) -> Option<&'a Step> {
    all.iter().find(|other| {
        other.name != step.name && other.outputs.iter().any(|output| overlap(output, path))
    })
}

/// A prerequisite of something that was not selected does not block.
fn severity(selected: bool) -> Status {
    if selected {
        Status::Blocking
    } else {
        Status::Warning
    }
}

const UNKNOWN_ACCESS: &str = "file permissions cannot be established on this system";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    Granted,
    Refused,
    /// This system offers no way to ask without trying.
    #[cfg_attr(unix, allow(dead_code))]
    Unknown,
}

/// Whether a directory, or what is missing of it, could be created and
/// written to. Asked of the nearest ancestor that exists.
fn creatable(directory: &Path) -> Access {
    match directory.ancestors().find(|ancestor| ancestor.exists()) {
        Some(existing) if existing.is_dir() => access(existing, true),
        _ => Access::Refused,
    }
}

/// Ask the kernel instead of trying: a probe file would be a write.
#[cfg(unix)]
fn access(path: &Path, write: bool) -> Access {
    use std::os::unix::ffi::OsStrExt;

    let Ok(name) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return Access::Refused;
    };
    let mut mode = if write { libc::W_OK } else { libc::R_OK };
    if path.is_dir() {
        mode |= libc::X_OK;
    }
    // SAFETY: `name` is a valid NUL-terminated string for the whole call,
    // and access(2) only reads it.
    if unsafe { libc::access(name.as_ptr(), mode) } == 0 {
        Access::Granted
    } else {
        Access::Refused
    }
}

#[cfg(not(unix))]
fn access(_path: &Path, _write: bool) -> Access {
    Access::Unknown
}
