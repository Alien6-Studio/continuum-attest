//! Signed execution context. No environment dump; wrapped commands carry
//! their exact argument vector so recipients can recompute their identity.
use crate::storage::{CiInfo, ExecutionProvenance, SourceInfo, StepProvenance};
use crate::utc::UtcTime;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

/// Exit status Git uses for a fatal error. It covers a missing repository,
/// an unborn HEAD and a refused access alike, so it never names a cause.
const GIT_FATAL: i32 = 128;
/// Exit status of `git config --get` when the key is not set.
const GIT_KEY_NOT_SET: i32 = 1;

/// Why a Git command gave no usable value. Git's own output is dropped
/// here: it can hold paths, URLs and credentials, and it is localized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GitFailure {
    /// There is no `git` executable to start.
    NotFound,
    /// Git ran and exited with this status.
    Exit(i32),
    /// Anything else: not startable, killed, or an answer out of bounds.
    Other,
}

fn git(workspace: &Path, args: &[&str]) -> Result<String, GitFailure> {
    let output = Command::new("git")
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-C")
        .arg(workspace)
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stderr(Stdio::null())
        .output()
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => GitFailure::NotFound,
            _ => GitFailure::Other,
        })?;
    if !output.status.success() {
        return Err(output
            .status
            .code()
            .map_or(GitFailure::Other, GitFailure::Exit));
    }
    if output.stdout.len() > 8192 {
        return Err(GitFailure::Other);
    }
    let text = String::from_utf8(output.stdout).map_err(|_| GitFailure::Other)?;
    Ok(text.trim().to_string())
}

/// What the collection could establish about the source. Never serialized:
/// it explains a receipt to the developer and is not evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GitDiagnostic {
    Complete,
    GitUnavailable,
    WorkspaceNotRepository,
    RevisionUnavailable,
    /// No commit, for a reason that could not be established.
    RevisionReadFailed,
    RepositoryUnavailable,
    RepositoryUnsupported,
    /// A commit, but reading the origin failed for an unknown reason.
    RepositoryReadFailed,
}

impl GitDiagnostic {
    /// What is wrong, and what to do about it. Fixed texts only: nothing
    /// read from Git, the environment or the file system may reach a CI log
    /// through a diagnostic.
    pub(crate) fn explain(self) -> Option<(&'static str, &'static str)> {
        Some(match self {
            Self::Complete => return None,
            Self::GitUnavailable => (
                "git is not installed or is not available on PATH.",
                "Install Git in the CI runner or build image before running attest.",
            ),
            Self::WorkspaceNotRepository => (
                "no Git repository was found in the selected workspace.",
                "Check that the repository is checked out before running attest \
                 and that the workspace points to the checkout.",
            ),
            Self::RevisionUnavailable => (
                "HEAD does not resolve to a commit.",
                "Check that the workspace contains a checked-out revision.",
            ),
            Self::RevisionReadFailed => (
                "Git could not read the source revision, for an undetermined reason.",
                "Check that `git rev-parse HEAD` succeeds in the workspace \
                 for the user running attest.",
            ),
            Self::RepositoryUnavailable => (
                "the source commit is recorded but remote.origin.url is missing.",
                "Configure the origin remote if repository identification is required.",
            ),
            Self::RepositoryUnsupported => (
                "the source commit is recorded but the origin URL cannot be recorded \
                 in a supported form.",
                "Check the repository remote configuration.",
            ),
            Self::RepositoryReadFailed => (
                "the source commit is recorded but Git could not read the origin remote, \
                 for an undetermined reason.",
                "Check the repository remote configuration.",
            ),
        })
    }

    fn message(self) -> Option<String> {
        let (reason, remediation) = self.explain()?;
        let consequence = match self {
            Self::GitUnavailable
            | Self::WorkspaceNotRepository
            | Self::RevisionUnavailable
            | Self::RevisionReadFailed => " Checks that need a source revision may be unavailable.",
            _ => "",
        };
        Some(format!("{reason} {remediation}{consequence}"))
    }
}

/// Whether this process reports incomplete Git provenance. Off by default:
/// a program using the library gets nothing on its stderr.
static WARNINGS: AtomicBool = AtomicBool::new(false);

/// Let pipeline and wrapped runs of this process explain, on stderr, why
/// Git provenance is incomplete in GitHub Actions or GitLab CI. The command
/// line calls this once, unless it was asked to be quiet.
pub fn enable_ci_warnings() {
    WARNINGS.store(true, Ordering::Relaxed);
}

/// [`collect`], and a warning when CI provenance lacks the repository or the
/// revision. Called once per run, before anything is built.
pub(crate) fn collect_for_run(
    workspace: &Path,
    pipeline_name: Option<String>,
    deterministic: bool,
) -> ExecutionProvenance {
    let (provenance, outcome) = gather(workspace, pipeline_name, deterministic);
    // No CI information means a local run, or a hermetic one whose
    // workspace is a copy without `.git` on purpose.
    if provenance.ci.is_some() && WARNINGS.load(Ordering::Relaxed) {
        if let Some(message) = diagnose(workspace, outcome).message() {
            // Not `eprintln!`, which panics when stderr is closed.
            let _ = std::io::stderr().write_all(
                format!("warning: Git provenance is incomplete: {message}\n").as_bytes(),
            );
        }
    }
    provenance
}

/// What [`gather`] met, before any further question is put to Git.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Settled(GitDiagnostic),
    /// `rev-parse HEAD` was fatal; the cause takes one more look.
    HeadFatal,
}

fn diagnose(workspace: &Path, outcome: Outcome) -> GitDiagnostic {
    match outcome {
        Outcome::Settled(diagnostic) => diagnostic,
        Outcome::HeadFatal => match git(workspace, &["rev-parse", "--git-dir"]) {
            Ok(_) => GitDiagnostic::RevisionUnavailable,
            Err(GitFailure::Exit(GIT_FATAL)) if repository_is_absent(workspace) => {
                GitDiagnostic::WorkspaceNotRepository
            }
            Err(_) => GitDiagnostic::RevisionReadFailed,
        },
    }
}

/// True only when nothing that looks like a repository exists in the
/// workspace or above it. Git also fails on a repository it refuses to open,
/// for instance one owned by another user, and that one is not absent.
fn repository_is_absent(workspace: &Path) -> bool {
    if std::env::var_os("GIT_DIR").is_some() {
        return false;
    }
    let absent = |path: &Path| {
        std::fs::symlink_metadata(path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    };
    workspace.canonicalize().is_ok_and(|root| {
        root.ancestors().all(|dir| {
            absent(&dir.join(".git")) && (absent(&dir.join("HEAD")) || absent(&dir.join("objects")))
        })
    })
}

fn repository_url(raw: &str) -> Option<String> {
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let raw = raw.split(['?', '#']).next()?;
    if let Some((scheme, rest)) = raw.split_once("://") {
        if !["https", "http", "ssh"].contains(&scheme) {
            return None;
        }
        let (authority, path) = rest.split_once('/')?;
        let host = authority.rsplit('@').next()?;
        if host.is_empty() {
            return None;
        }
        return Some(format!("{scheme}://{host}/{path}"));
    }
    let (_, remote) = raw.split_once('@')?;
    let (host, path) = remote.split_once(':')?;
    Some(format!("ssh://{host}/{path}"))
}
fn numeric_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty() && v.len() <= 64 && v.bytes().all(|b| b.is_ascii_digit()))
}
/// The commit and the recordable origin as Git reports them, and how complete
/// that is. Values Git cannot establish stay absent: CI variables never stand
/// in for them.
fn revision(workspace: &Path) -> (Option<(String, Option<String>)>, Outcome) {
    let commit = match git(workspace, &["rev-parse", "HEAD"]) {
        Ok(commit) => commit,
        Err(failure) => {
            let outcome = match failure {
                GitFailure::NotFound => Outcome::Settled(GitDiagnostic::GitUnavailable),
                GitFailure::Exit(GIT_FATAL) => Outcome::HeadFatal,
                _ => Outcome::Settled(GitDiagnostic::RevisionReadFailed),
            };
            return (None, outcome);
        }
    };
    if ![40, 64].contains(&commit.len()) || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return (None, Outcome::Settled(GitDiagnostic::RevisionReadFailed));
    }
    let origin = git(workspace, &["config", "--get", "remote.origin.url"]);
    let repository = origin.as_deref().ok().and_then(repository_url);
    let diagnostic = match (&repository, &origin) {
        (Some(_), _) => GitDiagnostic::Complete,
        (None, Ok(_)) => GitDiagnostic::RepositoryUnsupported,
        (None, Err(GitFailure::Exit(GIT_KEY_NOT_SET))) => GitDiagnostic::RepositoryUnavailable,
        (None, Err(_)) => GitDiagnostic::RepositoryReadFailed,
    };
    (Some((commit, repository)), Outcome::Settled(diagnostic))
}

fn branch(workspace: &Path) -> Option<String> {
    git(workspace, &["symbolic-ref", "--short", "-q", "HEAD"]).ok()
}

fn source(workspace: &Path) -> (Option<SourceInfo>, Outcome) {
    let (found, outcome) = revision(workspace);
    let source = found.map(|(commit, repository)| SourceInfo {
        repository,
        commit,
        branch: branch(workspace),
        tracked_dirty: !git(
            workspace,
            &["status", "--porcelain", "--untracked-files=no"],
        )
        .unwrap_or_else(|_| "unknown".into())
        .is_empty(),
    });
    (source, outcome)
}

/// What a receipt made in `workspace` now could say about its source.
pub(crate) struct Inspection {
    pub(crate) commit: Option<String>,
    pub(crate) repository: Option<String>,
    /// Absent when HEAD is detached, as in most CI checkouts.
    pub(crate) branch: Option<String>,
    pub(crate) diagnostic: GitDiagnostic,
    pub(crate) ci: Option<CiInfo>,
}

/// The same questions a run puts to Git, without the worktree status: that
/// one reads every tracked file through the repository's own filters, which
/// are commands.
pub(crate) fn inspect(workspace: &Path) -> Inspection {
    let (found, outcome) = revision(workspace);
    let (commit, repository) = found.map_or((None, None), |(commit, repository)| {
        (Some(commit), repository)
    });
    Inspection {
        branch: commit.as_ref().and_then(|_| branch(workspace)),
        commit,
        repository,
        diagnostic: diagnose(workspace, outcome),
        ci: ci_info(),
    }
}

fn ci_info() -> Option<CiInfo> {
    if std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true") {
        Some(CiInfo {
            provider: "github".into(),
            run_id: numeric_env("GITHUB_RUN_ID"),
            job_id: None,
        })
    } else if std::env::var("GITLAB_CI").as_deref() == Ok("true") {
        Some(CiInfo {
            provider: "gitlab".into(),
            run_id: numeric_env("CI_PIPELINE_ID"),
            job_id: numeric_env("CI_JOB_ID"),
        })
    } else {
        None
    }
}

pub fn collect(
    workspace: &Path,
    pipeline_name: Option<String>,
    deterministic: bool,
) -> ExecutionProvenance {
    gather(workspace, pipeline_name, deterministic).0
}

fn gather(
    workspace: &Path,
    pipeline_name: Option<String>,
    deterministic: bool,
) -> (ExecutionProvenance, Outcome) {
    let (source, outcome) = source(workspace);
    let ci = if deterministic { None } else { ci_info() };
    let provenance = ExecutionProvenance {
        invocation_id: (!deterministic).then(|| uuid::Uuid::new_v4().to_string()),
        started_at: (!deterministic).then(UtcTime::now),
        pipeline_name,
        source,
        runner_os: std::env::consts::OS.into(),
        runner_arch: std::env::consts::ARCH.into(),
        ci,
        steps: vec![],
        artifacts: vec![],
        execution: Some(crate::storage::ExecutionDescriptor::Native {}),
    };
    (provenance, outcome)
}
pub fn step(
    name: &str,
    run: &str,
    needs: &[String],
    inputs: &[std::path::PathBuf],
    outputs: &[std::path::PathBuf],
) -> StepProvenance {
    StepProvenance {
        name: name.into(),
        needs: needs.to_vec(),
        command_hash: blake3::hash(run.as_bytes()).to_hex().to_string(),
        inputs: inputs
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        outputs: outputs
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repository_credentials_are_never_recorded() {
        assert_eq!(
            repository_url("https://user:secret@example.com/team/repo.git?token=secret#frag")
                .as_deref(),
            Some("https://example.com/team/repo.git")
        );
        assert_eq!(
            repository_url("git@example.com:team/repo.git").as_deref(),
            Some("ssh://example.com/team/repo.git")
        );
        assert_eq!(repository_url("/private/repo"), None);
    }
}
