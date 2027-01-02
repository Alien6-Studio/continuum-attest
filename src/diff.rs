//! What changed between two wrapped executions, or between one and the
//! workspace (`attest diff`).
//!
//! Comparing is not trusting. Whether each receipt verifies is reported
//! beside the comparison and never folded into it, and nothing here decides
//! that a step may be skipped: only `attest check` does.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;

use crate::check::Reason;
use crate::hashing::{HashingError, MANIFEST_HEADER};
use crate::storage::{ExecutionDescriptor, Receipt};
use crate::verify::{KeyTrust, VerifyOptions, WrappedExecution};

/// The JSON Schema of a [`Report`].
pub const REPORT_JSON_SCHEMA: &str = include_str!("../schemas/diff-result-v1.schema.json");

/// The `schema_version` of a [`Report`].
pub const REPORT_VERSION: u32 = 1;

/// A manifest has one line per file; this is several hundred thousand files.
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Same,
    Changed,
    /// The evidence does not say. Never counted as the same.
    Undetermined,
    /// One side has nothing of the kind: a workspace has no exit code.
    NotCompared,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Same,
    Different,
}

/// One compared aspect, and both sides of it.
#[derive(Debug, Serialize)]
pub struct Comparison<T> {
    pub status: Status,
    /// In the words of `attest check`, when it has one for this difference.
    pub reason: Option<Reason>,
    pub base: Option<T>,
    pub other: Option<T>,
}

impl<T: PartialEq> Comparison<T> {
    fn of(base: T, other: T, reason: Option<Reason>) -> Self {
        let same = base == other;
        Comparison {
            status: if same { Status::Same } else { Status::Changed },
            reason: reason.filter(|_| !same),
            base: Some(base),
            other: Some(other),
        }
    }
}

/// Arguments can hold secrets, so the vector itself is left out unless it was
/// asked for; positions and counts are enough to see that it changed.
#[derive(Debug, Serialize)]
pub struct CommandComparison {
    pub status: Status,
    pub reason: Option<Reason>,
    pub base_arguments: usize,
    pub other_arguments: usize,
    /// Positions that differ or exist on one side only, the program being 0.
    pub differing_positions: Vec<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub other: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Serialize)]
pub struct FileChange {
    pub path: String,
    pub change: Change,
}

/// The inputs or the outputs: their digests, and the files when known.
#[derive(Debug, Serialize)]
pub struct FilesComparison {
    pub status: Status,
    pub reason: Option<Reason>,
    /// Null when the workspace could not be hashed.
    pub base_digest: Option<String>,
    pub other_digest: Option<String>,
    /// In path order. Null when a side kept only its digest.
    pub files: Option<Vec<FileChange>>,
    /// Why `files` is null, or why a digest is.
    pub detail: Option<String>,
}

/// Whether a receipt can be relied on, which its comparison does not say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verification {
    /// It verifies, and its key is trusted now.
    Trusted,
    NotTrusted,
    /// No trust store was given.
    NotEvaluated,
}

#[derive(Debug, Serialize)]
pub struct ReceiptSide {
    pub file: String,
    pub digest: String,
    pub key_id: Option<String>,
    pub verification: Verification,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct Content {
    pub step: Comparison<String>,
    pub command: CommandComparison,
    pub declared_inputs: Comparison<Vec<String>>,
    pub declared_outputs: Comparison<Vec<String>>,
    pub inputs: FilesComparison,
    pub outputs: FilesComparison,
    pub exit_code: Comparison<i32>,
}

/// Who ran it and where. Two honest executions of one build differ here, so
/// it has no part in the verdict.
#[derive(Debug, Serialize)]
pub struct Provenance {
    pub signer: Comparison<Option<String>>,
    /// Names of the other recorded fields that differ.
    pub differing_fields: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: u32,
    /// About `content` alone.
    pub verdict: Verdict,
    pub base: ReceiptSide,
    /// Null when the base was compared with the workspace.
    pub other: Option<ReceiptSide>,
    pub content: Content,
    /// Null when the base was compared with the workspace.
    pub provenance: Option<Provenance>,
}

/// What the base receipt is compared with.
#[derive(Debug, Clone)]
pub enum Against {
    Receipt(PathBuf),
    Workspace(PathBuf),
}

#[derive(Debug, Clone)]
pub struct DiffOptions {
    pub base: PathBuf,
    pub against: Against,
    /// Input manifests kept when the receipts were made. Each has to be the
    /// one of a compared receipt.
    pub input_manifests: Vec<PathBuf>,
    /// Without one, no receipt is reported as trusted.
    pub trust_store: Option<PathBuf>,
    pub show_arguments: bool,
}

/// `(path, "<kind>:<hex>")` for every file of one side.
type Entries = BTreeMap<String, String>;

/// Compare, offline and without running anything. `Err` means the question
/// could not be asked: an unreadable receipt, one that is not a consistent
/// wrapped receipt, or a manifest that belongs to neither.
pub fn diff(options: &DiffOptions) -> Result<Report> {
    let base = Loaded::read(&options.base, options)?;
    let base_execution = base.execution()?;
    match &options.against {
        Against::Receipt(path) => {
            let other = Loaded::read(path, options)?;
            let other_execution = other.execution()?;
            let sides = [
                Side::recorded(&base.receipt, &base_execution),
                Side::recorded(&other.receipt, &other_execution),
            ];
            let content = compare(sides, options)?;
            let provenance = compare_provenance(&base, &other);
            Ok(report(
                base.side,
                Some(other.side),
                content,
                Some(provenance),
            ))
        }
        Against::Workspace(workspace) => {
            anyhow::ensure!(
                workspace.is_dir(),
                "workspace is not a directory: {}",
                workspace.display()
            );
            let sides = [
                Side::recorded(&base.receipt, &base_execution),
                Side::current(workspace, &base_execution),
            ];
            let content = compare(sides, options)?;
            Ok(report(base.side, None, content, None))
        }
    }
}

fn report(
    base: ReceiptSide,
    other: Option<ReceiptSide>,
    content: Content,
    provenance: Option<Provenance>,
) -> Report {
    let statuses = [
        content.step.status,
        content.command.status,
        content.declared_inputs.status,
        content.declared_outputs.status,
        content.inputs.status,
        content.outputs.status,
        content.exit_code.status,
    ];
    let same = statuses
        .iter()
        .all(|status| matches!(status, Status::Same | Status::NotCompared));
    Report {
        schema_version: REPORT_VERSION,
        verdict: if same {
            Verdict::Same
        } else {
            Verdict::Different
        },
        base,
        other,
        content,
        provenance,
    }
}

struct Loaded {
    receipt: Receipt,
    command: Vec<String>,
    side: ReceiptSide,
}

impl Loaded {
    fn read(path: &Path, options: &DiffOptions) -> Result<Self> {
        let file = path.display().to_string();
        let content =
            crate::verify::read_bounded(path, crate::verify::MAX_RECEIPT_BYTES, "receipt")
                .with_context(|| format!("cannot read {file}"))?;
        let receipt: Receipt =
            serde_yaml::from_slice(&content).with_context(|| format!("{file} is not a receipt"))?;
        let execution = receipt
            .provenance
            .as_ref()
            .and_then(|provenance| provenance.execution.as_ref());
        let Some(ExecutionDescriptor::Wrapped { command }) = execution else {
            anyhow::bail!("{file} is not a wrapped receipt");
        };
        let command = command.clone();
        let (verification, detail) = match &options.trust_store {
            None => (
                Verification::NotEvaluated,
                "no trust store was given".to_string(),
            ),
            Some(store) => verification(&receipt, &content, &file, store)?,
        };
        let side = ReceiptSide {
            digest: format!("blake3:{}", blake3::hash(&content).to_hex()),
            key_id: signer(&receipt),
            verification,
            detail,
            file,
        };
        Ok(Loaded {
            receipt,
            command,
            side,
        })
    }

    fn execution(&self) -> Result<WrappedExecution<'_>> {
        crate::verify::wrapped_execution(&self.receipt, &self.command)
            .with_context(|| format!("{} contradicts itself", self.side.file))
    }
}

fn signer(receipt: &Receipt) -> Option<String> {
    let public_key = receipt.signer_public_key.as_deref()?;
    crate::keys::key_id_from_hex(public_key).ok()
}

/// The engine of `attest verify`, and a key that is trusted today.
fn verification(
    receipt: &Receipt,
    content: &[u8],
    file: &str,
    store: &Path,
) -> Result<(Verification, String)> {
    let options = VerifyOptions {
        check_signatures: true,
        recompute: false,
        // Named only because the field exists: with a trust store, nothing is
        // looked up in a workspace.
        workspace: PathBuf::from("."),
        trust_store: Some(store.to_path_buf()),
        trust_receipt_timestamp: false,
        now: None,
        policy: Default::default(),
    };
    crate::check::require_readable_trust_store(&options, store)?;
    let verdict = crate::verify::verify_receipt_bytes(content, file, &options)?;
    if let Some((name, detail)) = crate::check::unmet_check(&verdict) {
        return Ok((Verification::NotTrusted, format!("{name}: {detail}")));
    }
    let public_key = receipt.signer_public_key.as_deref().unwrap_or_default();
    Ok(
        match crate::verify::key_trust_status(&options, public_key)? {
            KeyTrust::Trusted => (Verification::Trusted, "signature and key verified".into()),
            KeyTrust::Unknown => (
                Verification::NotTrusted,
                "key not in the trust store".into(),
            ),
            KeyTrust::Revoked(_) => (Verification::NotTrusted, "key revoked".into()),
        },
    )
}

/// One group of files on one side.
struct Files {
    digest: std::result::Result<String, HashingError>,
    entries: Option<Entries>,
}

struct Side<'a> {
    execution: &'a WrappedExecution<'a>,
    inputs: Files,
    outputs: Files,
    /// A workspace has none.
    exit_code: Option<i32>,
}

impl<'a> Side<'a> {
    fn recorded(receipt: &Receipt, execution: &'a WrappedExecution<'a>) -> Self {
        Side {
            execution,
            inputs: Files {
                digest: Ok(execution.step.input_hash.clone()),
                entries: None,
            },
            outputs: Files {
                digest: Ok(execution.step.output_hash.clone()),
                entries: signed_outputs(receipt),
            },
            exit_code: Some(execution.step.exit_code),
        }
    }

    /// What the workspace holds of the paths the receipt declares.
    fn current(workspace: &Path, execution: &'a WrappedExecution<'a>) -> Self {
        let step = &execution.step.name;
        let paths = |declared: &[String]| declared.iter().map(PathBuf::from).collect::<Vec<_>>();
        let inputs = paths(&execution.declaration.inputs);
        let outputs = paths(&execution.declaration.outputs);
        let run = &execution.canonical;
        Side {
            execution,
            inputs: workspace_files(workspace, &inputs, |paths| {
                crate::hashing::input_manifest(workspace, step, run, paths)
            }),
            outputs: workspace_files(workspace, &outputs, |paths| {
                crate::hashing::output_manifest(workspace, step, paths)
            }),
            exit_code: None,
        }
    }
}

/// Hash the declared paths. When one is missing there is no digest, but what
/// remains still says which files are gone.
fn workspace_files(
    workspace: &Path,
    declared: &[PathBuf],
    manifest: impl Fn(&[PathBuf]) -> std::result::Result<String, HashingError>,
) -> Files {
    match manifest(declared) {
        Ok(text) => Files {
            digest: Ok(digest(&text)),
            entries: parse_manifest(&text).ok().map(|parsed| parsed.entries),
        },
        Err(error) => {
            let present: Vec<PathBuf> = declared
                .iter()
                .filter(|path| workspace.join(path).symlink_metadata().is_ok())
                .cloned()
                .collect();
            let remaining = (present.len() < declared.len())
                .then(|| manifest(&present).ok())
                .flatten();
            Files {
                digest: Err(error),
                entries: remaining
                    .and_then(|text| parse_manifest(&text).ok())
                    .map(|parsed| parsed.entries),
            }
        }
    }
}

fn digest(manifest: &str) -> String {
    blake3::hash(manifest.as_bytes()).to_hex().to_string()
}

/// The inventory the receipt carries, if it accounts for the whole output
/// hash. One that does not is no better than none.
fn signed_outputs(receipt: &Receipt) -> Option<Entries> {
    let artifacts = &receipt.provenance.as_ref()?.artifacts;
    let recorded = &receipt.steps.first()?.output_hash;
    if artifacts.is_empty() {
        let empty = digest(&format!("{MANIFEST_HEADER}\n"));
        return (*recorded == empty).then(Entries::new);
    }
    crate::evidence::inventory(receipt).ok()?;
    let entry = |artifact: &crate::storage::ArtifactInfo| {
        let kind = if artifact.kind == "file" { 'f' } else { 'l' };
        (artifact.path.clone(), format!("{kind}:{}", artifact.digest))
    };
    Some(artifacts.iter().map(entry).collect())
}

struct ParsedManifest {
    run: Option<String>,
    entries: Entries,
}

/// Read `attest-manifest/v1` text, refusing anything its writer never emits.
fn parse_manifest(text: &str) -> Result<ParsedManifest> {
    let mut lines = text
        .strip_suffix('\n')
        .context("truncated manifest")?
        .split('\n')
        .peekable();
    anyhow::ensure!(
        lines.next() == Some(MANIFEST_HEADER),
        "not an {MANIFEST_HEADER} file"
    );
    let run = lines
        .next_if(|line| line.starts_with("run:"))
        .map(|line| line["run:".len()..].to_string());
    let mut entries = Entries::new();
    for line in lines {
        let (entry, path) = line.split_once(' ').context("malformed manifest line")?;
        anyhow::ensure!(
            (entry.starts_with("f:") || entry.starts_with("l:")) && !path.is_empty(),
            "malformed manifest line"
        );
        anyhow::ensure!(
            entries
                .insert(path.to_string(), entry.to_string())
                .is_none(),
            "a path is listed twice"
        );
    }
    Ok(ParsedManifest { run, entries })
}

/// Give each kept manifest to the receipts whose signed input hash it has.
/// That hash is what makes an unsigned file worth reading.
fn attach_input_manifests(sides: &mut [Side; 2], manifests: &[PathBuf]) -> Result<()> {
    for path in manifests {
        let shown = path.display();
        let content = crate::verify::read_bounded(path, MAX_MANIFEST_BYTES, "input manifest")
            .with_context(|| format!("cannot read {shown}"))?;
        let text = String::from_utf8(content).with_context(|| format!("cannot use {shown}"))?;
        let found = digest(&text);
        let parsed = parse_manifest(&text).with_context(|| format!("cannot use {shown}"))?;
        let mut used = false;
        for side in sides.iter_mut() {
            // A workspace side is read, never described by a file.
            if side.exit_code.is_none()
                || !matches!(&side.inputs.digest, Ok(hash) if *hash == found)
            {
                continue;
            }
            let run = digest(&side.execution.canonical);
            anyhow::ensure!(
                parsed.run.as_deref() == Some(run.as_str()),
                "{shown} records another command than its receipt"
            );
            side.inputs.entries = Some(parsed.entries.clone());
            used = true;
        }
        anyhow::ensure!(
            used,
            "{shown} is not the input manifest of a compared receipt: its digest matches none"
        );
    }
    Ok(())
}

fn compare(mut sides: [Side; 2], options: &DiffOptions) -> Result<Content> {
    attach_input_manifests(&mut sides, &options.input_manifests)?;
    let [base, other] = sides;
    let (left, right) = (&base.execution, &other.execution);
    let same_command = left.canonical == right.canonical;
    let exit_code = match other.exit_code {
        Some(code) => Comparison::of(
            left.step.exit_code,
            code,
            // Two different exit codes: one of them is a failure.
            Some(Reason::ExecutionFailed),
        ),
        None => Comparison {
            status: Status::NotCompared,
            reason: None,
            base: base.exit_code,
            other: None,
        },
    };
    let declared = |left: &[String], right: &[String]| {
        Comparison::of(
            left.to_vec(),
            right.to_vec(),
            Some(Reason::DeclarationMismatch),
        )
    };
    Ok(Content {
        step: Comparison::of(left.step.name.clone(), right.step.name.clone(), None),
        command: compare_commands(left, right, options.show_arguments)?,
        declared_inputs: declared(&left.declaration.inputs, &right.declaration.inputs),
        declared_outputs: declared(&left.declaration.outputs, &right.declaration.outputs),
        inputs: compare_files(&base.inputs, &other.inputs, same_command, INPUTS),
        outputs: compare_files(&base.outputs, &other.outputs, true, OUTPUTS),
        exit_code,
    })
}

fn compare_commands(
    left: &WrappedExecution,
    right: &WrappedExecution,
    show: bool,
) -> Result<CommandComparison> {
    let base: Vec<String> = serde_json::from_str(&left.canonical)?;
    let other: Vec<String> = serde_json::from_str(&right.canonical)?;
    let differing_positions: Vec<usize> = (0..base.len().max(other.len()))
        .filter(|&position| base.get(position) != other.get(position))
        .collect();
    let same = differing_positions.is_empty();
    Ok(CommandComparison {
        status: if same { Status::Same } else { Status::Changed },
        reason: (!same).then_some(Reason::CommandMismatch),
        base_arguments: base.len(),
        other_arguments: other.len(),
        differing_positions,
        base: show.then_some(base),
        other: show.then_some(other),
    })
}

/// What distinguishes the two groups of files when they are reported.
struct Group {
    modified: Reason,
    missing: Reason,
    unavailable: &'static str,
}

const INPUTS: Group = Group {
    modified: Reason::InputModified,
    missing: Reason::InputMissing,
    unavailable: "file detail is unavailable: a receipt records one digest for all its inputs; \
                  pass the manifest kept with 'attest run --wrap --input-manifest FILE'",
};

const OUTPUTS: Group = Group {
    modified: Reason::OutputModified,
    missing: Reason::OutputMissing,
    unavailable: "file detail is unavailable: a receipt has no complete output inventory",
};

/// `same_command` matters to inputs only: their digest covers the command
/// too, so after a command change it differs whether or not a file did.
fn compare_files(left: &Files, right: &Files, same_command: bool, group: Group) -> FilesComparison {
    let files = match (&left.entries, &right.entries) {
        (Some(left), Some(right)) => Some(file_changes(left, right)),
        _ => None,
    };
    let (status, reason, detail) = match (&left.digest, &right.digest) {
        (Ok(left), Ok(right)) if left == right => (Status::Same, None, None),
        (Ok(_), Ok(_)) => match &files {
            Some(changes) if changes.is_empty() && !same_command => (Status::Same, None, None),
            Some(_) => (Status::Changed, Some(group.modified), None),
            None if same_command => {
                let detail = group.unavailable.to_string();
                (Status::Changed, Some(group.modified), Some(detail))
            }
            None => {
                let detail = format!(
                    "the command changed, and the digest covers it; {}",
                    group.unavailable
                );
                (Status::Undetermined, None, Some(detail))
            }
        },
        (Err(error), _) | (_, Err(error)) => {
            let missing = matches!(
                error,
                HashingError::MissingInput { .. } | HashingError::MissingOutput { .. }
            );
            if missing {
                (
                    Status::Changed,
                    Some(group.missing),
                    Some(error.to_string()),
                )
            } else {
                let reason = Some(Reason::RecomputationIncomplete);
                (Status::Undetermined, reason, Some(error.to_string()))
            }
        }
    };
    FilesComparison {
        status,
        reason,
        base_digest: left.digest.as_ref().ok().cloned(),
        other_digest: right.digest.as_ref().ok().cloned(),
        // Equal digests are equal files, inventory or not.
        files: files.or_else(|| (status == Status::Same).then(Vec::new)),
        detail,
    }
}

fn file_changes(left: &Entries, right: &Entries) -> Vec<FileChange> {
    let paths: BTreeSet<&String> = left.keys().chain(right.keys()).collect();
    paths
        .into_iter()
        .filter_map(|path| {
            let change = match (left.get(path), right.get(path)) {
                (Some(before), Some(after)) if before == after => return None,
                (Some(_), Some(_)) => Change::Modified,
                (Some(_), None) => Change::Removed,
                _ => Change::Added,
            };
            Some(FileChange {
                path: path.clone(),
                change,
            })
        })
        .collect()
}

/// Names only: a repository address or a runner id is not needed to see that
/// it differs.
fn compare_provenance(base: &Loaded, other: &Loaded) -> Provenance {
    let sources = [base, other].map(|side| {
        let provenance = side.receipt.provenance.as_ref();
        (
            provenance.and_then(|p| p.source.as_ref()),
            provenance.and_then(|p| p.ci.as_ref()),
            provenance.map(|p| (&p.runner_os, &p.runner_arch)),
        )
    });
    let [(source, ci, runner), (other_source, other_ci, other_runner)] = sources;
    let fields = [
        (
            "attest_version",
            base.receipt.attest_version != other.receipt.attest_version,
        ),
        (
            "ci.provider",
            ci.map(|ci| &ci.provider) != other_ci.map(|ci| &ci.provider),
        ),
        ("runner", runner != other_runner),
        (
            "source.branch",
            source.map(|s| &s.branch) != other_source.map(|s| &s.branch),
        ),
        (
            "source.commit",
            source.map(|s| &s.commit) != other_source.map(|s| &s.commit),
        ),
        (
            "source.repository",
            source.map(|s| &s.repository) != other_source.map(|s| &s.repository),
        ),
        (
            "source.tracked_dirty",
            source.map(|s| &s.tracked_dirty) != other_source.map(|s| &s.tracked_dirty),
        ),
    ];
    Provenance {
        signer: Comparison::of(base.side.key_id.clone(), other.side.key_id.clone(), None),
        differing_fields: fields
            .into_iter()
            .filter_map(|(name, differs)| differs.then_some(name))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_the_writer_emits_is_a_manifest() {
        let hash = "a".repeat(64);
        let valid = format!("{MANIFEST_HEADER}\nrun:{hash}\nf:{hash} a b\nl:{hash} link\n");
        let parsed = parse_manifest(&valid).unwrap();
        assert_eq!(parsed.run.as_deref(), Some(hash.as_str()));
        assert_eq!(
            parsed.entries.keys().collect::<Vec<_>>(),
            ["a b", "link"],
            "a path keeps its spaces"
        );
        for invalid in [
            String::new(),
            valid.trim_end().to_string(),
            format!("attest-manifest/v2\nf:{hash} a\n"),
            format!("{MANIFEST_HEADER}\nx:{hash} a\n"),
            format!("{MANIFEST_HEADER}\nf:{hash}\n"),
            format!("{MANIFEST_HEADER}\nf:{hash} a\nf:{hash} a\n"),
        ] {
            assert!(parse_manifest(&invalid).is_err(), "{invalid:?}");
        }
    }
}
