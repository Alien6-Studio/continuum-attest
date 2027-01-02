//! Decide offline which steps are already covered by signed evidence.
//!
//! The verifier states what it requires of each step: the exact command, the
//! declared inputs and outputs, and the keys allowed to vouch for it. A step
//! is proven only when a wrapped receipt satisfies all of it and the current
//! workspace reproduces what that receipt signed. Everything else, including
//! a check that could not run, is not proven.
//!
//! Nothing here executes a command: a receipt's argument vector is compared,
//! never run. Nothing is written and nothing is fetched.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::hashing::{FileDigests, HashingError};
use crate::storage::{ExecutionDescriptor, Receipt};
use crate::utc::UtcTime;
use crate::verify::{
    CheckStatus, Divergence, KeyTrust, ReceiptVerdict, VerifyOptions, WrappedWorkspace,
};

/// JSON Schema for a requirements file.
pub const REQUIREMENTS_JSON_SCHEMA: &str =
    include_str!("../schemas/step-requirements-v1.schema.json");

/// JSON Schema for what `attest check --format json` prints.
pub const REPORT_JSON_SCHEMA: &str = include_str!("../schemas/check-result-v1.schema.json");

/// The only requirements format this version reads.
pub const REQUIREMENTS_VERSION: u32 = 1;

/// The report format this version writes.
pub const REPORT_VERSION: u32 = 1;

/// Largest requirements file read into memory.
pub const MAX_REQUIREMENTS_BYTES: u64 = 1024 * 1024;

/// What a verifier requires, step by step, in the order it listed them.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Requirements {
    pub schema_version: u32,
    pub steps: Vec<StepRequirement>,
}

/// One step: what must have run, on what, and who may say so.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepRequirement {
    pub name: String,
    /// The exact argument vector, as given after `--` to `attest run --wrap`.
    pub command: Vec<String>,
    /// Everything the step depends on, build context included.
    pub inputs: Vec<String>,
    /// What the step produces. Required, so that a step without outputs says
    /// so instead of leaving them out by mistake.
    pub outputs: Vec<String>,
    /// Ids of the keys allowed to vouch for this step.
    pub allowed_keys: Vec<String>,
}

impl Requirements {
    /// Read a requirements file's content, refusing one that could be
    /// understood in more than one way.
    pub fn from_yaml(content: &[u8]) -> Result<Self> {
        let value: serde_yaml::Value =
            serde_yaml::from_slice(content).context("requirements are not valid YAML")?;
        // Read before the strict parse, so that a later format is named as
        // such instead of failing on the first field it added.
        let version = value
            .get("schema_version")
            .context("requirements do not state a schema_version")?;
        anyhow::ensure!(
            version.as_u64() == Some(u64::from(REQUIREMENTS_VERSION)),
            "unsupported requirements schema_version (this version reads {REQUIREMENTS_VERSION})"
        );
        let requirements: Requirements =
            serde_yaml::from_value(value).context("invalid requirements")?;
        requirements.validate()?;
        Ok(requirements)
    }

    /// Read a requirements file, within [`MAX_REQUIREMENTS_BYTES`].
    pub fn read(path: &Path) -> Result<Self> {
        let content =
            crate::verify::read_bounded(path, MAX_REQUIREMENTS_BYTES, "requirements file")
                .with_context(|| format!("cannot read {}", path.display()))?;
        Self::from_yaml(&content).with_context(|| format!("cannot use {}", path.display()))
    }

    /// The step of that exact name. Every way of naming a step goes through
    /// here, so running one and checking one cannot resolve it differently.
    pub fn step(&self, name: &str) -> Result<&StepRequirement> {
        self.steps
            .iter()
            .find(|step| step.name == name)
            .with_context(|| {
                let known: Vec<String> = self
                    .steps
                    .iter()
                    .map(|step| format!("'{}'", step.name))
                    .collect();
                format!(
                    "the requirements define no step '{}' (defined: {})",
                    name.escape_debug(),
                    known.join(", ")
                )
            })
    }

    /// The same requirements, narrowed to one step. The whole file has been
    /// validated by then: a contradiction elsewhere in it is not hidden.
    pub fn select(mut self, name: &str) -> Result<Self> {
        let step = self.step(name)?.clone();
        self.steps = vec![step];
        Ok(self)
    }

    fn validate(&self) -> Result<()> {
        anyhow::ensure!(!self.steps.is_empty(), "requirements list no step");
        let mut names = BTreeSet::new();
        let mut produced: Vec<(&str, &str)> = Vec::new();
        for step in &self.steps {
            step.validate()
                .with_context(|| format!("step '{}'", step.name.escape_debug()))?;
            anyhow::ensure!(
                names.insert(step.name.as_str()),
                "step '{}' is defined twice",
                step.name
            );
            for output in &step.outputs {
                if let Some((other, path)) = produced.iter().find(|(_, path)| overlap(path, output))
                {
                    anyhow::bail!(
                        "steps '{other}' and '{}' both declare output '{path}' or a path under it",
                        step.name
                    );
                }
            }
            produced.extend(
                step.outputs
                    .iter()
                    .map(|output| (step.name.as_str(), output.as_str())),
            );
        }
        Ok(())
    }
}

impl StepRequirement {
    fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            !self.name.trim().is_empty() && !self.name.chars().any(char::is_control),
            "the name is empty or contains a control character"
        );
        anyhow::ensure!(
            crate::verify::is_command(&self.command),
            "the command names no program or contains a NUL byte"
        );
        anyhow::ensure!(
            !self.inputs.is_empty(),
            "no input is declared, so nothing could show that the step is still current"
        );
        for path in self.inputs.iter().chain(&self.outputs) {
            validate_path(path)?;
        }
        let declared: Vec<&String> = self.inputs.iter().chain(&self.outputs).collect();
        for (index, path) in declared.iter().enumerate() {
            if let Some(other) = declared[..index].iter().find(|other| overlap(other, path)) {
                anyhow::bail!("declared paths '{other}' and '{path}' overlap");
            }
        }
        anyhow::ensure!(!self.allowed_keys.is_empty(), "no key is allowed");
        let mut keys = BTreeSet::new();
        for key in &self.allowed_keys {
            anyhow::ensure!(
                key.len() == 32 && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "allowed key '{}' is not a key id (32 lowercase hexadecimal characters)",
                key.escape_debug()
            );
            anyhow::ensure!(keys.insert(key), "key '{key}' is allowed twice");
        }
        Ok(())
    }
}

/// A declared path has exactly one spelling: relative to the workspace, with
/// no component that a reader would have to resolve.
fn validate_path(path: &str) -> Result<()> {
    let normalized = Path::new(path)
        .components()
        .map(|component| match component {
            Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()
        .map(|parts| parts.join("/"));
    anyhow::ensure!(
        !path.is_empty()
            && normalized.as_deref() == Some(path)
            && !path.chars().any(char::is_control),
        "path '{}' is not a normalized path inside the workspace",
        path.escape_debug()
    );
    Ok(())
}

pub(crate) fn overlap(left: &str, right: &str) -> bool {
    Path::new(left).starts_with(right) || Path::new(right).starts_with(left)
}

/// Whether a step may be reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Proven,
    NotProven,
}

/// Why. These codes are stable: a script may branch on them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// The only reason that goes with `proven`.
    EvidenceMatches,
    /// No receipt names the step.
    NoEvidence,
    /// Receipts name the step, and none is a complete wrapped receipt.
    UnusableReceipt,
    CommandMismatch,
    DeclarationMismatch,
    SignatureInvalid,
    KeyUnknown,
    KeyRevoked,
    KeyNotAllowed,
    ExecutionFailed,
    InputMissing,
    InputModified,
    OutputMissing,
    OutputModified,
    /// A declared path exists and could not be hashed.
    RecomputationIncomplete,
    /// Acceptable receipts for the same command and inputs disagree.
    AmbiguousEvidence,
}

impl std::fmt::Display for Reason {
    /// The code as the JSON report spells it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.serialize(f)
    }
}

/// Which receipt a decision rests on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReceiptIdentity {
    /// Name in the receipts directory. Identical copies share a digest; the
    /// first name in byte order is the one reported.
    pub file: String,
    /// `blake3:` digest of the receipt file's bytes.
    pub digest: String,
    /// Id of the key that signed it.
    pub key_id: String,
}

/// The decision about one required step.
#[derive(Debug, Clone, Serialize)]
pub struct StepReport {
    pub name: String,
    pub decision: Decision,
    pub reason: Reason,
    pub detail: String,
    /// Distinct receipts that name the step.
    pub candidates: usize,
    /// The receipt that proves the step; null unless it is proven.
    pub receipt: Option<ReceiptIdentity>,
    /// The receipts that disagree, for `ambiguous_evidence`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub conflicting_receipts: Vec<ReceiptIdentity>,
}

/// A file of the receipts directory that could not be read as a receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IgnoredFile {
    pub file: String,
    pub detail: String,
}

/// The result of one check: every required step, in requirements order.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub schema_version: u32,
    /// `proven` only when every step is.
    pub verdict: Decision,
    pub steps: Vec<StepReport>,
    /// Files that were no evidence for anything.
    pub ignored_files: Vec<IgnoredFile>,
}

impl Report {
    pub fn all_proven(&self) -> bool {
        self.verdict == Decision::Proven
    }
}

/// What one check cost. Kept out of the report, whose bytes depend only on
/// what was checked.
#[derive(Debug, Clone, Default)]
pub struct Measures {
    /// Reading receipts and comparing them with the requirements.
    pub selection: Duration,
    /// Signatures and key status.
    pub verification: Duration,
    /// Hashing declared inputs and outputs.
    pub recomputation: Duration,
    pub files_scanned: usize,
    pub receipts_verified: usize,
    pub workspace_files_read: usize,
}

/// Where the evidence and the authority to judge it come from.
pub struct CheckOptions {
    pub workspace: PathBuf,
    pub receipts: PathBuf,
    /// Named by the caller: neither the workspace nor a receipt can supply it.
    pub trust_store: PathBuf,
    /// The instant trust is judged at; `None` reads the system clock.
    pub now: Option<UtcTime>,
}

/// One distinct receipt that names a required step.
struct Candidate {
    file: String,
    digest: String,
    content: Vec<u8>,
    /// Why it cannot be used, when it does not parse as a receipt.
    receipt: std::result::Result<Receipt, String>,
}

/// Decide every required step. An `Err` means the question could not be
/// asked (unreadable directory or trust store) and decides nothing.
pub fn check(requirements: &Requirements, options: &CheckOptions) -> Result<(Report, Measures)> {
    let mut measures = Measures::default();
    // Resolved first: hashing normalizes the path by its text alone, which
    // loses a leading `..`.
    let workspace = std::fs::canonicalize(&options.workspace)
        .with_context(|| format!("cannot read workspace {}", options.workspace.display()))?;
    anyhow::ensure!(
        workspace.is_dir(),
        "workspace {} is not a directory",
        options.workspace.display()
    );
    let verify_options = VerifyOptions {
        check_signatures: true,
        // Recomputation compares with the requirements, once per step, and
        // not with each receipt's own account of itself.
        recompute: false,
        workspace,
        trust_store: Some(options.trust_store.clone()),
        trust_receipt_timestamp: false,
        now: options.now,
        policy: Default::default(),
    };
    require_independent("the trust store", &options.trust_store, &options.receipts)?;
    require_readable_trust_store(&verify_options, &options.trust_store)?;

    let started = Instant::now();
    let (candidates, ignored_files) = read_candidates(requirements, options, &mut measures)?;
    measures.selection += started.elapsed();

    let digests = RefCell::new(FileDigests::default());
    let mut steps = Vec::with_capacity(requirements.steps.len());
    for step in &requirements.steps {
        let named = candidates
            .get(step.name.as_str())
            .map_or(&[][..], Vec::as_slice);
        let mut evaluation = StepEvaluation {
            step,
            options: &verify_options,
            measures: &mut measures,
        };
        let outcome = evaluation.decide(named, &digests)?;
        steps.push(outcome.into_report(&step.name, named.len()));
    }
    measures.workspace_files_read = digests.borrow().files_read();

    let proven = steps.iter().all(|step| step.decision == Decision::Proven);
    let report = Report {
        schema_version: REPORT_VERSION,
        verdict: if proven {
            Decision::Proven
        } else {
            Decision::NotProven
        },
        steps,
        ignored_files,
    };
    Ok((report, measures))
}

/// Refuse policy or trust roots that sit among the receipts: whoever can add
/// evidence there could then also decide what the evidence is worth.
pub fn require_independent(what: &str, path: &Path, receipts: &Path) -> Result<()> {
    let resolve = |path: &Path| {
        std::fs::canonicalize(path).with_context(|| format!("cannot read {}", path.display()))
    };
    anyhow::ensure!(
        !resolve(path)?.starts_with(resolve(receipts)?),
        "{what} ({}) is inside the receipts directory; keep them apart",
        path.display()
    );
    Ok(())
}

/// The first check, by name and detail, that keeps a receipt from being
/// relied on.
pub(crate) fn unmet_check(verdict: &ReceiptVerdict) -> Option<(&str, &str)> {
    // Named one by one: a check that was skipped, or is not there at all,
    // established nothing.
    for name in ["signature", "schema", "consistency"] {
        let check = verdict.checks.iter().find(|check| check.name == name);
        if !check.is_some_and(|check| check.status == CheckStatus::Pass) {
            let detail = check.map_or("the check did not run", |check| check.detail.as_str());
            return Some((name, detail));
        }
    }
    // A timestamp is optional, so skipped is fine there; failed is not.
    verdict
        .checks
        .iter()
        .find(|check| check.status == CheckStatus::Fail)
        .map(|check| (check.name.as_str(), check.detail.as_str()))
}

/// A store that cannot be read must not look like a store that trusts
/// nobody, and is refused even when no receipt would have needed it.
pub(crate) fn require_readable_trust_store(options: &VerifyOptions, store: &Path) -> Result<()> {
    let context = || format!("cannot load trust store {}", store.display());
    crate::verify::key_trust_status(options, "").with_context(context)?;
    crate::trust::accepted_bundles(store).with_context(context)?;
    Ok(())
}

type Candidates = BTreeMap<String, Vec<Candidate>>;

/// Read the receipts directory once and keep the receipts that name a
/// required step, by step, in digest order.
fn read_candidates(
    requirements: &Requirements,
    options: &CheckOptions,
    measures: &mut Measures,
) -> Result<(Candidates, Vec<IgnoredFile>)> {
    let required: BTreeSet<&str> = requirements
        .steps
        .iter()
        .map(|step| step.name.as_str())
        .collect();
    let mut seen = BTreeSet::new();
    let mut candidates = Candidates::new();
    let mut ignored = Vec::new();
    for (file, path) in receipt_files(&options.receipts)? {
        measures.files_scanned += 1;
        let content = match read_receipt(&path) {
            Ok(content) => content,
            Err(error) => {
                let detail = format!("{error:#}");
                ignored.push(IgnoredFile { file, detail });
                continue;
            }
        };
        let digest = format!("blake3:{}", blake3::hash(&content).to_hex());
        if !seen.insert(digest.clone()) {
            continue;
        }
        let (names, receipt) = match parse_receipt(&content) {
            Ok(parsed) => parsed,
            Err(detail) => {
                ignored.push(IgnoredFile { file, detail });
                continue;
            }
        };
        // A receipt of several steps is not a wrapped one: it is listed under
        // the first step it names and refused there.
        if let Some(name) = names.iter().find(|name| required.contains(name.as_str())) {
            candidates.entry(name.clone()).or_default().push(Candidate {
                file,
                digest,
                content,
                receipt,
            });
        }
    }
    for named in candidates.values_mut() {
        named.sort_by(|left, right| left.digest.cmp(&right.digest));
    }
    Ok((candidates, ignored))
}

/// The `.yaml` and `.yml` files directly in the directory, in name order.
fn receipt_files(directory: &Path) -> Result<Vec<(String, PathBuf)>> {
    let context = || format!("cannot read receipts directory {}", directory.display());
    let mut files = Vec::new();
    for entry in std::fs::read_dir(directory).with_context(context)? {
        let path = entry.with_context(context)?.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "yaml" || extension == "yml")
        {
            let name = path.file_name().unwrap_or_default();
            files.push((name.to_string_lossy().into_owned(), path));
        }
    }
    files.sort();
    Ok(files)
}

fn read_receipt(path: &Path) -> Result<Vec<u8>> {
    // Looked at before it is opened: a named pipe would block forever. The
    // error leaves the path out, which the report already names.
    let metadata = std::fs::metadata(path).context("unreadable")?;
    anyhow::ensure!(metadata.is_file(), "not a regular file");
    crate::verify::read_bounded(path, crate::verify::MAX_RECEIPT_BYTES, "receipt")
}

type ParsedReceipt = (Vec<String>, std::result::Result<Receipt, String>);

/// The steps a file names, and the receipt it holds. A document that names a
/// step without being a valid receipt is still reported against that step.
fn parse_receipt(content: &[u8]) -> std::result::Result<ParsedReceipt, String> {
    let invalid = match serde_yaml::from_slice::<Receipt>(content) {
        Ok(receipt) => {
            let names = receipt.steps.iter().map(|step| step.name.clone()).collect();
            return Ok((names, Ok(receipt)));
        }
        Err(error) => error.to_string(),
    };
    let value: serde_yaml::Value = serde_yaml::from_slice(content).map_err(|e| e.to_string())?;
    let names: Vec<String> = value
        .get("steps")
        .and_then(|steps| steps.as_sequence())
        .into_iter()
        .flatten()
        .filter_map(|step| step.get("name")?.as_str().map(str::to_string))
        .collect();
    if names.is_empty() {
        return Err(format!("not a receipt: {invalid}"));
    }
    Ok((names, Err(invalid)))
}

/// A candidate whose command and declarations are the required ones.
struct Matching<'a> {
    candidate: &'a Candidate,
    receipt: &'a Receipt,
}

impl Matching<'_> {
    fn recorded(&self) -> &crate::storage::StepResult {
        &self.receipt.steps[0]
    }

    fn succeeded(&self) -> bool {
        crate::verify::execution_outcome(self.receipt).outcome == "success"
    }
}

/// Why a receipt or a step is refused.
type Refusal = (Reason, String);

/// Whether a receipt may be relied on.
type Authentication = std::result::Result<ReceiptIdentity, Refusal>;

/// How one step ended. Only `Proven` carries a receipt, so no refusal can be
/// reported as proven.
enum Outcome {
    Proven(ReceiptIdentity),
    Refused(Refusal),
    Ambiguous(Vec<ReceiptIdentity>),
}

impl Outcome {
    fn into_report(self, name: &str, candidates: usize) -> StepReport {
        let (reason, detail, receipt, conflicting_receipts) = match self {
            Outcome::Proven(identity) => (
                Reason::EvidenceMatches,
                "command, declarations, inputs, outputs, signature and key match".to_string(),
                Some(identity),
                Vec::new(),
            ),
            Outcome::Refused((reason, detail)) => (reason, detail, None, Vec::new()),
            Outcome::Ambiguous(conflicting) => (
                Reason::AmbiguousEvidence,
                "acceptable receipts for the same command and inputs record different results"
                    .to_string(),
                None,
                conflicting,
            ),
        };
        StepReport {
            name: name.to_string(),
            decision: if receipt.is_some() {
                Decision::Proven
            } else {
                Decision::NotProven
            },
            reason,
            detail,
            candidates,
            receipt,
            conflicting_receipts,
        }
    }
}

struct StepEvaluation<'a> {
    step: &'a StepRequirement,
    options: &'a VerifyOptions,
    measures: &'a mut Measures,
}

impl StepEvaluation<'_> {
    /// Narrow the candidates down, cheapest comparison first. Signatures are
    /// verified only for receipts that could still change the decision.
    fn decide(
        &mut self,
        candidates: &[Candidate],
        digests: &RefCell<FileDigests>,
    ) -> Result<Outcome> {
        let started = Instant::now();
        let selected = self.select(candidates);
        self.measures.selection += started.elapsed();
        let matching = match selected {
            Ok(matching) => matching,
            Err(refusal) => return Ok(Outcome::Refused(refusal)),
        };

        let canonical = serde_json::to_string(&self.step.command)?;
        let workspace = WrappedWorkspace::new(
            &self.options.workspace,
            &self.step.name,
            &canonical,
            &self.step.inputs,
            &self.step.outputs,
            digests,
        );

        // Which receipts are about the workspace's current inputs.
        let mut current = Vec::new();
        let mut stale = None;
        for receipt in &matching {
            let recorded = &receipt.recorded().input_hash;
            match self.timed(|| workspace.check_inputs(recorded)) {
                Ok(()) => current.push(receipt),
                Err(divergence) => stale = Some(input_refusal(divergence)),
            }
        }
        if let (true, Some(refusal)) = (current.is_empty(), stale) {
            return self.refuse_on_behalf_of(&matching, refusal);
        }

        // One verified receipt per distinct claim is enough: others making
        // the same claim cannot change the decision, and one making another
        // claim makes it ambiguous.
        let mut claims: BTreeMap<Option<&str>, Vec<&Matching>> = BTreeMap::new();
        for receipt in current {
            let claim = receipt
                .succeeded()
                .then_some(receipt.recorded().output_hash.as_str());
            claims.entry(claim).or_default().push(receipt);
        }
        let mut accepted: Vec<(Option<&str>, ReceiptIdentity)> = Vec::new();
        let mut refusal = None;
        // Reversed so that a refused success is explained before a failure.
        for (claim, receipts) in claims.iter().rev() {
            match self.first_acceptable(receipts.iter().copied())? {
                Ok(identity) => accepted.push((*claim, identity)),
                Err(refused) => refusal = refusal.or(Some(refused)),
            }
        }
        if accepted.len() > 1 {
            let mut conflicting: Vec<_> = accepted.into_iter().map(|(_, id)| id).collect();
            conflicting.sort_by(|left, right| left.digest.cmp(&right.digest));
            return Ok(Outcome::Ambiguous(conflicting));
        }
        Ok(match (accepted.pop(), refusal) {
            (Some((Some(output_hash), identity)), _) => {
                match self.timed(|| workspace.check_outputs(output_hash)) {
                    Ok(()) => Outcome::Proven(identity),
                    Err(divergence) => Outcome::Refused(output_refusal(divergence)),
                }
            }
            (Some((None, identity)), _) => Outcome::Refused((
                Reason::ExecutionFailed,
                format!("receipt {} records a failed execution", identity.file),
            )),
            (None, Some(refusal)) => Outcome::Refused(refusal),
            (None, None) => Outcome::Refused((
                Reason::NoEvidence,
                "no receipt covers the current inputs".to_string(),
            )),
        })
    }

    /// The candidates whose command and declarations are exactly the
    /// required ones, or how far the closest one got.
    fn select<'c>(
        &self,
        candidates: &'c [Candidate],
    ) -> std::result::Result<Vec<Matching<'c>>, Refusal> {
        let mut matching = Vec::new();
        let mut refusal = (Reason::NoEvidence, "no receipt names this step".to_string());
        let mut progress = 0;
        for candidate in candidates {
            let (reached, refused) = match self.compare(candidate) {
                Ok(receipt) => {
                    matching.push(Matching { candidate, receipt });
                    continue;
                }
                Err(refused) => refused,
            };
            if reached > progress {
                (progress, refusal) = (reached, refused);
            }
        }
        if matching.is_empty() {
            Err(refusal)
        } else {
            Ok(matching)
        }
    }

    /// Compare what a receipt says was run with what is required. The
    /// receipt's agreement with itself is established first: a command that
    /// contradicts the receipt's own hashes describes no execution.
    fn compare<'c>(
        &self,
        candidate: &'c Candidate,
    ) -> std::result::Result<&'c Receipt, (u8, Refusal)> {
        let file = &candidate.file;
        let unusable = |detail: String| {
            let detail = format!("{file}: {detail}");
            (1, (Reason::UnusableReceipt, detail))
        };
        let receipt = candidate
            .receipt
            .as_ref()
            .map_err(|e| unusable(e.clone()))?;
        let execution = receipt
            .provenance
            .as_ref()
            .and_then(|provenance| provenance.execution.as_ref());
        let Some(ExecutionDescriptor::Wrapped { command }) = execution else {
            return Err(unusable("not a wrapped receipt".to_string()));
        };
        let execution = crate::verify::wrapped_execution(receipt, command)
            .map_err(|error| unusable(format!("{error:#}")))?;
        if *command != self.step.command {
            return Err((
                2,
                (
                    Reason::CommandMismatch,
                    format!("{file} records a different argument vector"),
                ),
            ));
        }
        let declared = execution.declaration;
        if declared.inputs != self.step.inputs || declared.outputs != self.step.outputs {
            return Err((
                3,
                (
                    Reason::DeclarationMismatch,
                    format!("{file} declares different inputs or outputs"),
                ),
            ));
        }
        Ok(receipt)
    }

    /// Report a workspace difference only on the word of a receipt that
    /// would have been accepted; otherwise the receipt is the problem.
    fn refuse_on_behalf_of(&mut self, receipts: &[Matching], refusal: Refusal) -> Result<Outcome> {
        Ok(match self.first_acceptable(receipts.iter())? {
            Ok(_) => Outcome::Refused(refusal),
            Err(refused) => Outcome::Refused(refused),
        })
    }

    /// The first receipt that may be relied on, or why the first one may not.
    fn first_acceptable<'m, 'c: 'm>(
        &mut self,
        receipts: impl Iterator<Item = &'m Matching<'c>>,
    ) -> Result<Authentication> {
        let started = Instant::now();
        let mut refusal = None;
        let mut accepted = None;
        for receipt in receipts {
            self.measures.receipts_verified += 1;
            match self.authenticate(receipt)? {
                Ok(identity) => {
                    accepted = Some(identity);
                    break;
                }
                Err(refused) => refusal = refusal.or(Some(refused)),
            }
        }
        self.measures.verification += started.elapsed();
        Ok(accepted.ok_or_else(|| {
            refusal.unwrap_or((Reason::NoEvidence, "no receipt to verify".to_string()))
        }))
    }

    /// Verify a receipt with the engine `attest verify` uses, then require
    /// what a historical verdict does not: a key that is trusted now and
    /// allowed for this step.
    fn authenticate(&self, matching: &Matching) -> Result<Authentication> {
        let file = &matching.candidate.file;
        let refuse = |reason, detail: &str| Ok(Err((reason, format!("{file}: {detail}"))));
        let verdict =
            crate::verify::verify_receipt_bytes(&matching.candidate.content, file, self.options)?;

        let Some(public_key) = matching.receipt.signer_public_key.as_deref() else {
            return refuse(Reason::SignatureInvalid, "receipt is unsigned");
        };
        let Ok(key_id) = crate::keys::key_id_from_hex(public_key) else {
            return refuse(Reason::SignatureInvalid, "signer_public_key is not a key");
        };
        match crate::verify::key_trust_status(self.options, public_key)? {
            KeyTrust::Trusted => {}
            KeyTrust::Unknown => {
                return refuse(
                    Reason::KeyUnknown,
                    &format!("key {key_id} is not in the trust store"),
                );
            }
            // Refused whatever the receipt's date: an older timestamped
            // receipt stays valid as history, not as a reason to skip work.
            KeyTrust::Revoked(_) => {
                return refuse(Reason::KeyRevoked, &format!("key {key_id} is revoked"));
            }
        }
        if !self.step.allowed_keys.contains(&key_id) {
            return refuse(
                Reason::KeyNotAllowed,
                &format!("key {key_id} is not allowed for this step"),
            );
        }
        if let Some((name, detail)) = unmet_check(&verdict) {
            let reason = if name == "signature" {
                Reason::SignatureInvalid
            } else {
                Reason::UnusableReceipt
            };
            return refuse(reason, detail);
        }
        Ok(Ok(ReceiptIdentity {
            file: file.clone(),
            digest: matching.candidate.digest.clone(),
            key_id,
        }))
    }

    fn timed<T>(&mut self, recompute: impl FnOnce() -> T) -> T {
        let started = Instant::now();
        let result = recompute();
        self.measures.recomputation += started.elapsed();
        result
    }
}

fn input_refusal(divergence: Divergence<'_>) -> Refusal {
    match divergence {
        Divergence::Different => (
            Reason::InputModified,
            "the declared inputs differ from every receipt's".to_string(),
        ),
        Divergence::Unestablished(error @ HashingError::MissingInput { .. }) => {
            (Reason::InputMissing, error.to_string())
        }
        Divergence::Unestablished(error) => (Reason::RecomputationIncomplete, error.to_string()),
    }
}

fn output_refusal(divergence: Divergence<'_>) -> Refusal {
    match divergence {
        Divergence::Different => (
            Reason::OutputModified,
            "the declared outputs differ from the receipt's".to_string(),
        ),
        Divergence::Unestablished(error @ HashingError::MissingOutput { .. }) => {
            (Reason::OutputMissing, error.to_string())
        }
        Divergence::Unestablished(error) => (Reason::RecomputationIncomplete, error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef";

    fn valid() -> serde_json::Value {
        serde_json::json!({
            "schema_version": 1,
            "steps": [
                {
                    "name": "build",
                    "command": ["cc", "main.c"],
                    "inputs": ["src", "toolchain.txt"],
                    "outputs": ["app"],
                    "allowed_keys": [KEY],
                },
                {
                    "name": "test",
                    "command": ["cargo", "test"],
                    "inputs": ["src"],
                    "outputs": [],
                    "allowed_keys": [KEY],
                },
            ],
        })
    }

    fn refusal(policy: &serde_json::Value) -> String {
        let error = Requirements::from_yaml(policy.to_string().as_bytes())
            .expect_err(&format!("accepted {policy}"));
        format!("{error:#}")
    }

    fn schema_accepts(policy: &serde_json::Value) -> bool {
        let schema = serde_json::from_str(REQUIREMENTS_JSON_SCHEMA).unwrap();
        jsonschema::validator_for(&schema).unwrap().is_valid(policy)
    }

    #[test]
    fn the_reference_policy_is_accepted() {
        let policy = valid();
        let requirements = Requirements::from_yaml(policy.to_string().as_bytes()).unwrap();
        assert_eq!(requirements.steps.len(), 2);
        assert!(requirements.steps[1].outputs.is_empty());
        assert!(schema_accepts(&policy));
    }

    #[test]
    fn versions_and_fields_outside_the_contract_are_refused() {
        for version in [
            serde_json::json!(0),
            serde_json::json!(2),
            serde_json::json!("1"),
            serde_json::Value::Null,
        ] {
            let mut policy = valid();
            policy["schema_version"] = version;
            assert!(refusal(&policy).contains("unsupported requirements schema_version"));
            assert!(!schema_accepts(&policy));
        }
        let mut policy = valid();
        policy["trust_store"] = "here".into();
        assert!(refusal(&policy).contains("unknown field"));
        assert!(!schema_accepts(&policy));
        let mut policy = valid();
        policy["steps"][0]["context"] = "here".into();
        assert!(refusal(&policy).contains("unknown field"));
        assert!(!schema_accepts(&policy));
        for field in ["name", "command", "inputs", "outputs", "allowed_keys"] {
            let mut policy = valid();
            policy["steps"][0].as_object_mut().unwrap().remove(field);
            assert!(refusal(&policy).contains("missing field"), "{field}");
            assert!(!schema_accepts(&policy), "{field}");
        }
    }

    #[test]
    fn a_field_written_twice_is_refused() {
        let policy = format!(
            "schema_version: 1\nsteps:\n- name: test\n  command: [a]\n  command: [b]\n  \
             inputs: [src]\n  outputs: []\n  allowed_keys: [{KEY}]\n"
        );
        assert!(Requirements::from_yaml(policy.as_bytes()).is_err());
        let policy = policy.replace("  command: [b]\n", "");
        assert!(Requirements::from_yaml(policy.as_bytes()).is_ok());
    }

    #[test]
    fn inconsistent_steps_are_refused() {
        let other_key = "f".repeat(31);
        for (field, value, expected) in [
            ("name", serde_json::json!(" "), "the name is empty"),
            ("name", serde_json::json!("a\nb"), "control character"),
            ("name", serde_json::json!("test"), "defined twice"),
            ("command", serde_json::json!([]), "names no program"),
            ("command", serde_json::json!(["a", "b\0"]), "NUL byte"),
            ("inputs", serde_json::json!([]), "no input is declared"),
            ("inputs", serde_json::json!(["src", "src"]), "overlap"),
            (
                "inputs",
                serde_json::json!(["src", "src/main.c"]),
                "overlap",
            ),
            ("outputs", serde_json::json!(["src/app"]), "overlap"),
            ("allowed_keys", serde_json::json!([]), "no key is allowed"),
            (
                "allowed_keys",
                serde_json::json!([KEY, KEY]),
                "allowed twice",
            ),
            (
                "allowed_keys",
                serde_json::json!([other_key]),
                "not a key id",
            ),
            (
                "allowed_keys",
                serde_json::json!([KEY.to_uppercase()]),
                "not a key id",
            ),
        ] {
            let mut policy = valid();
            policy["steps"][0][field] = value;
            let refusal = refusal(&policy);
            assert!(refusal.contains(expected), "{field}: {refusal}");
        }
        assert!(
            refusal(&serde_json::json!({"schema_version": 1, "steps": []})).contains("no step")
        );
    }

    #[test]
    fn a_path_with_another_spelling_is_refused() {
        for path in [
            "", ".", "./src", "src/", "src//a", "src/../a", "../src", "/src", "a\tb",
        ] {
            let mut policy = valid();
            policy["steps"][1]["inputs"] = serde_json::json!([path]);
            assert!(
                refusal(&policy).contains("not a normalized path"),
                "{path:?}"
            );
        }
    }

    #[test]
    fn two_steps_cannot_produce_the_same_output() {
        for output in ["app", "app/part"] {
            let mut policy = valid();
            policy["steps"][1]["outputs"] = serde_json::json!([output]);
            assert!(refusal(&policy).contains("both declare output"), "{output}");
        }
        // One step's output as another's input is how steps follow each other.
        let mut policy = valid();
        policy["steps"][1]["inputs"] = serde_json::json!(["src", "app"]);
        assert!(Requirements::from_yaml(policy.to_string().as_bytes()).is_ok());
    }
}
