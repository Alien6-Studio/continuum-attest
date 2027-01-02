//! Full receipt verification (`attest verify`).
//!
//! Checks run in order — schema, consistency, signature, recompute — and are
//! reported independently. All checks are local; no network I/O is performed.

use crate::hashing::{FileDigests, HashingError};
use crate::utc::UtcTime;
use std::cell::{OnceCell, RefCell};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::storage::{receipt_signing_bytes, Receipt};

/// Structural contract for one NDJSON receipt-file verification result.
/// Applies to `attest verify --format json`, excluding archive and interop results.
/// A conforming verdict may fail, skip checks or contain warnings. Consumers must
/// separately enforce their receipt identity, trust and acceptance policies.
pub const VERDICT_JSON_SCHEMA: &str = include_str!("../schemas/verification-result-v1.schema.json");

/// Options for a verification run, mapped 1:1 from the CLI flags.
pub struct VerifyOptions {
    pub check_signatures: bool,
    pub recompute: bool,
    pub workspace: PathBuf,
    pub trust_store: Option<PathBuf>,
    /// Accept a revoked key's signature on the strength of the receipt's own
    /// timestamp, with no independent proof of when it was signed.
    ///
    /// Off by default, and that default is the point: the receipt's
    /// timestamp is written by the signer and covered by the signer's
    /// signature, so whoever steals a key can date a receipt before the
    /// revocation meant to stop them. Kept as an opt-in because receipts
    /// written before timestamping existed cannot acquire a token now.
    pub trust_receipt_timestamp: bool,
    /// The instant trust material is judged at. `None` reads the system
    /// clock, which is what a recipient verifying today wants; a fixed
    /// instant makes a verdict reproducible, so a recorded case keeps its
    /// expected result after the bundle it relies on has expired.
    pub now: Option<UtcTime>,
    /// What the caller requires of the evidence, beyond "no check failed".
    pub policy: Policy,
}

/// A property the caller can require of a verification. Each maps to one
/// check, or to one fact the verdict already states; a requirement is met
/// only by a check that ran and passed. A check that was skipped, had no
/// evidence, or could not establish its property never satisfies one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Requirement {
    /// A valid signature by a key the trust store accepts.
    Signature,
    /// An RFC 3161 token from a pinned authority over that signature.
    Timestamp,
    /// Pipeline, input and output hashes recomputed from the workspace.
    Recompute,
    /// Every causal reference resolves inside the archive (archives only).
    Linkage,
    /// A trust bundle on record whose validity window contains now.
    Trust,
    /// The receipt records an execution in which every step succeeded.
    Success,
    /// A structurally valid SPDX SBOM attestation (images only).
    Sbom,
    /// A complete SLSA provenance attestation (images only).
    Provenance,
    /// Provenance bound to the expected source revision (images only).
    Revision,
    /// Workflow claims authenticated against the recipient's identity policy.
    Identity,
    /// Declared artifact bytes match the signed inventory.
    Artifacts,
    /// Every referenced capsule has its matching manifest.
    Capsule,
    /// Inclusion of the receipt's causal-root commitment in a configured log.
    #[serde(rename = "log-inclusion")]
    LogInclusion,
    /// Comparison with a recipient-supplied authenticated log checkpoint.
    #[serde(rename = "log-consistency")]
    LogConsistency,
}

impl Requirement {
    pub const ALL: [Requirement; 14] = [
        Requirement::Signature,
        Requirement::Timestamp,
        Requirement::Recompute,
        Requirement::Linkage,
        Requirement::Trust,
        Requirement::Success,
        Requirement::Sbom,
        Requirement::Provenance,
        Requirement::Revision,
        Requirement::Identity,
        Requirement::Artifacts,
        Requirement::Capsule,
        Requirement::LogInclusion,
        Requirement::LogConsistency,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Requirement::Signature => "signature",
            Requirement::Timestamp => "timestamp",
            Requirement::Recompute => "recompute",
            Requirement::Linkage => "linkage",
            Requirement::Trust => "trust",
            Requirement::Success => "success",
            Requirement::Sbom => "sbom",
            Requirement::Provenance => "provenance",
            Requirement::Revision => "revision",
            Requirement::Identity => "identity",
            Requirement::Artifacts => "artifacts",
            Requirement::Capsule => "capsule",
            Requirement::LogInclusion => "log-inclusion",
            Requirement::LogConsistency => "log-consistency",
        }
    }
}

impl std::str::FromStr for Requirement {
    type Err = String;
    fn from_str(name: &str) -> std::result::Result<Self, String> {
        Requirement::ALL
            .into_iter()
            .find(|r| r.name() == name)
            .ok_or_else(|| {
                format!(
                    "unknown requirement '{name}'; expected one of {}",
                    Requirement::ALL
                        .iter()
                        .map(|r| r.name())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })
    }
}

/// The requested verification policy: which properties must be
/// established for the verdict to be `pass`. Empty means the default,
/// where a verdict passes when no check failed, and a skipped check is
/// reported rather than refused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub required: Vec<Requirement>,
}

impl Policy {
    /// Parse `--require` values: comma-separated names, repeatable.
    pub fn parse(values: &[String]) -> std::result::Result<Policy, String> {
        let mut required = Vec::new();
        for value in values {
            for name in value.split(',').map(str::trim).filter(|n| !n.is_empty()) {
                let requirement: Requirement = name.parse()?;
                if !required.contains(&requirement) {
                    required.push(requirement);
                }
            }
        }
        Ok(Policy { required })
    }
}

/// A requirement the evidence did not meet, and why.
#[derive(Debug, Clone, Serialize)]
pub struct Unmet {
    pub requirement: Requirement,
    pub reason: String,
}

/// The policy as applied: what was required, and what of that was not
/// established. `unmet` empty with `required` non-empty is the strongest
/// statement a verdict makes.
#[derive(Debug, Clone, Serialize)]
pub struct PolicyOutcome {
    pub required: Vec<Requirement>,
    pub unmet: Vec<Unmet>,
}

/// What the receipt says happened, as distinct from whether the receipt
/// is valid evidence of it. A receipt of a failed build is still evidence.
#[derive(Debug, Clone, Serialize)]
pub struct ExecutionOutcome {
    /// `success`, `failure` or `unknown` (the receipt could not be read).
    pub outcome: String,
    pub failed_steps: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Fail,
    Skipped,
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

/// How current the trust material behind a verdict is. A verifier cannot
/// know about revocations issued after the last bundle it accepted; this
/// says where that line is, so a reader can tell what the verdict does
/// and does not account for. Judged by the verifier's own clock, which is
/// not trusted time: an attacker who sets that clock back makes expired
/// material look current, and nothing here claims otherwise.
#[derive(Debug, Clone, Serialize)]
pub struct TrustMaterial {
    /// `none` (no bundle on record), `current`, `expired`, or
    /// `not-yet-valid` when the clock reads before the bundle was issued.
    pub state: String,
    pub issuer: Option<String>,
    pub sequence: Option<u64>,
    pub valid_until: Option<UtcTime>,
    /// What the state was judged against. Always `local clock`; stated so
    /// that a reader does not assume trusted time.
    pub judged_by: String,
}

#[derive(Debug, Serialize)]
pub struct ReceiptVerdict {
    pub receipt: String,
    pub verdict: String,
    pub checks: Vec<Check>,
    pub signed_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<crate::identity::IdentityOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interop: Option<crate::interop::InteropOutcome>,
    /// Non-fatal notices (e.g. a signature by a key revoked after signing).
    pub warnings: Vec<String>,
    /// Present for receipt-file verdicts; absent on surfaces that have no
    /// trust store to speak of.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_material: Option<TrustMaterial>,
    /// What the receipt records as having happened; absent where there is
    /// no execution to speak of.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution: Option<ExecutionOutcome>,
    /// The policy that was requested and how the evidence measured up.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyOutcome>,
}

/// Apply the requested policy to a verdict. Idempotent: the verdict is
/// recomputed from the checks and the facts the verdict states, so a
/// surface that adds a check afterwards (an archive adds linkage) applies
/// it again and gets the right answer.
///
/// A requirement is met only by a check that ran and passed. Skipped is
/// not passed; a check that did not run established nothing, whatever its
/// reason, and a caller who required the property gets a refusal that
/// names it.
pub fn apply_policy(verdict: &mut ReceiptVerdict, policy: &Policy) {
    let mut unmet = Vec::new();
    for requirement in &policy.required {
        let reason = match requirement {
            Requirement::Signature
            | Requirement::Timestamp
            | Requirement::Recompute
            | Requirement::Sbom
            | Requirement::Provenance
            | Requirement::Identity
            | Requirement::Artifacts
            | Requirement::Capsule
            | Requirement::LogInclusion
            | Requirement::LogConsistency
            | Requirement::Revision => check_reason(verdict, requirement.name()),
            Requirement::Linkage => check_reason(verdict, "chain-linkage"),
            Requirement::Trust => match &verdict.trust_material {
                Some(material) if material.state == "current" => None,
                Some(material) => Some(format!(
                    "trust material is {}; a current trust bundle is required",
                    material.state
                )),
                None => Some("no trust material on this surface".to_string()),
            },
            Requirement::Success => match &verdict.execution {
                Some(execution) if execution.outcome == "success" => None,
                Some(execution) => Some(format!(
                    "the receipt records a {} with {} failed step(s)",
                    execution.outcome, execution.failed_steps
                )),
                None => Some("no execution outcome on this surface".to_string()),
            },
        };
        if let Some(reason) = reason {
            unmet.push(Unmet {
                requirement: *requirement,
                reason,
            });
        }
    }
    let failed = verdict.checks.iter().any(|c| c.status == CheckStatus::Fail);
    verdict.verdict = if failed || !unmet.is_empty() {
        "fail".to_string()
    } else {
        "pass".to_string()
    };
    verdict.policy = Some(PolicyOutcome {
        required: policy.required.clone(),
        unmet,
    });
}

fn check_reason(verdict: &ReceiptVerdict, name: &str) -> Option<String> {
    match verdict.checks.iter().find(|c| c.name == name) {
        Some(c) if c.status == CheckStatus::Pass => None,
        Some(c) => Some(format!(
            "{} check {}: {}",
            name,
            match c.status {
                CheckStatus::Fail => "failed",
                _ => "not performed",
            },
            c.detail
        )),
        None => Some(format!("no {name} check on this surface")),
    }
}

/// What the receipt says happened: every step exited 0, or not.
pub fn execution_outcome(receipt: &Receipt) -> ExecutionOutcome {
    let failed_steps = receipt.steps.iter().filter(|s| s.exit_code != 0).count();
    ExecutionOutcome {
        outcome: if failed_steps == 0 {
            "success"
        } else {
            "failure"
        }
        .to_string(),
        failed_steps,
    }
}

impl ReceiptVerdict {
    pub fn passed(&self) -> bool {
        self.verdict == "pass"
    }
}

fn check(name: &str, status: CheckStatus, detail: impl Into<String>) -> Check {
    Check {
        name: name.to_string(),
        status,
        detail: detail.into(),
    }
}

/// Verify a single receipt file.
///
/// `Err` is reserved for operational problems (unreadable file, YAML that is
/// not YAML at all) and maps to exit code 2 in the CLI. Every verification
/// failure — including a receipt that does not match the schema — is a
/// `fail` check inside the returned verdict (exit code 1).
pub fn verify_receipt_file(path: &Path, opts: &VerifyOptions) -> Result<ReceiptVerdict> {
    let display_path = path.display().to_string();
    let content = read_bounded(path, MAX_RECEIPT_BYTES, "receipt")
        .with_context(|| format!("cannot read receipt file: {}", display_path))?;
    verify_receipt_bytes(&content, &display_path, opts)
}

/// Largest receipt file this verifier will parse. A receipt holds step
/// results and their captured output; anything past this is not one, or
/// is one nobody should parse on a verifier's behalf.
pub const MAX_RECEIPT_BYTES: u64 = 16 * 1024 * 1024;

/// Read a file supplied by someone else, refusing it before reading if
/// it is larger than `limit`. The refusal carries a
/// [`crate::archive::ResourceLimit`] so callers can tell it from a
/// verification failure.
pub fn read_bounded(path: &Path, limit: u64, what: &'static str) -> Result<Vec<u8>> {
    let size = std::fs::metadata(path)?.len();
    if size > limit {
        anyhow::bail!(crate::archive::ResourceLimit {
            limit: what,
            detail: format!(
                "{} is {} bytes; the limit for a {} is {}",
                path.display(),
                size,
                what,
                limit
            ),
        });
    }
    Ok(std::fs::read(path)?)
}

/// The receipt's schema version, when it is newer than this build supports.
fn newer_schema_version(value: &serde_yaml::Value) -> Option<u64> {
    value
        .get("schema_version")
        .and_then(|v| v.as_u64())
        .filter(|v| *v > crate::storage::RECEIPT_SCHEMA_VERSION as u64)
}

/// The checks that need a parsed receipt, reported as not performed.
fn checks_skipped_by_schema() -> impl Iterator<Item = Check> {
    ["consistency", "signature", "timestamp", "recompute"]
        .into_iter()
        .map(|name| check(name, CheckStatus::Skipped, "schema check failed"))
}

fn unknown_execution() -> ExecutionOutcome {
    ExecutionOutcome {
        outcome: "unknown".to_string(),
        failed_steps: 0,
    }
}

/// The verdict on a receipt written by a newer attest: nothing in it can be
/// read safely, so the schema check fails and every other check is skipped.
fn newer_schema_verdict(receipt: String, version: u64, policy: &Policy) -> ReceiptVerdict {
    let mut checks = vec![check(
        "schema",
        CheckStatus::Fail,
        format!(
            "receipt schema_version {} is newer than the latest supported version ({}); upgrade attest to verify this receipt",
            version,
            crate::storage::RECEIPT_SCHEMA_VERSION
        ),
    )];
    checks.extend(checks_skipped_by_schema());
    let mut verdict = ReceiptVerdict {
        receipt,
        verdict: "fail".to_string(),
        checks,
        signed_by: None,
        identity: None,
        interop: None,
        warnings: Vec::new(),
        trust_material: None,
        execution: Some(unknown_execution()),
        policy: None,
    };
    apply_policy(&mut verdict, policy);
    verdict
}

/// Verify a receipt already held in memory (e.g. an archive entry).
/// Same contract as [`verify_receipt_file`]; `label` names the receipt in
/// the verdict.
pub fn verify_receipt_bytes(
    content: &[u8],
    label: &str,
    opts: &VerifyOptions,
) -> Result<ReceiptVerdict> {
    let display_path = label.to_string();
    let value: serde_yaml::Value = serde_yaml::from_slice(content)
        .with_context(|| format!("unreadable YAML in {}", display_path))?;

    let mut checks: Vec<Check> = Vec::new();
    let mut signed_by: Option<String> = None;
    let mut warnings: Vec<String> = Vec::new();

    // 1. schema — strict: receipts are a security document, unknown fields
    //    are rejected (deny_unknown_fields on Receipt/StepResult).
    //    Checked on the raw YAML before the strict parse: a future-version
    //    receipt would otherwise fail with an opaque unknown-field error
    //    instead of telling the user to upgrade.
    if let Some(newer) = newer_schema_version(&value) {
        return Ok(newer_schema_verdict(display_path, newer, &opts.policy));
    }
    let receipt: Option<Receipt> = match serde_yaml::from_value(value) {
        Ok(receipt) => {
            checks.push(check("schema", CheckStatus::Pass, "receipt matches schema"));
            Some(receipt)
        }
        Err(err) => {
            checks.push(check("schema", CheckStatus::Fail, err.to_string()));
            None
        }
    };

    if let Some(receipt) = &receipt {
        checks.push(consistency_check(receipt));

        // The timestamp is resolved first because the signature check
        // needs it: revocation must be judged against a time the signer
        // did not choose, when one is available.
        let (ts_check, trusted_time) = timestamp_check(receipt, opts);

        if opts.check_signatures {
            let (sig_check, key_id) = signature_check(receipt, opts, trusted_time, &mut warnings);
            checks.push(sig_check);
            signed_by = key_id;
        } else {
            checks.push(check(
                "signature",
                CheckStatus::Skipped,
                "disabled by --no-check-signatures",
            ));
        }
        checks.push(ts_check);

        if opts.recompute {
            checks.push(recompute_check(receipt, &opts.workspace));
        } else {
            checks.push(check(
                "recompute",
                CheckStatus::Skipped,
                "enable with --recompute",
            ));
        }
    } else {
        checks.extend(checks_skipped_by_schema());
    }

    let verdict = if checks.iter().any(|c| c.status == CheckStatus::Fail) {
        "fail"
    } else {
        "pass"
    };

    let trust_material = trust_material(
        opts,
        signed_by.as_deref(),
        opts.now.unwrap_or_else(UtcTime::now),
        &mut warnings,
    );
    let execution = receipt
        .as_ref()
        .map(execution_outcome)
        .unwrap_or_else(unknown_execution);

    let mut verdict = ReceiptVerdict {
        receipt: display_path,
        verdict: verdict.to_string(),
        checks,
        signed_by,
        identity: None,
        interop: None,
        warnings,
        trust_material: Some(trust_material),
        execution: Some(execution),
        policy: None,
    };
    apply_policy(&mut verdict, &opts.policy);
    Ok(verdict)
}

/// Where the revocations this verdict relied on stop being known to be
/// current. An expired bundle is a warning, not a failure: whether stale
/// trust material is acceptable is the recipient's policy, and the verdict
/// states the window so that policy has something to act on.
fn trust_material(
    opts: &VerifyOptions,
    signer_public_key: Option<&str>,
    now: UtcTime,
    warnings: &mut Vec<String>,
) -> TrustMaterial {
    let store = opts
        .trust_store
        .clone()
        .unwrap_or_else(|| opts.workspace.join(".attest").join("trust"));
    let judged_by = "local clock".to_string();
    let none = TrustMaterial {
        state: "none".to_string(),
        issuer: None,
        sequence: None,
        valid_until: None,
        judged_by: judged_by.clone(),
    };
    // The material that matters is the bundle vouching for the key that
    // signed this receipt. A newer bundle from some other issuer says
    // nothing about this signer, and must not make an expired one look
    // current.
    let signer_id = match signer_public_key.and_then(|k| crate::keys::key_id_from_hex(k).ok()) {
        Some(id) => id,
        None => return none,
    };
    let accepted = match crate::trust::accepted_bundles(&store) {
        Ok(bundles) => bundles,
        Err(err) => {
            warnings.push(format!(
                "cannot read the accepted trust bundles in {}: {err:#}; treating the store as \
                 having none on record",
                store.join("bundles").display()
            ));
            Vec::new()
        }
    };
    let had_bundles = !accepted.is_empty();
    let latest = accepted
        .into_iter()
        .filter(|b| b.keys.iter().any(|k| k.id == signer_id))
        .max_by_key(|b| b.sequence);
    if latest.is_none() && had_bundles {
        warnings.push(format!(
            "no accepted trust bundle vouches for signing key {signer_id}; its trust rests on \
             this store's manual entries alone"
        ));
    }
    match latest {
        None => none,
        Some(bundle) => {
            let expired = now > bundle.valid_until;
            let not_yet = now < bundle.issued_at;
            if expired {
                warnings.push(format!(
                    "trust material from {} expired at {} (judged by this machine's clock): \
                     revocations issued after bundle {} are unknown here",
                    bundle.issuer.key_id, bundle.valid_until, bundle.sequence
                ));
            } else if not_yet {
                warnings.push(format!(
                    "trust material from {} was issued at {}, after this machine's clock reads \
                     {}; one of the two is wrong, and the bundle is not current until the clock \
                     reaches its issue time",
                    bundle.issuer.key_id, bundle.issued_at, now
                ));
            }
            TrustMaterial {
                state: if expired {
                    "expired"
                } else if not_yet {
                    "not-yet-valid"
                } else {
                    "current"
                }
                .to_string(),
                issuer: Some(bundle.issuer.key_id),
                sequence: Some(bundle.sequence),
                valid_until: Some(bundle.valid_until),
                judged_by,
            }
        }
    }
}

/// Internal-coherence checks on the parsed receipt.
fn consistency_check(receipt: &Receipt) -> Check {
    let mut problems: Vec<String> = Vec::new();

    if receipt.attest_version.is_empty() {
        problems.push("attest_version is empty".to_string());
    }
    if receipt.pipeline_hash.len() != 64 || !is_lower_hex(&receipt.pipeline_hash) {
        problems.push("pipeline_hash is not a 64-char lowercase hex digest".to_string());
    }
    if receipt.steps.is_empty() {
        problems.push("receipt has no steps".to_string());
    }
    for step in &receipt.steps {
        if step.input_hash.len() != 64 || !is_lower_hex(&step.input_hash) {
            problems.push(format!(
                "step '{}': input_hash is not a 64-char lowercase hex digest",
                step.name
            ));
        }
        if step.output_hash.len() != 64 || !is_lower_hex(&step.output_hash) {
            problems.push(format!(
                "step '{}': output_hash is not a 64-char lowercase hex digest",
                step.name
            ));
        }
    }

    if problems.is_empty() {
        check("consistency", CheckStatus::Pass, "receipt is coherent")
    } else {
        check("consistency", CheckStatus::Fail, problems.join("; "))
    }
}

/// Verify the RFC 3161 timestamp token, if the receipt carries one.
///
/// Returns the instant the authority attested, which the signature check
/// then uses to judge revocation. A receipt without a token is not a
/// failure — timestamping is opt-in — but it does mean nothing independent
/// says when it was signed.
fn timestamp_check(receipt: &Receipt, opts: &VerifyOptions) -> (Check, Option<UtcTime>) {
    use base64::Engine as _;

    let Some(encoded) = &receipt.timestamp_token else {
        return (
            check(
                "timestamp",
                CheckStatus::Skipped,
                "receipt carries no timestamp token",
            ),
            None,
        );
    };

    let Some(signature_hex) = &receipt.signature else {
        return (
            check(
                "timestamp",
                CheckStatus::Fail,
                "receipt has a timestamp token but no signature for it to cover",
            ),
            None,
        );
    };

    let token = match base64::engine::general_purpose::STANDARD.decode(encoded) {
        Ok(der) => der,
        Err(_) => {
            return (
                check(
                    "timestamp",
                    CheckStatus::Fail,
                    "timestamp token is not valid base64",
                ),
                None,
            )
        }
    };

    let imprint = match crate::crypto::timestamp::signature_imprint(signature_hex) {
        Ok(imprint) => imprint,
        Err(err) => return (check("timestamp", CheckStatus::Fail, err.to_string()), None),
    };

    let store = opts
        .trust_store
        .clone()
        .unwrap_or_else(|| opts.workspace.join(".attest").join("trust"));
    let issuers = crate::keys::tsa_issuers(&store);
    if issuers.is_empty() {
        return (
            check(
                "timestamp",
                CheckStatus::Fail,
                format!(
                    "no pinned timestamp authority in {}; add the issuing CA certificate to verify this token",
                    store.join("tsa").display()
                ),
            ),
            None,
        );
    }

    match crate::crypto::timestamp::verify_token(&token, &imprint, &issuers) {
        Ok(verified) => {
            let detail = format!(
                "signature timestamped {} by {}",
                verified.info.gen_time.to_rfc3339_plus00(),
                verified.signer
            );
            (
                check("timestamp", CheckStatus::Pass, detail),
                Some(verified.info.gen_time),
            )
        }
        Err(err) => (check("timestamp", CheckStatus::Fail, err.to_string()), None),
    }
}

/// Verify the Ed25519 signature over the canonical signing bytes, then
/// check the signer key against the trust store (semantics:
/// revoked keys fail for receipts signed after `revoked_at`, and pass with
/// a warning for receipts signed before).
fn signature_check(
    receipt: &Receipt,
    opts: &VerifyOptions,
    trusted_time: Option<UtcTime>,
    warnings: &mut Vec<String>,
) -> (Check, Option<String>) {
    let (signature, public_key_hex) = match (&receipt.signature, &receipt.signer_public_key) {
        (Some(sig), Some(key)) => (sig, key),
        _ => {
            return (
                check("signature", CheckStatus::Fail, "receipt is unsigned"),
                None,
            )
        }
    };

    let signing_bytes = match receipt_signing_bytes(receipt) {
        Ok(bytes) => bytes,
        Err(err) => {
            return (
                check(
                    "signature",
                    CheckStatus::Fail,
                    format!("cannot canonicalize receipt: {}", err),
                ),
                None,
            )
        }
    };

    match crate::crypto::sign::verify_with_public_key(
        public_key_hex,
        signing_bytes.as_bytes(),
        signature,
    ) {
        Ok(true) => {}
        Ok(false) => {
            return (
                check(
                    "signature",
                    CheckStatus::Fail,
                    "Ed25519 signature does not verify against signer_public_key",
                ),
                None,
            )
        }
        Err(err) => {
            return (
                check(
                    "signature",
                    CheckStatus::Fail,
                    format!("malformed signature material: {}", err),
                ),
                None,
            )
        }
    }

    match key_trust_status(opts, public_key_hex) {
        Err(err) => (
            check(
                "signature",
                CheckStatus::Fail,
                format!("cannot load trust store: {}", err),
            ),
            None,
        ),
        Ok(KeyTrust::Unknown) => {
            let key_id = crate::keys::key_id_from_hex(public_key_hex)
                .unwrap_or_else(|_| public_key_hex.clone());
            (
                check(
                    "signature",
                    CheckStatus::Fail,
                    format!("valid signature but signed by untrusted key {}", key_id),
                ),
                None,
            )
        }
        Ok(KeyTrust::Trusted) => (
            check(
                "signature",
                CheckStatus::Pass,
                format!("valid signature by trusted key {}", public_key_hex),
            ),
            Some(public_key_hex.clone()),
        ),
        Ok(KeyTrust::Revoked(revoked_at)) => {
            // Which clock decides whether this signature predates the
            // revocation. A timestamp token is a third party's word; the
            // receipt's own field is the signer's, and whoever stole the
            // key can set it to anything they like.
            let signed_at = match trusted_time {
                Some(attested) => attested,
                None if opts.trust_receipt_timestamp => {
                    warnings.push(format!(
                        "key {} is revoked and this receipt carries no timestamp token; \
                         --trust-receipt-timestamp was given, so the revocation check \
                         falls back to the receipt's own timestamp, which whoever holds \
                         the key controls",
                        public_key_hex
                    ));
                    receipt.timestamp
                }
                None => {
                    // Falling back here silently would hand back exactly what
                    // revocation exists to take away: the thief writes the
                    // date. Refuse, and say what would make it verifiable.
                    return (
                        check(
                            "signature",
                            CheckStatus::Fail,
                            format!(
                                "signed by revoked key {} and carrying no timestamp token, \
                                 so there is no evidence the signature predates the \
                                 revocation at {}; re-verify with a timestamped receipt, \
                                 or pass --trust-receipt-timestamp to accept the signer's \
                                 own word for when it was signed",
                                public_key_hex, revoked_at
                            ),
                        ),
                        None,
                    );
                }
            };
            if signed_at >= revoked_at {
                (
                    check(
                        "signature",
                        CheckStatus::Fail,
                        format!(
                            "signed by key {} after its revocation at {}",
                            public_key_hex, revoked_at
                        ),
                    ),
                    None,
                )
            } else {
                warnings.push(format!(
                    "signed by key revoked later ({} revoked at {})",
                    public_key_hex, revoked_at
                ));
                (
                    check(
                        "signature",
                        CheckStatus::Pass,
                        "valid signature; signed by key revoked later",
                    ),
                    Some(public_key_hex.clone()),
                )
            }
        }
    }
}

pub(crate) enum KeyTrust {
    Trusted,
    Revoked(UtcTime),
    Unknown,
}

/// Resolve the trust status of a hex-encoded public key.
///
/// Sources, in order: the explicit `--trust-store` dir, else `.attest/trust/`
/// (managed `.pub` PEM files + `trust.toml` policy, plus legacy loose raw-32
/// or hex-64 key files, treated as trusted). Only when no store was named and
/// the workspace has none does the local signing key `.attest/keys/public.key`
/// count, so a repository can verify its own receipts.
pub(crate) fn key_trust_status(opts: &VerifyOptions, public_key_hex: &str) -> Result<KeyTrust> {
    let status = key_trust_in_store(opts, public_key_hex)?;
    let store = opts
        .trust_store
        .clone()
        .unwrap_or_else(|| opts.workspace.join(".attest").join("trust"));
    if !store.is_dir() || matches!(status, KeyTrust::Unknown) {
        return Ok(status);
    }
    // A bundle this store accepted is evidence of a revocation that
    // `trust.toml` may have lost (edited, restored from a backup). The
    // revocation wins; of two dates the earlier one wins, as on import.
    let bundled = crate::trust::bundled_revocation(&store, public_key_hex)?;
    Ok(match (status, bundled) {
        (KeyTrust::Revoked(known), Some(at)) => KeyTrust::Revoked(known.min(at)),
        (_, Some(at)) => KeyTrust::Revoked(at),
        (status, None) => status,
    })
}

fn key_trust_in_store(opts: &VerifyOptions, public_key_hex: &str) -> Result<KeyTrust> {
    let store = opts
        .trust_store
        .clone()
        .unwrap_or_else(|| opts.workspace.join(".attest").join("trust"));

    if store.is_dir() {
        let policy = crate::keys::TrustPolicy::load(&store)?;
        let managed = crate::keys::trust_dir_public_keys(&store)?;

        for (id, key_hex) in &managed {
            if key_hex != public_key_hex {
                continue;
            }
            return Ok(match policy.entry(id) {
                Some(entry) => entry_trust(entry),
                // A `.pub` file says the key exists. Only a policy entry
                // says anyone trusts it; a file dropped into the directory
                // must not become a trusted signer.
                None => KeyTrust::Unknown,
            });
        }

        return Ok(if loose_file_holds_key(&store, public_key_hex)? {
            KeyTrust::Trusted
        } else {
            KeyTrust::Unknown
        });
    }

    // The workspace may come from whoever made the receipt: a key in it
    // never stands in for a store the caller named, or one that is broken.
    if opts.trust_store.is_some() || store.try_exists()? {
        anyhow::bail!("{} is not a directory", store.display());
    }

    workspace_key_trust(&opts.workspace, public_key_hex)
}

/// Without a trust store, only the workspace's own signing key is trusted.
fn workspace_key_trust(workspace: &Path, public_key_hex: &str) -> Result<KeyTrust> {
    let local_key = workspace.join(".attest").join("keys").join("public.key");
    if local_key.is_file() {
        let bytes = std::fs::read(&local_key)?;
        if bytes.len() == 32 && hex::encode(&bytes) == public_key_hex {
            return Ok(KeyTrust::Trusted);
        }
    }
    Ok(KeyTrust::Unknown)
}

/// What a policy entry says about its key.
fn entry_trust(entry: &crate::keys::TrustEntry) -> KeyTrust {
    match entry.status {
        crate::keys::KeyStatus::Trusted => KeyTrust::Trusted,
        // revoked without a date: treat as always revoked
        crate::keys::KeyStatus::Revoked => {
            KeyTrust::Revoked(entry.revoked_at.unwrap_or(UtcTime::MIN))
        }
    }
}

/// Legacy loose files: raw 32-byte or hex-64 content, always trusted.
fn loose_file_holds_key(store: &Path, public_key_hex: &str) -> Result<bool> {
    Ok(loose_keys(store)?.iter().any(|key| key == public_key_hex))
}

/// Every key held by a loose file of the store, in hex.
pub(crate) fn loose_keys(store: &Path) -> Result<Vec<String>> {
    let mut keys = Vec::new();
    for entry in std::fs::read_dir(store)? {
        let path = entry?.path();
        if !path.is_file()
            || path.extension().map(|e| e == "pub").unwrap_or(false)
            || path.file_name().map(|n| n == "trust.toml").unwrap_or(false)
        {
            continue;
        }
        keys.extend(loose_key_hex(std::fs::read(&path)?));
    }
    Ok(keys)
}

/// The key a loose file holds, in hex, if its content is one.
fn loose_key_hex(bytes: Vec<u8>) -> Option<String> {
    if bytes.len() == 32 {
        return Some(hex::encode(&bytes));
    }
    let text = String::from_utf8(bytes).ok()?.trim().to_lowercase();
    (text.len() == 64 && is_lower_hex(&text)).then_some(text)
}

/// Recompute every step's input hash from the workspace's pipeline
/// declaration and compare byte-for-byte with the receipt.
fn recompute_check(receipt: &Receipt, workspace: &Path) -> Check {
    match receipt
        .provenance
        .as_ref()
        .and_then(|provenance| provenance.execution.as_ref())
    {
        Some(crate::storage::ExecutionDescriptor::Wrapped { command }) => {
            return wrapped_recompute_check(receipt, workspace, command);
        }
        Some(crate::storage::ExecutionDescriptor::Native {}) => {
            return native_recompute_check(receipt, workspace);
        }
        None => {}
    }

    // Old receipts did not distinguish wrap from native execution. A
    // matching native pipeline hash can establish that interpretation;
    // without a declaration we cannot recover an arbitrary wrapped command.
    if !workspace.join("attest.yaml").exists() {
        return check(
            "recompute",
            CheckStatus::Skipped,
            "legacy receipt has no execution descriptor; wrapped recomputation requires recorded command and declarations, or a matching native attest.yaml",
        );
    }
    let mut result = native_recompute_check(receipt, workspace);
    result.detail = format!(
        "legacy receipt, checked against native pipeline: {}",
        result.detail
    );
    result
}

/// Whether an argument vector can name a program: something to execute, and
/// no byte the operating system would cut an argument at.
pub(crate) fn is_command(command: &[String]) -> bool {
    command.first().is_some_and(|program| !program.is_empty())
        && command.iter().all(|argument| !argument.contains('\0'))
}

/// The one execution a wrapped receipt describes, once its command, its
/// declarations and its recorded step are known to agree with each other.
pub(crate) struct WrappedExecution<'a> {
    pub step: &'a crate::storage::StepResult,
    pub declaration: &'a crate::storage::StepProvenance,
    /// The command as it enters the hashes.
    pub canonical: String,
}

/// Read a wrapped receipt's execution, refusing one that contradicts itself
/// or leaves out what recomputation needs.
pub(crate) fn wrapped_execution<'a>(
    receipt: &'a Receipt,
    command: &[String],
) -> Result<WrappedExecution<'a>> {
    anyhow::ensure!(
        is_command(command),
        "wrapped command identity is missing or invalid"
    );
    anyhow::ensure!(
        receipt.steps.len() == 1,
        "wrapped receipt must describe one step"
    );
    let step = &receipt.steps[0];
    let provenance = receipt
        .provenance
        .as_ref()
        .context("missing wrapped declarations")?;
    anyhow::ensure!(
        provenance.steps.len() == 1,
        "wrapped receipt must declare exactly one step's inputs and outputs"
    );
    let declaration = &provenance.steps[0];
    anyhow::ensure!(
        declaration.name == step.name && declaration.needs.is_empty(),
        "wrapped declarations do not describe the recorded step"
    );
    anyhow::ensure!(
        step.capsule_hash.is_none(),
        "wrapped execution cannot claim a capsule"
    );
    let canonical = serde_json::to_string(command)?;
    anyhow::ensure!(
        crate::wrap::pipeline_hash(&canonical) == receipt.pipeline_hash,
        "wrapped command identity does not match pipeline hash"
    );
    anyhow::ensure!(
        blake3::hash(canonical.as_bytes()).to_hex().as_str() == declaration.command_hash,
        "wrapped command identity does not match command hash"
    );
    Ok(WrappedExecution {
        step,
        declaration,
        canonical,
    })
}

/// What the workspace holds for one command and one set of declarations.
/// Each side is hashed at most once, when it is first needed, however many
/// receipts are compared with it.
pub(crate) struct WrappedWorkspace<'a> {
    workspace: &'a Path,
    step: &'a str,
    canonical: &'a str,
    inputs: Vec<PathBuf>,
    outputs: Vec<PathBuf>,
    digests: &'a RefCell<FileDigests>,
    input_hash: OnceCell<Result<String, HashingError>>,
    output_hash: OnceCell<Result<String, HashingError>>,
}

/// Why the workspace does not reproduce one side of a receipt.
pub(crate) enum Divergence<'a> {
    /// The declared paths could not all be hashed.
    Unestablished(&'a HashingError),
    /// They were, and the workspace holds something else.
    Different,
}

impl<'a> WrappedWorkspace<'a> {
    pub(crate) fn new(
        workspace: &'a Path,
        step: &'a str,
        canonical: &'a str,
        inputs: &[String],
        outputs: &[String],
        digests: &'a RefCell<FileDigests>,
    ) -> Self {
        WrappedWorkspace {
            workspace,
            step,
            canonical,
            inputs: inputs.iter().map(PathBuf::from).collect(),
            outputs: outputs.iter().map(PathBuf::from).collect(),
            digests,
            input_hash: OnceCell::new(),
            output_hash: OnceCell::new(),
        }
    }

    /// Recompute the declared inputs and compare them with a recorded hash.
    pub(crate) fn check_inputs(&self, recorded: &str) -> Result<(), Divergence<'_>> {
        let hash = self.input_hash.get_or_init(|| {
            crate::hashing::hash_inputs_sharing(
                self.workspace,
                self.step,
                self.canonical,
                &self.inputs,
                &mut self.digests.borrow_mut(),
            )
        });
        compare(hash, recorded)
    }

    /// Recompute the declared outputs and compare them with a recorded hash.
    pub(crate) fn check_outputs(&self, recorded: &str) -> Result<(), Divergence<'_>> {
        let hash = self.output_hash.get_or_init(|| {
            crate::hashing::hash_outputs_sharing(
                self.workspace,
                self.step,
                &self.outputs,
                &mut self.digests.borrow_mut(),
            )
        });
        compare(hash, recorded)
    }
}

fn compare<'a>(
    hash: &'a Result<String, HashingError>,
    recorded: &str,
) -> Result<(), Divergence<'a>> {
    match hash {
        Ok(hash) if hash == recorded => Ok(()),
        Ok(_) => Err(Divergence::Different),
        Err(error) => Err(Divergence::Unestablished(error)),
    }
}

/// The detail `verify` reports for a side that was not reproduced.
fn divergence_detail(divergence: Divergence<'_>, side: &str) -> String {
    match divergence {
        Divergence::Different => format!("wrapped {side} hash mismatch"),
        Divergence::Unestablished(error) => {
            let mut detail = error.to_string();
            let mut source = std::error::Error::source(error);
            while let Some(cause) = source {
                detail.push_str(&format!(": {cause}"));
                source = cause.source();
            }
            detail
        }
    }
}

fn wrapped_recompute_check(receipt: &Receipt, workspace: &Path, command: &[String]) -> Check {
    let checked = (|| -> Result<(), String> {
        let execution =
            wrapped_execution(receipt, command).map_err(|error| format!("{error:#}"))?;
        let digests = RefCell::new(FileDigests::default());
        let current = WrappedWorkspace::new(
            workspace,
            &execution.step.name,
            &execution.canonical,
            &execution.declaration.inputs,
            &execution.declaration.outputs,
            &digests,
        );
        current
            .check_inputs(&execution.step.input_hash)
            .map_err(|divergence| divergence_detail(divergence, "input"))?;
        current
            .check_outputs(&execution.step.output_hash)
            .map_err(|divergence| divergence_detail(divergence, "output"))
    })();
    match checked {
        Ok(()) => check(
            "recompute",
            CheckStatus::Pass,
            "wrapped command identity, declared inputs and outputs match; no native pipeline or sandbox is implied",
        ),
        Err(detail) => check("recompute", CheckStatus::Fail, detail),
    }
}

/// The pipeline the workspace declares, or why it cannot be read.
fn workspace_pipeline(workspace: &Path) -> Result<crate::pipeline::Pipeline, String> {
    let path = workspace.join("attest.yaml");
    let content = std::fs::read_to_string(&path)
        .map_err(|err| format!("cannot read {}: {}", path.display(), err))?;
    serde_yaml::from_str(&content)
        .map_err(|err| format!("cannot parse {}: {}", path.display(), err))
}

/// The pipeline as a whole, not only the steps the receipt happens to
/// mention. Without this, adding a step or changing an env var left the
/// old receipt accepted: every step it named still matched, and the ones
/// it did not name were never looked for.
fn pipeline_hash_problem(
    pipeline: &crate::pipeline::Pipeline,
    receipt: &Receipt,
) -> Option<String> {
    let serialized = match serde_yaml::to_string(pipeline) {
        Ok(serialized) => serialized,
        Err(err) => return Some(format!("cannot re-serialize the workspace pipeline: {err}")),
    };
    let recomputed = blake3::hash(serialized.as_bytes()).to_hex().to_string();
    if recomputed != receipt.pipeline_hash {
        return Some(format!(
            "pipeline hash mismatch (receipt {}, workspace {})",
            receipt.pipeline_hash, recomputed
        ));
    }
    None
}

/// A step present in the workspace but absent from the receipt means the
/// receipt describes a smaller build than the one the pipeline defines.
fn unattested_steps(pipeline: &crate::pipeline::Pipeline, receipt: &Receipt) -> Vec<String> {
    let mut problems = Vec::new();
    let attested: std::collections::BTreeSet<&str> =
        receipt.steps.iter().map(|s| s.name.as_str()).collect();
    for name in pipeline.steps.keys() {
        if !attested.contains(name.as_str()) {
            problems.push(format!(
                "step '{}' is declared in the workspace pipeline but absent from the receipt",
                name
            ));
        }
    }
    problems
}

/// Capsule steps: recompute the capsule manifest hash from
/// `.attest/capsules/` and compare with the receipt.
fn capsule_problem(
    workspace: &Path,
    step: &crate::pipeline::Step,
    recorded: &crate::storage::StepResult,
) -> Option<String> {
    let (name, recorded_hash) = match (&step.capsule, &recorded.capsule_hash) {
        (Some(name), Some(hash)) => (name, hash),
        (Some(name), None) => {
            return Some(format!(
                "step '{}' declares capsule '{}' but the receipt records no capsule_hash",
                recorded.name, name
            ))
        }
        (None, Some(_)) => {
            return Some(format!(
                "step '{}' records a capsule_hash but the workspace pipeline declares no capsule",
                recorded.name
            ))
        }
        (None, None) => return None,
    };
    let manifest = match crate::capsule::load(workspace, name) {
        Ok(manifest) => manifest,
        Err(err) => {
            return Some(format!(
                "step '{}': capsule '{}': {}",
                recorded.name, name, err
            ))
        }
    };
    let recomputed = manifest.capsule_hash.unwrap_or_default();
    (recomputed != *recorded_hash).then(|| {
        format!(
            "step '{}': capsule hash mismatch (receipt {}, workspace {})",
            recorded.name, recorded_hash, recomputed
        )
    })
}

fn input_problem(
    workspace: &Path,
    step: &crate::pipeline::Step,
    recorded: &crate::storage::StepResult,
) -> Option<String> {
    match crate::hashing::hash_inputs(workspace, &recorded.name, &step.run, &step.inputs) {
        Ok(recomputed) if recomputed == recorded.input_hash => None,
        Ok(recomputed) => Some(format!(
            "step '{}': input hash mismatch (receipt {}, workspace {})",
            recorded.name, recorded.input_hash, recomputed
        )),
        Err(err) => Some(format!("step '{}': {}", recorded.name, err)),
    }
}

fn native_recompute_check(receipt: &Receipt, workspace: &Path) -> Check {
    let pipeline = match workspace_pipeline(workspace) {
        Ok(pipeline) => pipeline,
        Err(problem) => return check("recompute", CheckStatus::Fail, problem),
    };

    let mut problems: Vec<String> = Vec::new();
    problems.extend(pipeline_hash_problem(&pipeline, receipt));
    problems.extend(unattested_steps(&pipeline, receipt));

    for step_result in &receipt.steps {
        let step = match pipeline.steps.get(&step_result.name) {
            Some(step) => step,
            None => {
                problems.push(format!(
                    "step '{}' is not declared in the workspace pipeline",
                    step_result.name
                ));
                continue;
            }
        };
        problems.extend(capsule_problem(workspace, step, step_result));
        problems.extend(input_problem(workspace, step, step_result));

        // Inputs alone say the build started from the right source. Outputs
        // are what someone actually ships, and checking one without the
        // other let an artifact be replaced while the receipt still passed.
        match crate::hashing::hash_outputs(workspace, &step_result.name, &step.outputs) {
            Ok(recomputed) => {
                if recomputed != step_result.output_hash {
                    problems.push(format!(
                        "step '{}': output hash mismatch (receipt {}, workspace {})",
                        step_result.name, step_result.output_hash, recomputed
                    ));
                }
            }
            Err(err) => problems.push(format!("step '{}': {}", step_result.name, err)),
        }
    }

    if problems.is_empty() {
        check(
            "recompute",
            CheckStatus::Pass,
            "pipeline, step inputs and step outputs match the workspace",
        )
    } else {
        check("recompute", CheckStatus::Fail, problems.join("; "))
    }
}

fn is_lower_hex(s: &str) -> bool {
    s.chars()
        .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}
