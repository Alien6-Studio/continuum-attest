//! Wrap mode: attest a single command inside an existing CI job
//! (`attest run --wrap`).
//!
//! Wrap mode executes an arbitrary command verbatim — no sandbox, no
//! pipeline file — hashes the declared inputs before and the declared
//! outputs after execution using the canonical `attest-manifest/v1`
//! algorithm (src/hashing.rs), and appends a single-step receipt under
//! `<workspace>/.attest/receipts/`. This is the first rung of the
//! progressive-adoption ladder: "add one job", not "replace your CI".
//!
//! Exit-code contract:
//! - The wrapped command's exit code is always propagated; a wrapped
//!   failure is never masked by attestation bookkeeping.
//! - If the command succeeds but attestation fails (e.g. a declared
//!   output is missing), the process exits 1 with a distinct
//!   `attestation failed` message on stderr.
//! - Operational errors (unwritable receipt directory, key-store
//!   failures) surface as `Err` and map to exit code 2 in the CLI.
//!
//! The receipt's `pipeline_hash` is `blake3("attest-wrap/v1\n" + command)`
//! since no pipeline file exists in wrap mode; the `run:` line of the
//! input manifest carries the same command string, so the recorded hashes
//! bind both the file contents and the exact command. That command is
//! recorded as a JSON array rather than a space-joined string, because
//! joining loses the boundaries between arguments and two different
//! executions would then share every hash a receipt records.

use crate::utc::UtcTime;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use anyhow::{Context, Result};

use crate::storage::{write_receipt_unique, Receipt, StepResult, Storage};

/// Domain-separation prefix for the wrap-mode pipeline hash.
const WRAP_PIPELINE_DOMAIN: &str = "attest-wrap/v1";

pub(crate) fn pipeline_hash(canonical_command: &str) -> String {
    blake3::hash(format!("{WRAP_PIPELINE_DOMAIN}\n{canonical_command}").as_bytes())
        .to_hex()
        .to_string()
}

/// Captured stream size limit; CI logs can be arbitrarily large and are
/// already persisted by the CI system itself, so the receipt records at
/// most this many bytes per stream with an explicit truncation marker.
const CAPTURE_LIMIT: usize = 64 * 1024;

/// Marker appended to a captured stream that hit [`CAPTURE_LIMIT`].
const TRUNCATION_MARKER: &str = "\n[truncated by attest run --wrap]";

#[derive(Debug, Clone)]
pub struct WrapOptions {
    /// Step name recorded in the receipt (required).
    pub name: String,
    /// Declared input paths, relative to the workspace root.
    pub inputs: Vec<PathBuf>,
    /// Declared output paths, relative to the workspace root.
    pub outputs: Vec<PathBuf>,
    /// Sign the receipt with a managed key.
    pub sign: bool,
    /// Explicit signing key id (`attest keys list`).
    pub key: Option<String>,
    /// Timestamp authority URL. `None` disables timestamping; requires
    /// `sign`, since the token is requested over the signature.
    pub tsa: Option<String>,
    /// Workspace root; declared paths are hashed relative to it and the
    /// receipt is written under `<workspace>/.attest/receipts/`.
    pub workspace: PathBuf,
}

/// Independent build and evidence outcomes for CI consumers.
#[derive(Debug, serde::Serialize)]
pub struct WrapReport {
    pub build_exit_code: Option<i32>,
    pub evidence_status: String,
    pub receipt: Option<PathBuf>,
    pub error: Option<String>,
}

/// Files a wrapped execution leaves beside its receipt, if asked to.
#[derive(Debug, Clone, Default)]
pub struct WrapFiles {
    /// Build and evidence outcomes, as a [`WrapReport`].
    pub report: Option<PathBuf>,
    /// The text whose digest is the receipt's input hash. The receipt does
    /// not carry it; `attest diff` needs it to name the inputs that changed.
    pub input_manifest: Option<PathBuf>,
}

/// Execute `command` in the workspace and append a single-step receipt.
/// Operational errors return `Err` unless a failed build's code takes priority.
pub fn run_wrap(command: &[String], options: &WrapOptions) -> Result<i32> {
    run_wrap_with_report(command, options, None)
}

/// Report build and evidence outcomes separately. Once the build has failed,
/// no signing, storage or reporting failure may replace its exit code.
pub fn run_wrap_with_report(
    command: &[String],
    options: &WrapOptions,
    report_path: Option<&Path>,
) -> Result<i32> {
    let files = WrapFiles {
        report: report_path.map(Path::to_path_buf),
        input_manifest: None,
    };
    run_wrap_with_files(command, options, &files)
}

/// [`run_wrap_with_report`], leaving the files `files` names.
pub fn run_wrap_with_files(
    command: &[String],
    options: &WrapOptions,
    files: &WrapFiles,
) -> Result<i32> {
    let mut report = WrapReport {
        build_exit_code: None,
        evidence_status: "failed".into(),
        receipt: None,
        error: None,
    };
    let result = run_wrap_inner(command, options, files, &mut report);
    if let Err(error) = &result {
        report.error = Some(format!("{error:#}"));
    }
    if report.evidence_status == "failed" && report.error.is_none() {
        report.error = Some("attestation incomplete; see stderr".into());
    }
    let reporting = files.report.as_deref().map_or(Ok(()), |path| {
        let bytes = serde_json::to_vec_pretty(&report)?;
        std::fs::write(path, bytes)
            .with_context(|| format!("cannot write wrap report {}", path.display()))
    });
    if let Some(code) = report.build_exit_code.filter(|code| *code != 0) {
        if let Err(error) = result {
            eprintln!("error: attestation failed: {error:#}");
        }
        if let Err(error) = reporting {
            eprintln!("error: attestation report failed: {error:#}");
        }
        return Ok(code);
    }
    reporting?;
    result
}

/// Record the command in the local causal ledger and bind the receipt to it.
///
/// Wrap receipts need the same local causal evidence as pipeline receipts.
/// These ledger operations use filesystem I/O only, including when the
/// synchronous API is called from the CLI's existing Tokio runtime.
fn record_causal_event(receipt: &mut Receipt, options: &WrapOptions) -> Result<()> {
    let mut ledger =
        crate::storage::causal_ledger::CausalLedger::new(&options.workspace.join(".attest"))?;
    ledger.init_local()?;
    let environment_hash = blake3::hash(
        format!(
            "{}:{}:wrapped",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
        .as_bytes(),
    )
    .to_hex()
    .to_string();
    let step = &receipt.steps[0];
    let event = ledger.record_event_local(
        &options.name,
        vec![],
        &step.input_hash,
        &step.output_hash,
        step.exit_code,
        &receipt.pipeline_hash,
        &environment_hash,
        Default::default(),
    )?;
    receipt.causal_events = vec![event.event_id.clone()];
    receipt.causal_chain_hash = Some(crate::storage::causal_ledger::CausalLedger::chain_hash(&[
        event,
    ]));
    Ok(())
}

/// Sign the receipt, and timestamp that signature, as the options ask.
fn sign_and_timestamp(receipt: Receipt, options: &WrapOptions) -> Result<Receipt> {
    if !options.sign {
        anyhow::ensure!(
            options.tsa.is_none(),
            "--timestamp requires --sign; there is no signature to timestamp"
        );
        return Ok(receipt);
    }
    let mut storage = Storage::new(&options.workspace)?;
    let store = crate::keys::KeyStore::new(&options.workspace);
    match store.select_signing_key(options.key.as_deref())? {
        Some(signing_key) => storage.set_keypair(
            crate::crypto::sign::AttestKeypair::from_signing_key(signing_key),
        ),
        // No managed key: fall back to the legacy auto-generated raw
        // keypair under .attest/keys/ (same behavior as `attest run`).
        None => storage.load_keypair(true)?,
    }
    let receipt = storage.sign_receipt(&receipt)?;
    let Some(url) = &options.tsa else {
        return Ok(receipt);
    };
    let receipt = storage.timestamp_receipt(&receipt, url)?;
    tracing::info!("Signature timestamped by {}", url);
    Ok(receipt)
}

fn run_wrap_inner(
    command: &[String],
    options: &WrapOptions,
    files: &WrapFiles,
    report: &mut WrapReport,
) -> Result<i32> {
    let (first, rest) = match command.split_first() {
        Some(split) => split,
        None => anyhow::bail!("--wrap requires a command after `--`"),
    };
    // The argument vector is hashed and attested, so its boundaries have to
    // survive the encoding. Joining with spaces made `echo "a b"` and
    // `echo a b` indistinguishable: identical command hash, identical input
    // hash, different execution. A JSON array is unambiguous and still
    // readable in a receipt.
    let run_string = serde_json::to_string(command).context("cannot encode the wrapped command")?;
    let mut provenance =
        crate::provenance::collect_for_run(&options.workspace, Some(options.name.clone()), false);
    provenance.execution = Some(crate::storage::ExecutionDescriptor::Wrapped {
        command: command.to_vec(),
    });
    provenance.steps.push(crate::provenance::step(
        &options.name,
        &run_string,
        &[],
        &options.inputs,
        &options.outputs,
    ));

    if options.inputs.is_empty() {
        eprintln!("warning: no inputs declared; attestation covers command string only");
    }

    let guard = crate::executor::InputGuard::hold(&options.workspace, &options.inputs)?;
    let input_permissions_held = guard.enforced();
    let input_manifest = match crate::hashing::input_manifest(
        &options.workspace,
        &options.name,
        &run_string,
        &options.inputs,
    ) {
        Ok(manifest) => manifest,
        Err(err) => {
            eprintln!("error: attestation failed: {err}");
            report.error = Some(err.to_string());
            return Ok(1);
        }
    };
    let input_hash = blake3::hash(input_manifest.as_bytes()).to_hex().to_string();
    // Before the command starts: a build must not run only to end without the
    // file it was asked to leave.
    if let Some(path) = &files.input_manifest {
        std::fs::write(path, &input_manifest)
            .with_context(|| format!("cannot write input manifest {}", path.display()))?;
    }

    let started = Instant::now();
    let mut child = match Command::new(first)
        .args(rest)
        .current_dir(&options.workspace)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            // Shell convention: 127 = command not found / not executable.
            eprintln!("attest: failed to execute '{first}': {err}");
            report.error = Some(format!("failed to execute command: {err}"));
            return Ok(127);
        }
    };

    let stdout_pipe = child.stdout.take().context("child stdout not captured")?;
    let stderr_pipe = child.stderr.take().context("child stderr not captured")?;
    let stdout_thread = std::thread::spawn(move || tee(stdout_pipe, std::io::stdout()));
    let stderr_thread = std::thread::spawn(move || tee(stderr_pipe, std::io::stderr()));

    let status = child.wait().context("failed to wait for wrapped command")?;
    let stdout = stdout_thread
        .join()
        .unwrap_or_else(|_| String::from("[capture failed]"));
    let stderr = stderr_thread
        .join()
        .unwrap_or_else(|_| String::from("[capture failed]"));
    let duration_secs = started.elapsed().as_secs();
    let exit_code = exit_code_of(&status);
    report.build_exit_code = Some(exit_code);
    drop(guard);

    // The same guard and after-execution check as a native local step:
    // a successful command must not leave a receipt for different inputs.
    let unchanged = (|| -> Result<()> {
        let inputs_after = crate::hashing::hash_inputs(
            &options.workspace,
            &options.name,
            &run_string,
            &options.inputs,
        )?;
        if inputs_after != input_hash {
            anyhow::bail!("wrapped command modified its own declared inputs while running");
        }
        Ok(())
    })();
    if let Err(error) = unchanged {
        eprintln!("error: attestation failed: {error:#}");
        report.error = Some(format!("{error:#}"));
        return Ok(if exit_code == 0 { 1 } else { exit_code });
    }

    let (output_hash, artifacts) = match crate::hashing::outputs_with_artifacts(
        &options.workspace,
        &options.name,
        &options.outputs,
    ) {
        Ok(hash) => hash,
        Err(err) if exit_code == 0 => {
            eprintln!("error: attestation failed: {err}");
            report.error = Some(err.to_string());
            return Ok(1);
        }
        Err(err) => {
            // The command already failed; report its exit code and do not
            // fabricate output hashes for artifacts that were never built.
            eprintln!("warning: attestation incomplete: {err}; no receipt written");
            report.error = Some(err.to_string());
            return Ok(exit_code);
        }
    };

    provenance.artifacts = artifacts;
    let mut receipt = Receipt {
        schema_version: Some(crate::storage::RECEIPT_SCHEMA_VERSION),
        pipeline_hash: pipeline_hash(&run_string),
        steps: vec![StepResult {
            name: options.name.clone(),
            input_hash,
            output_hash,
            duration_secs,
            exit_code,
            cache_hit: false,
            stdout,
            stderr,
            capsule_hash: None,
        }],
        timestamp: UtcTime::now(),
        total_duration_secs: duration_secs,
        signature: None,
        signer_public_key: None,
        attest_version: env!("CARGO_PKG_VERSION").to_string(),
        causal_events: vec![],
        causal_chain_hash: None,
        reproducibility: None,
        provenance: Some(provenance),
        timestamp_token: None,
        isolation: Some(wrapped_isolation(input_permissions_held)),
    };

    record_causal_event(&mut receipt, options)?;

    receipt = sign_and_timestamp(receipt, options)?;

    let receipts_dir = options.workspace.join(".attest").join("receipts");
    std::fs::create_dir_all(&receipts_dir)
        .with_context(|| format!("cannot create {}", receipts_dir.display()))?;
    let stamp = UtcTime::now().format_compact();
    let label = sanitize_label(&options.name);
    let receipt_path = write_receipt_unique(
        &receipts_dir,
        &stamp,
        Some(&label),
        &serde_yaml::to_string(&receipt)?,
    )?;
    // stderr, not stdout: the wrapped command owns stdout in wrap mode.
    eprintln!("attest: receipt written to {}", receipt_path.display());
    report.receipt = Some(receipt_path);
    report.evidence_status = "produced".into();

    Ok(exit_code)
}

fn wrapped_isolation(input_permissions_held: bool) -> crate::sandbox::IsolationReport {
    let mut report = crate::sandbox::unisolated_report(false);
    report.controls.push(crate::sandbox::IsolationControl {
        name: "inputs".into(),
        status: crate::sandbox::ControlStatus::NotEnforced,
        detail: if input_permissions_held {
            "declared inputs held read-only and rehashed after execution; the same user can restore write permissions, so transient changes are not prevented"
        } else {
            "declared inputs rehashed after execution; permission guard unavailable or ineffective for root, so transient changes are not prevented"
        }
        .into(),
    });
    report
}

/// Forward a child stream to the parent stream while capturing up to
/// [`CAPTURE_LIMIT`] bytes for the receipt.
fn tee(mut source: impl Read, mut sink: impl Write) -> String {
    let mut captured: Vec<u8> = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        match source.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let _ = sink.write_all(&buf[..n]);
                let _ = sink.flush();
                if captured.len() < CAPTURE_LIMIT {
                    let take = n.min(CAPTURE_LIMIT - captured.len());
                    captured.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    let mut text = String::from_utf8_lossy(&captured).into_owned();
    if truncated {
        text.push_str(TRUNCATION_MARKER);
    }
    text
}

/// Exit code of a finished process; signal deaths map to 128+signal on
/// Unix (shell convention).
fn exit_code_of(status: &std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    1
}

/// Filesystem-safe receipt label (same character set as `attest run`).
fn sanitize_label(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_label_replaces_specials() {
        assert_eq!(sanitize_label("build & test/1"), "build---test-1");
    }

    #[test]
    fn tee_truncates_and_marks() {
        let data = vec![b'x'; CAPTURE_LIMIT + 10];
        let text = tee(&data[..], std::io::sink());
        assert!(text.ends_with(TRUNCATION_MARKER));
        assert_eq!(text.len(), CAPTURE_LIMIT + TRUNCATION_MARKER.len());
    }

    #[test]
    fn tee_passes_small_output_through() {
        let mut sink = Vec::new();
        let text = tee(&b"hello"[..], &mut sink);
        assert_eq!(text, "hello");
        assert_eq!(sink, b"hello");
    }
}
