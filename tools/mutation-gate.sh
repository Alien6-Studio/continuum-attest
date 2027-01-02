#!/usr/bin/env bash
#
# Prove the security invariants have teeth.
#
# A green test suite is not evidence. Every defect this project has shipped
# was found while the suite was green, because a test only covers the failure
# somebody thought of -- and a test can silently stop covering even that, when
# a refactor moves the check it was watching.
#
# So this gate inverts the question. It breaks each protection in turn and
# requires the matching invariant to fail. A protection whose removal breaks
# nothing is not protected; a test that survives its own protection being
# deleted is decoration, and should be deleted rather than counted.
#
# Run from the repository root. It edits tracked files and restores them,
# so it refuses to start on a dirty tree.
#
#   tools/mutation-gate.sh
#   MUTATION_FILTER="release evidence:" tools/mutation-gate.sh
#
# Give it a checkout nothing else is using. It rewrites sources for minutes at
# a time, and anything that changes the tree underneath it -- a parallel job,
# a scratch directory reused by a script, an editor saving a file -- produces
# results about a tree that no longer exists. The checks below refuse to
# conclude in that case rather than scoring it as protections verified.
#
set -uo pipefail

cd "$(dirname "$0")/.." || exit 2

if ! git diff --quiet || ! git diff --cached --quiet; then
  echo "mutation-gate: refusing to run on a dirty tree (it edits and restores sources)" >&2
  exit 2
fi

CARGO=${CARGO:-cargo}
FAILURES=0
CHECKED=0

restore () { git checkout -- src/ >/dev/null 2>&1; }
trap restore EXIT

# mutate <name> <file> <test-binary> <expected-failing-test> <python-replacement>
#
# Applies a textual mutation, runs the named test, and requires it to FAIL.
#
# The replacement script must assert what it expects to find before replacing
# it. A script whose patterns no longer match -- because rustfmt rewrapped a
# line, say -- otherwise applies in part, leaves the protection standing, and
# reports the invariant as toothless when the fault is in the mutation. An
# assertion turns that into "the mutation no longer applies", which is the
# truth and names the fix.
mutate () {
  local name=$1 file=$2 suite=$3 expect=$4 script=$5
  if [[ -n "${MUTATION_FILTER:-}" && "$name" != *"$MUTATION_FILTER"* ]]; then
    return
  fi
  local target=(--test "$suite")
  if [ "$suite" = lib ]; then target=(--lib); fi
  CHECKED=$((CHECKED + 1))

  if ! python3 - "$file" <<PY
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
$script
if new == s:
    sys.exit(3)
p.write_text(new)
PY
  then
    echo "FAIL  ${name}: the mutation no longer applies -- the code moved, so this gate is stale" >&2
    FAILURES=$((FAILURES + 1))
    restore
    return
  fi

  # Three distinct outcomes hide behind cargo's exit code, and only one of
  # them means the protection is tested. Treating any non-zero exit as
  # success -- which this script used to do -- would score a mutation that
  # merely broke the build as a protection verified. That is the exact
  # failure this gate exists to catch, so it is checked for here first.
  local output
  if ! output=$($CARGO test --locked --no-run "${target[@]}" 2>&1); then
    echo "FAIL  ${name}: the mutated tree does not build, so nothing was tested" >&2
    echo "$output" | grep -E "^error" | head -3 >&2
    FAILURES=$((FAILURES + 1))
    restore
    return
  fi

  output=$($CARGO test --locked "${target[@]}" "$expect" 2>&1)
  local status=$?

  # A filter that matches nothing runs zero tests and exits zero, which would
  # otherwise read as "the invariant passed" and be reported as a failure for
  # the wrong reason -- or, worse, a renamed test would quietly stop being a
  # gate at all.
  if echo "$output" | grep -qE "running 0 tests"; then
    echo "FAIL  ${name}: no test matched '${expect}' -- renamed or removed?" >&2
    FAILURES=$((FAILURES + 1))
    restore
    return
  fi

  if [ "$status" -eq 0 ]; then
    echo "FAIL  ${name}: '${expect}' still passed with the protection removed" >&2
    FAILURES=$((FAILURES + 1))
    restore
    return
  fi

  # Non-zero is not enough. Cargo exits non-zero for a test that failed, and
  # also for a harness that could not start, a panic before any test ran, a
  # missing binary. Only the first means the protection is tested, and only
  # cargo's own summary distinguishes them.
  if ! echo "$output" | grep -q "^test result: FAILED"; then
    echo "FAIL  ${name}: cargo failed without reporting a test failure -- the" >&2
    echo "      test did not run, so nothing was verified" >&2
    echo "$output" | tail -5 >&2
    FAILURES=$((FAILURES + 1))
    restore
    return
  fi

  echo "ok    ${name} -> ${expect}"
  restore
}

echo "Breaking each protection in turn; each must fail its invariant."
echo

mutate "timestamp transport requires HTTPS" src/crypto/timestamp.rs \
  security_invariants forging_a_timestamp_authority_through_plaintext_transport_is_refused \
  'old = ".https_only(true)"
assert s.count(old) == 1, "HTTPS-only timestamp transport moved"
new = s.replace(old, ".https_only(false)")'

mutate "timestamp transport isolates its blocking client from Tokio" src/crypto/timestamp.rs \
  security_invariants a_timestamp_transport_refusal_inside_tokio_returns_an_error \
  'old = "if tokio::runtime::Handle::try_current().is_ok() {"
assert s.count(old) == 1, "timestamp runtime isolation moved"
new = s.replace(old, "if false {")'

mutate "timestamp CMS signature algorithm must match its digest" src/crypto/timestamp.rs \
  security_invariants forging_a_timestamp_cms_signature_algorithm_is_refused \
  'old = "if signature_oid != OID_RSA_ENCRYPTION"
assert s.count(old) == 1, "timestamp CMS signature algorithm check moved"
new = s.replace(old, "if false && signature_oid != OID_RSA_ENCRYPTION")'

mutate "timestamp CMS digest must be declared" src/crypto/timestamp.rs \
  security_invariants forging_a_timestamp_cms_digest_declaration_is_refused \
  'old = "if !declared_digests.contains(&digest_algorithm) {"
assert s.count(old) == 1, "timestamp CMS digest declaration check moved"
new = s.replace(old, "if false {")'

mutate "manifest rejects control characters" src/hashing.rs \
  security_invariants forging_a_manifest_entry_through_a_newline_in_a_filename_is_refused \
  'new = s.replace("if let Some(bad) = part.chars().find(|c| c.is_control()) {", "if let Some(bad) = part.chars().find(|_| false) {")'

mutate "input hash pinned before execution" src/executor/mod.rs \
  security_invariants forging_provenance_by_mutating_an_input_mid_step_is_refused \
  'new = s.replace("if inputs_after != input_hash {", "if false {")'

mutate "cached outputs verified on disk" src/executor/mod.rs \
  security_invariants forging_an_attestation_of_a_deleted_artifact_through_the_cache_is_refused \
  'new = s.replace("    match crate::hashing::hash_outputs(workspace, step_name, &step.outputs) {", "    if true { return true; }\n    match crate::hashing::hash_outputs(workspace, step_name, &step.outputs) {")'

mutate "causal identity covers the parents" src/storage/causal_ledger.rs \
  security_invariants forging_the_causal_graph_by_rewriting_parents_is_refused \
  'old = """        for parent in &event.causal_parents {
            crate::hashing::hash_field(&mut hasher, "parent", parent.as_bytes());
        }"""
assert s.count(old) == 1, "parent loop moved"
new = s.replace(old, "")'

mutate "chain root covers event content" src/storage/causal_ledger.rs \
  security_invariants forging_a_recorded_fact_inside_a_causal_event_is_refused \
  'old = "            hasher.update(&Self::event_content(event));"
assert s.count(old) == 1, "chain_hash body moved"
new = s.replace(old, "            hasher.update(event.event_id.as_bytes());")'

mutate "wrap encodes the argument vector" src/wrap.rs \
  security_invariants forging_a_matching_command_hash_by_shifting_argument_boundaries_is_refused \
  'new = s.replace("serde_json::to_string(command).context(\"cannot encode the wrapped command\")?", "Ok::<String, anyhow::Error>(command.join(\" \"))?")'

mutate "revocation refuses without attested time" src/verify.rs \
  keys_cli revocation_semantics \
  'new = s.replace("None if opts.trust_receipt_timestamp => {", "None if true => {")'

mutate "recompute checks the pipeline hash" src/verify.rs \
  security_invariants forging_a_different_environment_is_refused \
  'new = s.replace("if recomputed != receipt.pipeline_hash {", "if false {")'

mutate "recompute checks step outputs" src/verify.rs \
  security_invariants forging_an_artifact_after_the_build_is_refused \
  'new = s.replace("                if recomputed != step_result.output_hash {", "                if false {")'

mutate "recompute notices a step the receipt omits" src/verify.rs \
  security_invariants forging_a_smaller_build_by_stripping_a_step_from_the_receipt_is_refused \
  'new = s.replace("        if !attested.contains(name.as_str()) {", "        if false {")'

mutate "timestamping certificates must be authorised" src/crypto/timestamp.rs \
  security_invariants a_certificate_not_authorised_to_timestamp_is_recognised_as_such \
  'new = s.replace("                allows_timestamping =\n                    critical && found.len() == 1 && found[0] == OID_KP_TIMESTAMPING;", "                allows_timestamping = true;")'

mutate "import refuses a revoked key on the signer's own word" src/interop.rs \
  security_invariants forging_acceptance_by_round_tripping_a_revoked_signature_through_in_toto_is_refused \
  'new = s.replace("            if !options.trust_statement_time {", "            if false {")'

mutate "signing refuses a revoked key" src/keys.rs \
  security_invariants forging_a_receipt_with_a_revoked_signing_key_is_refused \
  'old = "            Some(entry) => match entry.status {"
assert s.count(old) == 1, "authorize_signing match moved"
new = s.replace(old, "            Some(entry) => match KeyStatus::Trusted {")'

mutate "a public key file alone is not trust" src/verify.rs \
  security_invariants forging_trust_by_dropping_a_public_key_into_the_trust_store_is_refused \
  'old = "                None => KeyTrust::Unknown,\n            });"
assert s.count(old) == 1, "presence-is-not-trust arm moved"
new = s.replace(old, "                None => KeyTrust::Trusted,\n            });")'

mutate "a bundle's signature binds its contents" src/trust.rs \
  security_invariants forging_trust_by_editing_a_revocation_out_of_a_bundle_is_refused \
  'old = "let intact = verifying_key.verify(&bytes, &signature).is_ok();"
assert s.count(old) == 1, "bundle signature check moved"
new = s.replace(old, "let intact = verifying_key.verify(&bytes, &signature).is_ok() || true;")'

mutate "an older bundle than the accepted one is a replay" src/trust.rs \
  security_invariants forging_freshness_by_replaying_an_older_bundle_is_refused \
  'old = "Some(previous) if bundle.sequence < previous.sequence => bail!("
assert s.count(old) == 1, "bundle sequence check moved"
new = s.replace(old, "Some(previous) if false && bundle.sequence < previous.sequence => bail!(")'

mutate "a revoked authority cannot update the store" src/trust.rs \
  trust_cli an_issuer_revoked_locally_cannot_update_the_store \
  'old = ".is_some_and(|entry| entry.status == KeyStatus::Revoked)"
assert s.count(old) == 1, "revoked-issuer check moved"
new = s.replace(old, ".is_some_and(|entry| false && entry.status == KeyStatus::Revoked)")'

mutate "an authority a retained bundle revokes cannot update the store" src/trust.rs \
  trust_cli an_issuer_revoked_by_a_retained_bundle_cannot_update_the_store \
  'old = "|| bundled_revocation(&trust_dir, &authority.public_key)?.is_some())"
assert s.count(old) == 1, "protection moved"
new = s.replace(old, "|| false)")'

mutate "a revoked predecessor cannot hand over" src/trust.rs \
  trust_cli an_issuer_revoked_by_a_retained_bundle_cannot_update_the_store \
  'old = "if names_issuer && !is_revoked(&accepted.issuer)? {"
assert s.count(old) == 1, "protection moved"
new = s.replace(old, "if names_issuer {")'

mutate "unreadable bundles are an error" src/trust.rs \
  trust_cli unreadable_bundles_do_not_reinstate_a_revoked_key \
  'old = "Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),"
assert s.count(old) == 1, "protection moved"
new = s.replace(old, "Err(_) if true => return Ok(Vec::new()),")'

mutate "a named trust store must exist" src/verify.rs \
  trust_cli a_named_trust_store_that_does_not_exist_is_refused \
  'old = "if opts.trust_store.is_some() || store.try_exists()? {"
assert s.count(old) == 1, "protection moved"
new = s.replace(old, "if false {")'

mutate "revoking again keeps the first date" src/keys.rs \
  keys_cli revoking_again_does_not_move_the_revocation \
  'old = "Some(entry) if entry.status == KeyStatus::Revoked => Ok(true),"
assert s.count(old) == 1, "protection moved"
new = s.replace(old, "Some(entry) if false && entry.status == KeyStatus::Revoked => Ok(true),")'

mutate "DSSE import honours bundled revocations" src/interop.rs \
  interop_cli import_honours_revocations_held_in_accepted_bundles \
  'old = "local.into_iter().chain(bundled).min()"
assert s.count(old) == 1, "protection moved"
new = s.replace(old, "local.into_iter().chain(bundled.filter(|_| false)).min()")'

mutate "a causal event id is a digest" src/archive.rs \
  archive_roundtrip export_reads_nothing_outside_the_ledger \
  'old = "event_id.len() == 64\n                &&"
assert s.count(old) == 1, "protection moved"
new = s.replace(old, "true || event_id.len() == 64\n                &&")'

mutate "causal export follows no symbolic link" src/archive.rs \
  archive_roundtrip export_reads_nothing_outside_the_ledger \
  'old = "std::fs::symlink_metadata(&candidate)"
assert s.count(old) == 1, "protection moved"
new = s.replace(old, "std::fs::metadata(&candidate)")'

mutate "a skipped check does not satisfy a requirement" src/verify.rs \
  security_invariants forging_acceptance_by_leaving_a_required_check_unperformed_is_refused \
  'old = "        Some(c) if c.status == CheckStatus::Pass => None,"
assert s.count(old) == 1, "check_reason pass arm moved"
new = s.replace(old, "        Some(c) if c.status != CheckStatus::Fail => None,")'

mutate "a bundle's signature binds every field" src/trust.rs \
  security_invariants forging_any_signed_field_of_a_bundle_is_refused \
  'old = "let intact = verifying_key.verify(&bytes, &signature).is_ok();"
assert s.count(old) == 1, "bundle signature check moved"
new = s.replace(old, "let intact = verifying_key.verify(&bytes, &signature).is_ok() || true;")'

mutate "a stranger's first bundle needs a pin" src/trust.rs \
  security_invariants forging_trust_with_a_well_formed_bundle_from_an_unpinned_authority_is_refused \
  'old = "        None if expected_issuer.is_none() => {"
assert s.count(old) == 1, "unpinned-issuer arm moved"
new = s.replace(old, "        None if false => {")'

mutate "a required revision with no evidence is a failure" src/crypto/supply_chain.rs \
  image_verify_cli a_required_revision_with_no_evidence_fails \
  'old = """        Ok(None) => CheckResult::fail(
            "revision","""
assert s.count(old) == 1, "revision no-evidence arm moved"
new = s.replace(old, """        Ok(None) => CheckResult::skipped(
            "revision",""")'

mutate "process isolation does not claim a network control" src/sandbox/mod.rs \
  security_invariants forging_isolation_by_claiming_a_network_control_process_isolation_lacks_is_refused \
  'old = """                            "network",
                            NotEnforced,
                            format!(
                                "process isolation has no network control"""
assert s.count(old) == 1, "process-mode network row moved"
new = s.replace(old, """                            "network",
                            Enforced,
                            format!(
                                "process isolation has no network control""")'

mutate "signing authority is loaded after the steps" src/executor/mod.rs \
  security_invariants forging_a_signature_with_authority_available_during_the_build_is_refused \
  'old = """        let start_time = Instant::now();
        let mut provenance = crate::provenance::collect_for_run("""
assert s.count(old) == 1, "start of Executor::run moved"
new = s.replace(old, """        let start_time = Instant::now();
        self.load_signing_key()?;
        let mut provenance = crate::provenance::collect_for_run(""")'

mutate "declared inputs are unwritable while the step runs" src/executor/mod.rs \
  security_invariants forging_a_declared_input_from_inside_the_step_is_refused \
  'old = "let guard = InputGuard::hold(workspace, &step.inputs)?;"
assert s.count(old) == 1, "input guard moved"
new = s.replace(old, "let guard = InputGuard::hold(workspace, &[])?;")'

mutate "a symlink's target must be declared" src/hashing.rs \
  security_invariants forging_an_input_through_a_symlink_to_an_undeclared_file_is_refused \
  'old = "        if !covered {"
assert s.count(old) == 1, "symlink coverage check moved"
new = s.replace(old, "        if false {")'

mutate "trust freshness follows the signer" src/verify.rs \
  security_invariants forging_trust_freshness_with_another_issuers_bundle_is_refused \
  'old = "        .filter(|b| b.keys.iter().any(|k| k.id == signer_id))"
assert s.count(old) == 1, "per-signer bundle filter moved"
new = s.replace(old, "        .filter(|b| b.keys.iter().any(|k| k.id == signer_id || true))")'

mutate "a hermetic sandbox clears the ambient environment" src/sandbox/mod.rs \
  security_invariants forging_a_hermetic_environment_by_inheriting_the_ambient_one_is_refused \
  'old = """        if !self.config.inherit_environment {
            // Hermetic: nothing ambient reaches the step. PATH is kept only"""
assert s.count(old) == 1, "unix-path env_clear moved"
new = s.replace(old, """        if false {
            // Hermetic: nothing ambient reaches the step. PATH is kept only""")'

mutate "sign holds the receipt to the verifier's checks" src/core.rs \
  sign_cli sign_refuses_a_receipt_the_verifier_would_refuse \
  'old = "    if !failed.is_empty() {\n        eprintln!(\n            \"error: refusing to sign {}: {}\","
assert s.count(old) == 1, "sign scrutiny moved"
new = s.replace(old, "    if false {\n        eprintln!(\n            \"error: refusing to sign {}: {}\",")'

mutate "tar extension records are refused on the wire" src/archive.rs \
  archive_limits gnu_long_link_records_are_refused_on_the_wire \
  'old = "        .raw(true);"
assert s.count(old) == 1, "raw archive iteration moved"
new = s.replace(old, "        .raw(false);")'

mutate "capsule snapshots have no writable workspace alias" src/executor/mod.rs \
  inputs_stable capsule_refuses_a_snapshot_directory_inside_the_workspace \
  'old = "        if root.starts_with(workspace.canonicalize()?) {"
assert s.count(old) == 1, "snapshot scope check moved"
new = s.replace(old, "        if false {")'

mutate "a capsule mounts the top-level directory of a nested input" src/capsule.rs \
  inputs_stable a_capsule_mounts_the_top_level_directory_of_a_nested_input \
  'old = "            input.components().next().and_then(|c| match c {"
assert s.count(old) == 1, "top-level mount derivation moved"
new = s.replace(old, "            input.components().last().and_then(|c| match c {")'

mutate "the guard restores only the object it held" src/executor/mod.rs \
  security_invariants forging_a_permission_change_on_a_foreign_file_through_the_guard_is_refused \
  'start = s.index("                let Ok(file) = open_input(&path) else {", s.index("impl Drop for InputGuard"))
end = s.index("                let _ = restore_input_permissions(&file, &path, mode);", start)
end += len("                let _ = restore_input_permissions(&file, &path, mode);")
new = s[:start] + "                let _ = std::fs::set_permissions(&path, <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(mode));" + s[end:]'

mutate "restoring permissions cannot follow a path swapped after the identity check" src/executor/mod.rs \
  lib restoring_permissions_after_a_path_swap_does_not_follow_the_link \
  'old = "    file.set_permissions(std::fs::Permissions::from_mode(mode))"
assert s.count(old) == 1, "descriptor restore moved"
new = s.replace(old, "    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))")'

mutate "capsule workspace-root inputs are refused" src/capsule.rs \
  security_invariants forging_frozen_inputs_with_a_workspace_root_declaration_is_refused \
  'old = "        if !named {"
assert s.count(old) == 1, "workspace-root validation moved"
new = s.replace(old, "        if false {")'

mutate "a revocation only moves earlier" src/trust.rs \
  security_invariants forging_acceptance_with_a_revocation_dated_too_late_is_refused \
  'old = ".is_some_and(|at| entry.revoked_at.is_some_and(|known| at < known)) =>"
assert s.count(old) == 1, "earlier-revocation arm moved"
new = s.replace(old, ".is_some_and(|_| false) =>")'

mutate "an undated local revocation cannot acquire a date" src/trust.rs \
  security_invariants forging_acceptance_by_dating_an_unconditional_revocation_is_refused \
  'old = ".is_some_and(|at| entry.revoked_at.is_some_and(|known| at < known)) =>"
assert s.count(old) == 1, "undated-revocation check moved"
new = s.replace(old, ".is_some_and(|at| entry.revoked_at.is_none_or(|known| at < known)) =>")'

mutate "a length precedes what it measures" src/hashing.rs \
  encoding_injectivity no_pair_of_label_and_value_can_be_confused_for_another \
  'old = """    hasher.update(label.len().to_string().as_bytes());
    hasher.update(b":");
    hasher.update(label.as_bytes());"""
assert s.count(old) == 1, "hash_field ordering moved"
new = s.replace(old, """    hasher.update(label.as_bytes());
    hasher.update(b":");
    hasher.update(label.len().to_string().as_bytes());""")'

mutate "environment encoding is unambiguous" src/storage/mod.rs \
  encoding_injectivity distinct_environments_never_share_a_cache_key \
  'a = """        crate::hashing::hash_field(
            &mut hasher,
            "env-count",
            env_entries.len().to_string().as_bytes(),
        );
"""
b = """            crate::hashing::hash_field(&mut hasher, "env-key", key.as_bytes());
            crate::hashing::hash_field(&mut hasher, "env-value", value.as_bytes());"""
assert s.count(a) == 1, "env-count block moved"
assert s.count(b) == 1, "env key/value block moved"
new = s.replace(a, "").replace(b, """            hasher.update(format!("{}={}\\n", key, value).as_bytes());""")'

mutate "cache key covers where and how a step runs" src/storage/mod.rs \
  security_invariants forging_a_result_by_running_the_same_step_elsewhere_is_refused \
  'old = """        crate::hashing::hash_field(&mut hasher, "shape", step_shape.as_bytes());
"""
assert s.count(old) == 1, "shape field moved"
new = s.replace(old, "")'

mutate "a signature with no key is a failure, not a silence" src/storage/causal_ledger.rs \
  security_invariants forging_an_event_signature_and_deleting_its_key_is_refused \
  'new = s.replace("            return Some(false);", "            return None;")'

mutate "archive rejects event signatures that do not hold" src/archive.rs \
  security_invariants forging_an_event_signature_inside_an_archive_is_refused \
  'new = s.replace("    if !unverifiable.is_empty() {", "    if false {")'

mutate "release evidence: artifact bytes match their signed digest" src/evidence.rs \
  security_invariants release_handoff::forging_release_evidence_by_substituting_an_artifact_is_refused \
  'old = "blake3::hash(bytes).to_hex().as_str() == artifact.digest,"
assert s.count(old) == 1, "artifact digest check moved"
new = s.replace(old, "true || blake3::hash(bytes).to_hex().as_str() == artifact.digest,")'

mutate "release evidence: inventory covers every declared output" src/evidence.rs \
  security_invariants release_handoff::forging_release_evidence_by_omitting_a_declared_output_is_refused \
  'old = "blake3::hash(manifest.as_bytes()).to_hex().as_str() == step.output_hash,"
assert s.count(old) == 1, "artifact inventory check moved"
new = s.replace(old, "true || blake3::hash(manifest.as_bytes()).to_hex().as_str() == step.output_hash,")'

mutate "release evidence: repository comes from the authenticated certificate" src/identity.rs \
  security_invariants release_handoff::forging_release_identity_by_claiming_an_uncertified_repository_is_refused \
  'old = "    if repository != policy.repository {"
assert s.count(old) == 1, "certified repository check moved"
new = s.replace(old, "    if false && repository != policy.repository {")'

mutate "release evidence: revision comes from the authenticated certificate" src/identity.rs \
  security_invariants release_handoff::forging_release_identity_by_replaying_a_certificate_for_another_revision_is_refused \
  'old = "    if revision != policy.revision {"
assert s.count(old) == 1, "certified revision check moved"
new = s.replace(old, "    if false && revision != policy.revision {")'

mutate "release evidence: required workflow identity cannot be skipped" src/evidence.rs \
  security_invariants release_handoff::forging_release_acceptance_by_removing_required_workflow_identity_is_refused \
  'old = "    if let Some(policy) = identity_policy {"
assert s.count(old) == 1, "required identity check moved"
new = s.replace(old, "    if let Some(policy) = identity_policy.filter(|_| false) {")
required = "if identity_policy.is_some() && !required.contains(&Requirement::Identity) {"
assert s.count(required) == 1, "identity requirement moved"
new = new.replace(required, "if false {")'

mutate "release evidence: a failed build cannot authorize a release" src/evidence.rs \
  security_invariants release_handoff::forging_release_acceptance_from_a_failed_build_is_refused \
  'old = "Requirement::Success,"
assert s.count(old) == 2, "release execution policy moved"
new = s.replace(old, "")'

mutate "release evidence: recipient requires capsule completeness" src/evidence.rs \
  security_invariants forging_completeness_by_omitting_a_required_capsule_is_refused \
  'old = "Requirement::Capsule,"
assert s.count(old) == 1, "capsule completeness policy moved"
new = s.replace(old, "")'

mutate "release evidence: capsule manifest matches signed reference" src/evidence/proofs.rs \
  security_invariants forging_capsule_material_behind_a_signed_hash_is_refused \
  'old = "manifest.compute_hash()? == hash && manifest.capsule_hash.as_deref() == Some(hash),"
assert s.count(old) == 1, "capsule hash check moved"
new = s.replace(old, "true || (manifest.compute_hash()? == hash && manifest.capsule_hash.as_deref() == Some(hash)),")'

mutate "release evidence: recipient requires causal completeness" src/evidence.rs \
  security_invariants forging_completeness_by_omitting_required_causal_events_is_refused \
  'old = "Requirement::Linkage,"
assert s.count(old) == 1, "causal completeness policy moved"
new = s.replace(old, "")'

mutate "release evidence: packaged causal proofs are authenticated" src/evidence/proofs.rs \
  security_invariants substituting_self_consistent_causal_events_behind_a_signed_root_is_refused \
  'old = "result(\"chain-linkage\", causal)"
assert s.count(old) == 1, "causal proof verification moved"
new = s.replace(old, "result(\"chain-linkage\", Ok(None))")'

mutate "wrapped recompute: changed inputs" src/verify.rs \
  security_invariants wrapped_security::forging_wrapped_inputs_after_transfer_is_refused \
  'old = "divergence_detail(divergence, \"input\"))"
assert s.count(old) == 1
new = s.replace(old, old + ".or(Ok::<(), String>(()))")'

mutate "wrapped recompute: changed outputs" src/verify.rs \
  security_invariants wrapped_security::forging_wrapped_outputs_after_transfer_is_refused \
  'old = "divergence_detail(divergence, \"output\"))"
assert s.count(old) == 1
new = s.replace(old, old + ".or(Ok::<(), String>(()))")'

mutate "wrapped recompute: command identity" src/verify.rs \
  security_invariants wrapped_security::forging_wrapped_command_identity_is_refused \
  'old = "crate::wrap::pipeline_hash(&canonical) == receipt.pipeline_hash"
assert s.count(old) == 1
new = s.replace(old, "true")'

mutate "wrapped recompute: command hash" src/verify.rs \
  security_invariants wrapped_security::forging_wrapped_command_hash_is_refused \
  'old = "blake3::hash(canonical.as_bytes()).to_hex().as_str() == declaration.command_hash"
assert s.count(old) == 1
new = s.replace(old, "true")'

mutate "wrapped recompute: matching declarations" src/verify.rs \
  security_invariants wrapped_security::forging_wrapped_declarations_for_another_step_is_refused \
  'old = "declaration.name == step.name && declaration.needs.is_empty()"
assert s.count(old) == 1
new = s.replace(old, "true")'

mutate "wrapped recompute: no capsule claim" src/verify.rs \
  security_invariants wrapped_security::forging_a_capsule_claim_for_wrapped_execution_is_refused \
  'old = "step.capsule_hash.is_none()"
assert s.count(old) == 1
new = s.replace(old, "true")'

mutate "wrapped inputs: check after execution" src/wrap.rs \
  security_invariants wrapped_security::forging_wrapped_inputs_during_execution_is_refused \
  'old = "if inputs_after != input_hash {"
assert s.count(old) == 1
new = s.replace(old, "if false {")'

mutate "wrapped inputs: permission guard" src/wrap.rs \
  security_invariants wrapped_security::forging_a_wrapped_input_through_a_plain_transient_write_is_refused \
  'old = "crate::executor::InputGuard::hold(&options.workspace, &options.inputs)?"
assert s.count(old) == 1
new = s.replace(old, "crate::executor::InputGuard::hold(&options.workspace, &[])?")'

mutate "release evidence: reject unauthenticated causal metadata" src/evidence/proofs.rs \
  security_invariants forging_causal_claims_in_unsigned_metadata_is_refused \
  'old = "event.metadata.is_empty(),"
assert s.count(old) == 1
new = s.replace(old, "true || event.metadata.is_empty(),")'

mutate "release evidence: reject unauthenticated proof extensions" src/evidence/proofs.rs \
  security_invariants forging_proof_claims_in_unknown_extensions_is_refused \
  'old = "object.keys().all(|key| allowed.contains(&key.as_str())),"
assert s.count(old) == 1
new = s.replace(old, "true || object.keys().all(|key| allowed.contains(&key.as_str())),")'

mutate "interop projection: original signer remains independently trusted" src/interop.rs \
  security_invariants interop_projection::resigning_cannot_authorize_the_untrusted_original_receipt \
  'old = "let passed = original.passed();"
assert s.count(old) == 1
new = s.replace(old, "let passed = true;")'

mutate "interop projection: original signer identity cannot be relabelled" src/interop.rs \
  security_invariants interop_projection::a_resigned_projection_cannot_relabel_the_original_signer \
  'old = "evidence.original_signer == receipt.signer_public_key"
assert s.count(old) == 1
new = s.replace(old, "true")'

mutate "interop projection: subjects remain bound to original receipt" src/interop.rs \
  security_invariants interop_projection::a_valid_dsse_signature_cannot_substitute_projection_subjects \
  'old = "serde_json::to_value(statement)? == serde_json::to_value(expected)?"
assert s.count(old) == 1
new = s.replace(old, "{ let _ = expected; true }")'

mutate "interop projection: reject unchecked extra signatures" src/interop.rs \
  security_invariants interop_projection::a_projection_cannot_hide_an_unchecked_second_dsse_signature \
  'old = "if envelope.signatures.len() > 1 {"
assert s.count(old) == 1
new = s.replace(old, "if false && envelope.signatures.len() > 1 {")'

mutate "interop projection: export reads actual artifact bytes" src/interop.rs \
  security_invariants interop_projection::exporting_substituted_artifact_bytes_is_refused \
  'old = "blake3::hash(&bytes).to_hex().as_str() == artifact.digest"
assert s.count(old) == 2
new = s.replace(old, "{ let _ = &bytes; true }", 1)'

mutate "interop projection: import checks delivered artifact bytes" src/interop.rs \
  security_invariants interop_projection::importing_substituted_artifact_bytes_is_refused \
  'old = "blake3::hash(&bytes).to_hex().as_str() == artifact.digest"
assert s.count(old) == 2
index = s.rfind(old)
new = s[:index] + s[index:].replace(old, "{ let _ = &bytes; true }", 1)'

mutate "publication: receipt root remains bound to opening" src/publication/record.rs \
  publication_protocol opening_and_receipt_binding_are_independent_of_a_valid_log_proof \
  'old = "self.causal_root == receipt_root,"
assert s.count(old) == 1
new = s.replace(old, "true,")
old = "let entry = entry_for_root(receipt_root, &self.opening_nonce)?;"
assert new.count(old) == 1
new = new.replace(old, "let entry = entry_for_root(&self.causal_root, &self.opening_nonce)?;")'

mutate "publication: pinned checkpoint signature authenticates text" src/publication/note.rs \
  lib publication::note::tests::c2sp_published_note_vector_verifies_and_tampering_fails \
  'old = "self.key\n                    .verify_strict(body.as_bytes(), &signature)\n                    .context(\"invalid signature from configured log key\")?;"
assert s.count(old) == 1
new = s.replace(old, "if false { " + old + " }")'

mutate "publication: unknown checkpoint signer supplies no authority" src/publication/note.rs \
  publication_protocol no_log_key_is_learned_from_evidence_and_unknown_signatures_cannot_authorize \
  'old = "            authenticated,"
assert s.count(old) == 1
new = s.replace(old, "            true || authenticated,")'

mutate "publication: entry inclusion binds checkpoint root" src/publication/merkle.rs \
  publication_evidence altered_opening_checkpoint_index_and_extra_nodes_are_refused \
  'old = "calculated == *root,"
assert s.count(old) == 1
new = s.replace(old, "true || calculated == *root,")'

mutate "publication: inclusion consumes every node" src/publication/merkle.rs \
  publication_evidence altered_opening_checkpoint_index_and_extra_nodes_are_refused \
  'old = "remaining.next().is_none()"
assert s.count(old) == 2
new = s.replace(old, "true || remaining.next().is_none()", 1)'

mutate "publication: consistency binds both roots" src/publication/merkle.rs \
  publication_protocol rust_proofs_and_tile_reads_agree_with_go_across_tree_boundaries \
  'old = "calculated_old == *old_root && calculated_new == *new_root,"
assert s.count(old) == 1
new = s.replace(old, "true || (calculated_old == *old_root && calculated_new == *new_root),")'

mutate "publication: equal-size conflict is refused" src/publication/record.rs \
  publication_protocol consistency_needs_the_recipients_reference_and_distinguishes_missing_from_conflict \
  'old = "reference.tree_size != publication.tree_size || reference.root == publication.root,"
assert s.count(old) == 1
new = s.replace(old, "true || reference.tree_size != publication.tree_size || reference.root == publication.root,")'

mutate "publication: exchange covers the recipient observation" src/publication/record.rs \
  publication_protocol consistency_needs_the_recipients_reference_and_distinguishes_missing_from_conflict \
  'old = "(same_checkpoint(&first, &reference) && same_checkpoint(&second, &publication))"
assert s.count(old) == 1
new = s.replace(old, "true || (same_checkpoint(&first, &reference) && same_checkpoint(&second, &publication))")'

mutate "publication: missing comparison cannot pass policy" src/publication/record.rs \
  publication_evidence a_missing_reference_is_distinct_from_verified_consistency \
  'old = "let skipped = |detail: &str| check(\"log-consistency\", CheckStatus::Skipped, detail);"
assert s.count(old) == 1
new = s.replace(old, old.replace("CheckStatus::Skipped", "CheckStatus::Pass"))'

mutate "publication: required inclusion rejects unconfirmed delivery" src/verify.rs \
  publication_evidence missing_log_trust_or_missing_confirmation_cannot_satisfy_recipient_policy \
  'old = "            | Requirement::LogInclusion\n"
assert s.count(old) == 1
new = s.replace(old, "")
old = "            Requirement::Linkage => check_reason(verdict, \"chain-linkage\"),"
assert new.count(old) == 1
new = new.replace(old, "            Requirement::LogInclusion => None,\n" + old)'

mutate "reuse: exact argument vector" src/check.rs \
  security_invariants reuse::forging_reuse_with_another_command_is_refused \
  'old = "if *command != self.step.command {"
assert s.count(old) == 1
new = s.replace(old, "if false {")'

mutate "reuse: exact declarations" src/check.rs \
  security_invariants reuse::forging_reuse_by_declaring_fewer_inputs_is_refused \
  'old = "if declared.inputs != self.step.inputs || declared.outputs != self.step.outputs {"
assert s.count(old) == 1
new = s.replace(old, "if false {")'

mutate "reuse: current inputs" src/check.rs \
  security_invariants reuse::forging_reuse_after_changing_an_input_is_refused \
  'old = "match self.timed(|| workspace.check_inputs(recorded)) {"
assert s.count(old) == 1
new = s.replace(old, "match self.timed(|| workspace.check_inputs(recorded).or(Ok::<(), Divergence>(()))) {")'

mutate "reuse: current outputs" src/check.rs \
  security_invariants reuse::forging_reuse_by_replacing_the_artifact_is_refused \
  'old = "match self.timed(|| workspace.check_outputs(output_hash)) {"
assert s.count(old) == 1
new = s.replace(old, "match self.timed(|| workspace.check_outputs(output_hash).or(Ok::<(), Divergence>(()))) {")'

mutate "reuse: key allowed for the step" src/check.rs \
  security_invariants reuse::forging_reuse_with_the_key_of_another_step_is_refused \
  'old = "if !self.step.allowed_keys.contains(&key_id) {"
assert s.count(old) == 1
new = s.replace(old, "if false {")'

mutate "reuse: contradictory receipts" src/check.rs \
  security_invariants reuse::forging_reuse_among_contradictory_receipts_is_refused \
  'old = "if accepted.len() > 1 {"
assert s.count(old) == 1
new = s.replace(old, "if false {")'

mutate "reuse: policy and trust apart from evidence" src/check.rs \
  security_invariants reuse::forging_reuse_with_a_policy_delivered_as_evidence_is_refused \
  'old = "!resolve(path)?.starts_with(resolve(receipts)?)"
assert s.count(old) == 1
new = s.replace(old, "resolve(path)?.exists() && resolve(receipts)?.exists()")'

# Two places refuse a failed check, so both go: the named ones and the sweep.
mutate "reuse: signature verified" src/check.rs \
  security_invariants reuse::forging_reuse_with_an_altered_receipt_is_refused \
  'named = "if !check.is_some_and(|check| check.status == CheckStatus::Pass) {"
sweep = ".find(|check| check.status == CheckStatus::Fail)"
assert s.count(named) == 1 and s.count(sweep) == 1
new = s.replace(named, "if check.is_none() {").replace(sweep, ".find(|_| false)")'

# A revoked key also fails its signature check when nothing dates the receipt.
# The reason is what this protects: with a timestamp, it would be accepted.
mutate "reuse: currently revoked key" src/check.rs \
  security_invariants reuse::forging_reuse_with_a_revoked_key_is_refused \
  'old = "KeyTrust::Trusted => {}"
assert s.count(old) == 1
new = s.replace(old, "KeyTrust::Trusted | KeyTrust::Revoked(_) => {}")'

mutate "reuse: exact step name" src/check.rs \
  security_invariants reuse::forging_a_step_selection_with_a_near_miss_name_is_refused \
  'old = "step.name == name"
assert s.count(old) == 1
new = s.replace(old, "step.name.eq_ignore_ascii_case(name)")'

# attest diff: an explanation may not rest on what the receipt does not sign.
mutate "diff: input manifest bound to a receipt" src/diff.rs \
  security_invariants reuse::forging_the_file_detail_of_a_comparison_is_refused \
  'old = "Ok(hash) if *hash == found"
assert s.count(old) == 1
new = s.replace(old, "Ok(hash) if !hash.is_empty() || *hash == found")'

mutate "diff: trust shown" src/diff.rs \
  security_invariants reuse::forging_the_trust_shown_by_a_comparison_is_refused \
  'old = "if let Some((name, detail)) = crate::check::unmet_check(&verdict) {"
assert s.count(old) == 1
new = s.replace(old, "if let Some((name, detail)) = crate::check::unmet_check(&verdict).filter(|_| false) {")'

# attest evidence restore: nothing unverified, nothing active, nothing outside.
mutate "restore: accepted package only" src/evidence/restore.rs \
  security_invariants release_handoff::forging_restored_outputs_from_an_untrusted_signer_is_refused \
  'old = "if !verdict.passed() {"
assert s.count(old) == 1
new = s.replace(old, "if false {")'

mutate "restore: keys and hooks" src/evidence/restore.rs \
  security_invariants release_handoff::forging_trust_or_hooks_through_restored_outputs_is_refused \
  'old = "part.eq_ignore_ascii_case(name)"
assert s.count(old) == 1
new = s.replace(old, "part.eq_ignore_ascii_case(name) && false")'

mutate "restore: regular files only" src/evidence/restore.rs \
  security_invariants release_handoff::forging_a_link_out_of_the_restored_directory_is_refused \
  'old = "artifact.kind == \"file\","
assert s.count(old) == 1
new = s.replace(old, "!artifact.kind.is_empty(),")'

mutate "restore: new destination" src/evidence/restore.rs \
  security_invariants release_handoff::forging_a_restored_directory_prepared_in_advance_is_refused \
  'old = "Ok(_) => anyhow::bail!(\"{} already exists\", path.display()),"
assert s.count(old) == 1
new = s.replace(old, "Ok(_) => Ok(()),")'

# attest upgrade: every check between a release page and the installed file.
mutate "upgrade: manifest signature" src/upgrade.rs \
  security_invariants upgrade::forging_a_release_with_an_unsigned_manifest_is_refused \
  'old = """        .verify(&manifest, &bundle, &identity)
        .map_err(UpgradeError::Signature)?;"""
assert s.count(old) == 1
new = s.replace(old, """        .verify(&manifest, &bundle, &identity)
        .or(Ok::<(), UpgradeError>(()))?;""")'

mutate "upgrade: signer bound to the tag" src/upgrade.rs \
  security_invariants upgrade::forging_a_release_signed_for_another_tag_is_refused \
  'old = """release.yml@refs/tags/{}",
            self.tag
"""
assert s.count(old) == 1
new = s.replace(old, """release.yml@refs/tags/{}",
            "v1.0.1"
""")'

mutate "upgrade: signer bound to the commit" src/upgrade.rs \
  security_invariants upgrade::forging_a_release_by_moving_its_tag_is_refused \
  'old = """        &self.commit
"""
assert s.count(old) == 1
new = s.replace(old, """        "08ad5ce04b36bc60b31b9bc25e699fe6c4f00d72"
""")'

mutate "upgrade: commit is a commit" src/upgrade.rs \
  security_invariants upgrade::forging_a_release_commit_that_is_not_a_commit_is_refused \
  'old = """if commit.len() != 40 || !is_lower_hex(&commit) {"""
assert s.count(old) == 1
new = s.replace(old, """if false {""")'

mutate "upgrade: archive digest" src/upgrade.rs \
  security_invariants upgrade::forging_a_release_archive_is_refused \
  'old = """if hex::encode(actual) != expected {"""
assert s.count(old) == 1
new = s.replace(old, """if hex::encode(actual).len() != expected.len() {""")'

mutate "upgrade: unique manifest entry" src/upgrade.rs \
  security_invariants upgrade::forging_a_release_manifest_with_an_ambiguous_entry_is_refused \
  'old = """[digest] => Ok"""
assert s.count(old) == 1
new = s.replace(old, """[digest, ..] => Ok""")'

mutate "upgrade: single regular archive member" src/upgrade.rs \
  security_invariants upgrade::forging_a_release_archive_layout_is_refused \
  'old = """if !expected || binary.is_some() {"""
assert s.count(old) == 1
new = s.replace(old, """if !expected {""")'

mutate "upgrade: archive member type and name" src/upgrade.rs \
  security_invariants upgrade::forging_a_release_archive_layout_is_refused \
  'old = """if !expected || binary.is_some() {"""
assert s.count(old) == 1
new = s.replace(old, """if binary.is_some() {""")'

mutate "upgrade: reported version" src/upgrade.rs \
  security_invariants upgrade::forging_a_release_version_is_refused \
  'old = """if staged.version_output()? != format!("""
assert s.count(old) == 1
new = s.replace(old, """if staged.version_output()?.is_empty() && "" != format!(""")'

mutate "upgrade: explicit downgrade" src/upgrade.rs \
  security_invariants upgrade::forging_a_silent_downgrade_is_refused \
  'old = """*version < request.installed && !request.allow_downgrade"""
assert s.count(old) == 1
new = s.replace(old, """*version < request.installed && false""")'

mutate "upgrade: refusal in CI" src/upgrade.rs \
  security_invariants upgrade::forging_an_unpinned_upgrade_in_ci_is_refused \
  'old = """if request.automated {"""
assert s.count(old) == 1
new = s.replace(old, """if false {""")'

mutate "upgrade: Cargo ownership" src/upgrade/install.rs \
  security_invariants upgrade::forging_ownership_of_a_cargo_installation_is_refused \
  'old = """if directory.file_name() == Some("bin".as_ref()) {"""
assert s.count(old) == 1
new = s.replace(old, """if false {""")'

mutate "upgrade: Cosign identity" src/upgrade/cosign.rs \
  security_invariants upgrade::forging_a_release_from_another_workflow_is_refused \
  'old = """            .arg("--certificate-identity")
            .arg(identity.certificate_identity())
"""
assert s.count(old) == 1
new = s.replace(old, """            .args(["--certificate-identity-regexp", ".*"])
""")'

mutate "upgrade: Cosign issuer" src/upgrade/cosign.rs \
  security_invariants upgrade::forging_a_release_from_another_workflow_is_refused \
  'old = """            .args(["--certificate-oidc-issuer", ISSUER])
"""
assert s.count(old) == 1
new = s.replace(old, """            .args(["--certificate-oidc-issuer-regexp", ISSUER])
""")'

mutate "upgrade: Cosign commit" src/upgrade/cosign.rs \
  security_invariants upgrade::forging_a_release_from_another_workflow_is_refused \
  'old = """            .args(["--certificate-github-workflow-sha", identity.commit()])
"""
assert s.count(old) == 1
new = s.replace(old, """""")'

mutate "upgrade: Cosign verdict" src/upgrade/cosign.rs \
  security_invariants upgrade::forging_a_release_signature_cosign_rejects_is_refused \
  'old = """            .success()
"""
assert s.count(old) == 1
new = s.replace(old, """            .to_string().starts_with("exit")
""")'

mutate "upgrade: Cosign environment" src/upgrade/cosign.rs \
  security_invariants upgrade::forging_the_trust_root_through_the_environment_is_refused \
  'old = """            .env_clear()
"""
assert s.count(old) == 1
new = s.replace(old, """""")'

mutate "doctor: trust store readable" src/doctor.rs \
  security_invariants doctor::forging_readiness_from_an_unreadable_trust_store_is_refused \
  'old = """                "reuse.trust_store",
                None,
                Status::Blocking,"""
assert s.count(old) == 1
new = s.replace(old, """                "reuse.trust_store",
                None,
                Status::Warning,""")'

mutate "doctor: key trusted now" src/doctor.rs \
  security_invariants doctor::forging_readiness_from_a_revoked_key_is_refused \
  'old = """            KeyTrust::Trusted
"""
assert s.count(old) == 1
new = s.replace(old, """            KeyTrust::Trusted | KeyTrust::Revoked(_)
""")'

mutate "doctor: policy independent of receipts" src/doctor.rs \
  security_invariants doctor::forging_readiness_with_policy_among_the_receipts_is_refused \
  'old = """require_independent(what, path, &reuse.receipts).is_err()"""
assert s.count(old) == 1
new = s.replace(old, """require_independent(what, path, &reuse.receipts).is_err() && false""")'

mutate "doctor: trust policy readable before signing" src/doctor.rs \
  security_invariants doctor::forging_readiness_to_sign_with_a_broken_trust_policy_is_refused \
  'old = """if TrustPolicy::load(&store.trust_dir()).is_err() {"""
assert s.count(old) == 1
new = s.replace(old, """if false {""")'

# Deliberately not mutated: the archive's per-event id check is diagnostics,
# not an independent protection. Since the chain root covers each event's full
# content, a rewritten event already fails on the root; the id check exists so
# the failure names the event that moved instead of reporting a root mismatch
# with no indication of where. Removing it changes the message, not the
# verdict, so no invariant can be made to fail by removing it -- and claiming
# one did would be exactly the decoration this gate exists to catch.

echo
if [ "$CHECKED" -eq 0 ]; then
  echo "mutation-gate: no protection matched the requested filter." >&2
  exit 2
fi
if [ "$FAILURES" -eq 0 ]; then
  echo "mutation-gate: ${CHECKED} protections, every one caught by its invariant."
else
  echo "mutation-gate: ${FAILURES} of ${CHECKED} protections are NOT actually tested." >&2
fi
exit $((FAILURES > 0))
