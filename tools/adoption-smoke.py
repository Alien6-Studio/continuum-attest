#!/usr/bin/env python3
"""Exercise the packaged CLI's 0.3 handoff, including rejection cases.

Run the entire script in a network namespace in release CI. The build has
no signing key: a throwaway key is created only after its command has exited.
The recipient receives its public trust anchor separately from the package.
The default mode checks local signing. Identity mode creates a fresh GitHub
OIDC proof online, then transfers it to a separate offline verification phase.
"""

import argparse
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ARTIFACT = "artifact.bin"
ARCHIVE = "release.attest.tar.zst"
PROJECTION = "projection.json"
PRIVATE_KEYS = ".attest/keys"
TRUST_STORE = ".attest/trust"
SUBSTITUTE = b"substituted artifact\n"


def workload_claims(provider, environment):
    """The identity the CI provider is expected to certify for this job."""
    if provider == "gitlab":
        repository = environment["CI_PROJECT_URL"]
        ref = ("refs/tags/" + environment["CI_COMMIT_TAG"] if environment.get("CI_COMMIT_TAG")
               else "refs/heads/" + environment["CI_COMMIT_BRANCH"])
        return {
            "issuer": environment["CI_SERVER_URL"],
            "repository": repository,
            "workflow": repository + "//" + environment.get("CI_CONFIG_PATH", ".gitlab-ci.yml") + "@" + ref,
            "revision": environment["CI_COMMIT_SHA"],
        }
    return {
        "issuer": "https://token.actions.githubusercontent.com",
        "repository": "https://github.com/" + environment["GITHUB_REPOSITORY"],
        "workflow": "https://github.com/" + environment["GITHUB_WORKFLOW_REF"],
        "revision": environment["GITHUB_SHA"],
    }


def has_check(verdict, name, status, detail=""):
    return any(check["name"] == name and check["status"] == status and detail in check.get("detail", "")
               for check in verdict["checks"])


class IdentitySmoke:
    """Both phases of the workload-identity handoff, sharing one state directory."""

    def __init__(self, binary, state, provider):
        self.binary = binary
        self.state = state
        self.provider = provider
        self.environment = os.environ.copy()
        self.environment.pop("ATTEST_KEYS_DIR", None)
        self.producer, self.recipient, self.delivery = (
            state / name for name in ("producer", "recipient", "delivery"))
        self.policy_path = self.recipient / "workflow-policy.json"
        self.projection = self.recipient / PROJECTION
        self.archive = self.delivery / ARCHIVE

    def run(self, arguments, cwd, expected=0):
        result = subprocess.run([str(self.binary), *arguments], cwd=cwd, env=self.environment,
                                capture_output=True, text=True)
        assert result.returncode == expected, result.stdout + result.stderr
        return result.stdout

    def keep(self, name, verdict):
        (self.recipient / name).write_text(json.dumps(verdict, indent=2) + "\n")

    def produce(self, source, trusted_root):
        claims = workload_claims(self.provider, self.environment)
        for directory in (self.state, self.recipient, self.delivery):
            directory.mkdir()
        self.check_out(source, claims)
        receipt = self.build()
        bundle = self.sign(receipt)
        self.run(["evidence", "pack", str(receipt), "--identity-bundle", str(bundle),
                  "--output", str(self.archive)], self.producer)
        shutil.copyfile(self.producer / ARTIFACT, self.delivery / ARTIFACT)
        # Supplied by the separate TUF bootstrap, never read from the bundle.
        shutil.copyfile(trusted_root, self.recipient / "trusted-root.json")
        self.policy_path.write_text(json.dumps({**claims, "trusted_root": "trusted-root.json"}))
        self.run(["export", "--receipt", str(receipt), "--format", "in-toto",
                  "--identity-bundle", str(bundle), "--identity-policy", str(self.policy_path),
                  "--output", str(self.projection)], self.producer)
        shutil.rmtree(self.producer)
        print(f"Fresh native receipt and {self.provider} OIDC identity prepared; producer removed")

    def check_out(self, source, claims):
        # Copy git objects instead of sharing the checkout or touching its trust store.
        producer = str(self.producer)
        subprocess.run(["git", "clone", "--no-hardlinks", "--no-checkout", str(source), producer], check=True)
        subprocess.run(["git", "-C", producer, "checkout", "--detach", claims["revision"]], check=True)
        subprocess.run(["git", "-C", producer, "remote", "set-url", "origin", claims["repository"]], check=True)

    def build(self):
        report = self.producer / "wrap.json"
        self.run(["run", "--wrap", "--name", self.provider + "-oidc-smoke", "--input", "Cargo.toml",
                  "--output", ARTIFACT, "--report", str(report), "--", "sh", "-c",
                  'test ! -d .attest/keys && cp Cargo.toml artifact.bin'], self.producer)
        receipt = Path(json.loads(report.read_text())["receipt"])
        if not receipt.is_absolute():
            receipt = self.producer / receipt
        assert not (self.producer / PRIVATE_KEYS).exists()
        return receipt

    def sign(self, receipt):
        key = self.run(["keys", "generate", "--name", "oidc-smoke"], self.producer).strip()
        public = self.recipient / "approved-release.pub"
        self.run(["keys", "export", key, "--output", str(public)], self.producer)
        self.run(["sign", str(receipt), "--key", key], self.producer)
        bundle = self.state / "identity.sigstore.json"
        arguments = ["identity", "sign", str(receipt), "--bundle", str(bundle)]
        if self.provider == "gitlab":
            arguments.extend(["--identity-token-env", "ATTEST_CI_ID_TOKEN"])
        self.run(arguments, self.producer)
        self.run(["keys", "import", str(public), "--name", "approved-release"], self.recipient)
        return bundle

    def evidence_verdict(self, expected=0):
        return json.loads(self.run([
            "evidence", "verify", str(self.archive), "--trust-store", TRUST_STORE,
            "--identity-policy", str(self.policy_path), "--artifact-root", str(self.delivery),
            "--format", "json"], self.recipient, expected))

    def verify(self):
        assert not self.producer.exists() and not (self.recipient / PRIVATE_KEYS).exists()
        self.environment["TUF_ROOT"] = str(self.state / "empty-offline-tuf")
        policy = json.loads(self.policy_path.read_text())
        claims = {key: policy[key] for key in ("issuer", "repository", "workflow", "revision")}
        accepted = self.accept_delivery(claims)
        imported = self.accept_projection(claims)
        self.keep("imported-projection.json", imported)
        self.keep("accepted.json", accepted)
        self.refuse_replaced_artifact()
        self.refuse_unauthorized_workflow(policy)
        assert self.evidence_verdict()["verdict"] == "pass"
        print(f"Fresh {self.provider} OIDC receipt verified offline; replaced artifact and unauthorized workflow rejected")

    def accept_delivery(self, claims):
        accepted = self.evidence_verdict()
        assert accepted["verdict"] == "pass", accepted
        assert all(has_check(accepted, name, "pass") for name in ("signature", "identity", "artifacts")), accepted
        identity = accepted["identity"]
        assert identity["verified"] == claims, accepted
        assert all(identity["required"][key] == value for key, value in claims.items()), accepted
        assert "identity" in accepted["policy"]["required"], accepted
        principals = identity["principals"]
        assert principals["evidence_producer"] == accepted["signed_by"], accepted
        assert principals["workflow"] == claims["workflow"] and principals["artifact_signer"] is None, accepted
        return accepted

    def accept_projection(self, claims):
        imported = json.loads(self.run([
            "import", str(self.projection), "--format", "in-toto",
            "--trust-store", TRUST_STORE, "--identity-policy", str(self.policy_path),
            "--artifact-root", str(self.delivery), "--require", "signature,identity,artifacts,success",
            "--report", "json"], self.recipient))
        assert imported["verdict"] == "pass", imported
        assert imported["identity"]["verified"] == claims, imported
        envelope = json.loads(self.projection.read_text())
        projection = json.loads(base64.b64decode(envelope["payload"], validate=True))
        assert projection["predicate"]["runDetails"]["builder"]["id"] == claims["workflow"], projection
        return imported

    def refuse_replaced_artifact(self):
        artifact = self.delivery / ARTIFACT
        original = artifact.read_bytes()
        artifact.write_bytes(SUBSTITUTE)
        replaced = self.evidence_verdict(expected=1)
        assert has_check(replaced, "artifacts", "fail"), replaced
        self.keep("replaced-artifact.json", replaced)
        artifact.write_bytes(original)

    def refuse_unauthorized_workflow(self, policy):
        approved = self.policy_path.read_text()
        workflow = policy["repository"] + "/unapproved-workflow.yml@refs/heads/unapproved"
        self.policy_path.write_text(json.dumps({**policy, "workflow": workflow}))
        refused = self.evidence_verdict(expected=1)
        assert refused["verdict"] == "fail", refused
        assert has_check(refused, "identity", "fail", "certificate identity"), refused
        assert has_check(refused, "signature", "pass"), refused
        assert refused["identity"]["verified"] is None, refused
        assert refused["identity"]["principals"]["workflow"] is None, refused
        self.keep("unauthorized-workflow.json", refused)
        self.policy_path.write_text(approved)


def smoke(binary):
    environment = os.environ.copy()
    environment.pop("ATTEST_KEYS_DIR", None)

    def command(workspace, arguments, expected=0):
        result = subprocess.run(
            [str(binary), *arguments], cwd=workspace, env=environment,
            capture_output=True, text=True,
        )
        if result.returncode != expected:
            raise RuntimeError(
                f"attest {arguments[0]} exited {result.returncode}, expected {expected}:\n"
                f"{result.stdout}{result.stderr}"
            )
        return result.stdout

    with tempfile.TemporaryDirectory(prefix="attest-adoption-") as temporary:
        root = Path(temporary)
        producer = root / "producer"
        recipient = root / "recipient"
        delivery = root / "delivery"
        for directory in (producer, recipient, delivery):
            directory.mkdir()
        original = b"a release built from declared input\n"
        (producer / "source.txt").write_bytes(original)
        report = producer / "wrap.json"
        command(producer, [
            "run", "--wrap", "--name", "release-smoke",
            "--input", "source.txt", "--output", ARTIFACT,
            "--report", str(report), "--", "sh", "-c",
            'test ! -d .attest/keys && test -z "${ATTEST_KEYS_DIR:-}" && cp source.txt artifact.bin',
        ])
        wrapped = json.loads(report.read_text())
        assert wrapped["build_exit_code"] == 0
        assert wrapped["evidence_status"] == "produced"
        receipt = Path(wrapped["receipt"])
        if not receipt.is_absolute():
            receipt = producer / receipt
        assert not (producer / PRIVATE_KEYS).exists(), "build unexpectedly created a signing key"

        # Production has finished. No private key existed while it ran.
        key_id = command(producer, ["keys", "generate", "--name", "release-smoke"]).strip()
        public_key = recipient / "approved-release.pub"
        command(producer, ["keys", "export", key_id, "--output", str(public_key)])
        command(producer, ["sign", str(receipt), "--key", key_id])
        archive = delivery / ARCHIVE
        command(producer, ["evidence", "pack", str(receipt), "--output", str(archive)])
        shutil.copyfile(producer / ARTIFACT, delivery / ARTIFACT)

        # This explicit import is the recipient's independent trust decision;
        # no key or policy from inside the evidence is automatically trusted.
        command(recipient, ["keys", "import", str(public_key), "--name", "approved-release"])
        assert not (recipient / PRIVATE_KEYS).exists(), "recipient received private keys"
        shutil.rmtree(producer)
        verify = [
            "evidence", "verify", str(archive), "--trust-store", TRUST_STORE,
            "--artifact-root", str(delivery), "--format", "json",
        ]
        accepted = json.loads(command(recipient, verify))
        assert accepted["verdict"] == "pass", accepted
        checks = {check["name"]: check["status"] for check in accepted["checks"]}
        assert checks["signature"] == checks["artifacts"] == "pass", checks

        (delivery / ARTIFACT).write_bytes(SUBSTITUTE)
        substituted = json.loads(command(recipient, verify, expected=1))
        assert substituted["verdict"] == "fail", substituted
        assert any(
            check["name"] == "artifacts" and check["status"] == "fail"
            for check in substituted["checks"]
        ), substituted
        (delivery / ARTIFACT).write_bytes(original)

        # Local evidence may not satisfy a recipient requiring CI identity.
        policy = recipient / "required-workflow.json"
        policy.write_text(json.dumps({
            "issuer": "https://token.actions.githubusercontent.com",
            "repository": "https://github.com/example/approved",
            "workflow": "https://github.com/example/approved/.github/workflows/release.yml@refs/heads/main",
            "revision": "1" * 40,
            "trusted_root": "independently-provisioned-root.json",
        }))
        missing = json.loads(command(
            recipient, [*verify, "--identity-policy", str(policy)], expected=1,
        ))
        assert any(
            check["name"] == "identity" and check["status"] == "fail"
            and "missing" in check["detail"]
            for check in missing["checks"]
        ), missing
        assert json.loads(command(recipient, verify))["verdict"] == "pass"
    print("0.3 adoption smoke passed: separate signer, offline handoff, artifact substitution and missing identity")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("attest", type=Path, help="Path to the packaged attest binary")
    parser.add_argument("--identity-phase", choices=("produce", "verify"))
    parser.add_argument("--provider", choices=("github", "gitlab"), default="github")
    parser.add_argument("--state", type=Path, help="Transfer directory shared by the two identity phases")
    parser.add_argument("--source", type=Path, default=Path.cwd(), help="Checkout to clone at the provider source commit")
    parser.add_argument("--trusted-root", type=Path, help="Independent TUF-authenticated Sigstore root")
    options = parser.parse_args()
    if options.identity_phase:
        if not options.state or (options.identity_phase == "produce" and not options.trusted_root):
            parser.error("identity mode requires --state; production also requires --trusted-root")
        identity = IdentitySmoke(options.attest.resolve(strict=True), options.state.resolve(), options.provider)
        if options.identity_phase == "produce":
            identity.produce(options.source.resolve(), options.trusted_root)
        else:
            identity.verify()
    else:
        smoke(options.attest.resolve(strict=True))
