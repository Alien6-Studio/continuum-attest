//! Signature verification by the Cosign found on `PATH`.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};

use super::install::wait_bounded;
use super::{SignatureVerifier, SignerIdentity, ISSUER};

const TIMEOUT: Duration = Duration::from_secs(120);

/// What Cosign may inherit. Its own variables (`COSIGN_*`, `SIGSTORE_*`,
/// `TUF_*`) can replace the trust root or relax a check, so none gets through.
const INHERITED: [&str; 13] = [
    "PATH",
    "HOME",
    "TMPDIR",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
];

pub struct Cosign {
    binary: Option<PathBuf>,
}

impl Cosign {
    pub fn on_path() -> Self {
        Self {
            binary: which::which("cosign").ok(),
        }
    }

    /// A given Cosign executable. The command line offers no way to set it.
    pub fn at(binary: &Path) -> Self {
        Self {
            binary: Some(binary.to_path_buf()),
        }
    }

    fn binary(&self) -> Result<&Path> {
        self.binary.as_deref().context(
            "Cosign 3 or newer must be on PATH to verify a release; see https://docs.sigstore.dev/cosign/system_config/installation/",
        )
    }
}

impl SignatureVerifier for Cosign {
    fn ready(&self) -> Result<()> {
        crate::identity::check_cosign_version(self.binary()?)
            .map_err(|_| anyhow!("verifying a release requires Cosign 3 or newer"))
    }

    fn verify(&self, manifest: &[u8], bundle: &[u8], identity: &SignerIdentity) -> Result<()> {
        let directory = tempfile::tempdir().context("cannot create a temporary directory")?;
        let manifest_path = directory.path().join("SHA256SUMS");
        let bundle_path = directory.path().join("SHA256SUMS.sigstore.json");
        std::fs::write(&manifest_path, manifest)?;
        std::fs::write(&bundle_path, bundle)?;

        let mut command = Command::new(self.binary()?);
        command
            .arg("verify-blob")
            .arg("--bundle")
            .arg(&bundle_path)
            .arg("--certificate-identity")
            .arg(identity.certificate_identity())
            .args(["--certificate-oidc-issuer", ISSUER])
            .args(["--certificate-github-workflow-sha", identity.commit()])
            .arg(&manifest_path)
            .env_clear()
            .envs(
                INHERITED
                    .iter()
                    .filter_map(|name| Some((name, std::env::var_os(name)?))),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = command.spawn().context("cannot run Cosign")?;
        if !wait_bounded(&mut child, TIMEOUT)
            .context("Cosign did not finish")?
            .success()
        {
            bail!(
                "Cosign did not confirm that the release workflow signed SHA256SUMS for {} at commit {}",
                identity.tag(),
                identity.commit()
            );
        }
        Ok(())
    }
}
