//! Replace this executable with another published release, or refuse.
//!
//! The release page is untrusted: it may name versions, but only a signature
//! from the release workflow, for the exact tag and commit, can make its bytes
//! installable. Every check is mandatory and nothing in the public interface
//! turns one off.
//!
//! This module decides; it reaches GitHub, Cosign and the disk through the
//! ports below. The adapters live in the submodules.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::PathBuf;

use semver::Version;

pub mod cosign;
pub mod github;
pub mod install;

/// The only repository an upgrade can come from.
pub const REPOSITORY: &str = "Alien6-Studio/continuum-attest";
/// The only identity provider whose certificates are accepted.
pub const ISSUER: &str = "https://token.actions.githubusercontent.com";

const PACKAGE: &str = "continuum-attest";
const MANIFEST: &str = "SHA256SUMS";
const BUNDLE: &str = "SHA256SUMS.sigstore.json";
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;

/// A release as the source lists it.
#[derive(Debug, Clone)]
pub struct Release {
    pub tag: String,
    pub draft: bool,
    pub prerelease: bool,
}

/// Who must have signed the manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerIdentity {
    tag: String,
    commit: String,
}

impl SignerIdentity {
    /// The release workflow at exactly this tag.
    pub fn certificate_identity(&self) -> String {
        format!(
            "https://github.com/{REPOSITORY}/.github/workflows/release.yml@refs/tags/{}",
            self.tag
        )
    }

    /// The commit the workflow must have run on.
    pub fn commit(&self) -> &str {
        &self.commit
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }
}

/// Where published releases are listed and downloaded.
pub trait ReleaseSource {
    /// Published releases only. A tag without a release is not one.
    fn releases(&self) -> anyhow::Result<Vec<Release>>;
    /// The commit `tag` designates, through an annotated tag if there is one.
    fn commit(&self, tag: &str) -> anyhow::Result<String>;
    /// One asset of a release, refused beyond `limit` bytes.
    fn asset(&self, tag: &str, name: &str, limit: u64) -> anyhow::Result<Vec<u8>>;
}

/// What establishes that the release workflow signed a manifest.
pub trait SignatureVerifier {
    /// Whether verification is possible at all, asked before any download.
    fn ready(&self) -> anyhow::Result<()>;
    fn verify(
        &self,
        manifest: &[u8],
        bundle: &[u8],
        identity: &SignerIdentity,
    ) -> anyhow::Result<()>;
}

/// Who is responsible for the installed executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ownership {
    /// A file nobody else tracks.
    Standalone,
    /// Installed by Cargo; `root` is set when it is not Cargo's default.
    Cargo { root: Option<PathBuf> },
    /// Something else may track the file. The text says what was seen.
    Unclear(String),
}

/// The executable being upgraded.
pub trait Installation {
    fn ownership(&self) -> anyhow::Result<Ownership>;
    /// Write `binary` next to the installed executable without touching it.
    fn stage(&self, binary: &[u8]) -> anyhow::Result<Box<dyn StagedExecutable>>;
}

/// A new executable that is complete on disk but not installed. Dropping it
/// discards it.
pub trait StagedExecutable {
    /// What the executable prints for `--version`.
    fn version_output(&self) -> anyhow::Result<String>;
    /// Take the place of the installed executable, atomically.
    fn install(self: Box<Self>) -> anyhow::Result<()>;
}

#[derive(Debug, thiserror::Error)]
pub enum UpgradeError {
    #[error("refusing to upgrade in CI: pin the version or digest in the job's configuration instead (`attest upgrade --check` is allowed)")]
    Automated,
    #[error("{0} is older than the installed {1}; pass --allow-downgrade to install it anyway")]
    Downgrade(Version, Version),
    #[error("no stable release is published")]
    NoStableRelease,
    #[error("{0} is not a published stable release")]
    NotPublished(Version),
    #[error("no release archive exists for {0} on {1}")]
    UnsupportedPlatform(String, String),
    #[error("this executable belongs to Cargo and was left alone; run:\n  {0}")]
    CargoManaged(String),
    #[error("cannot tell who manages this executable ({reason}), so it was left alone; upgrade to {version} with the tool that installed it, or install it by hand from https://github.com/{REPOSITORY}/releases/tag/v{version}")]
    Unclear { reason: String, version: Version },
    #[error("the release source returned an invalid commit for {0}")]
    InvalidCommit(String),
    #[error("cannot establish who signed this release, so nothing was installed: {0:#}")]
    Signature(anyhow::Error),
    #[error("{MANIFEST} is malformed")]
    MalformedManifest,
    #[error("{MANIFEST} must list {name} exactly once, found {count}")]
    ManifestEntry { name: String, count: usize },
    #[error("{0} does not match its digest in the signed {MANIFEST}")]
    DigestMismatch(String),
    #[error("the release archive is unusable: {0}")]
    Archive(String),
    #[error("the downloaded executable does not report version {0}")]
    UnexpectedVersion(Version),
    #[error("{0:#}")]
    Adapter(#[from] anyhow::Error),
}

type Result<T> = std::result::Result<T, UpgradeError>;

/// The version to move to.
#[derive(Debug, Clone)]
pub enum Target {
    LatestStable,
    Exact(Version),
}

/// What was asked, and the facts about this process the decision needs.
#[derive(Debug, Clone)]
pub struct Request {
    pub installed: Version,
    pub target: Target,
    pub allow_downgrade: bool,
    /// Whether this runs in a CI job.
    pub automated: bool,
    /// `std::env::consts::OS` and `ARCH`.
    pub os: String,
    pub arch: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing to do, and nothing was touched.
    AlreadyCurrent,
    Installed(Version),
}

/// Parse a stable `MAJOR.MINOR.PATCH` version, and nothing else.
pub fn parse_stable(text: &str) -> std::result::Result<Version, String> {
    Version::parse(text)
        .ok()
        .filter(|version| version.pre.is_empty() && version.build.is_empty())
        .ok_or_else(|| "expected a stable version such as 1.2.3".to_string())
}

/// Whether the environment is a CI job's. `lookup` reads one variable.
pub fn is_automated(lookup: impl Fn(&str) -> Option<String>) -> bool {
    let declared = lookup("CI").is_some_and(|value| {
        !matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "" | "0" | "false"
        )
    });
    declared
        || [
            "GITHUB_ACTIONS",
            "GITLAB_CI",
            "JENKINS_URL",
            "TF_BUILD",
            "TEAMCITY_VERSION",
        ]
        .iter()
        .any(|name| lookup(name).is_some())
}

/// The published stable versions. A tag that is not exactly `v` and a stable
/// version is ignored, whatever the release page says about it.
fn stable_versions(source: &dyn ReleaseSource) -> Result<BTreeSet<Version>> {
    Ok(source
        .releases()?
        .into_iter()
        .filter(|release| !release.draft && !release.prerelease)
        .filter_map(|release| parse_stable(release.tag.strip_prefix('v')?).ok())
        .collect())
}

/// The latest published stable version.
pub fn latest_stable(source: &dyn ReleaseSource) -> Result<Version> {
    stable_versions(source)?
        .pop_last()
        .ok_or(UpgradeError::NoStableRelease)
}

/// Install the requested release over the running executable, or leave it
/// exactly as it was.
pub fn upgrade(
    request: &Request,
    source: &dyn ReleaseSource,
    verifier: &dyn SignatureVerifier,
    installation: &dyn Installation,
) -> Result<Outcome> {
    if request.automated {
        return Err(UpgradeError::Automated);
    }
    let Some(version) = select(request, source)? else {
        return Ok(Outcome::AlreadyCurrent);
    };
    match installation.ownership()? {
        Ownership::Standalone => {}
        Ownership::Cargo { root } => {
            return Err(UpgradeError::CargoManaged(cargo_command(&version, root)));
        }
        Ownership::Unclear(reason) => return Err(UpgradeError::Unclear { reason, version }),
    }
    let archive = archive_name(&version, &request.os, &request.arch)?;
    verifier.ready().map_err(UpgradeError::Signature)?;

    let binary = verified_binary(&version, &archive, source, verifier)?;
    let staged = installation.stage(&binary)?;
    // The signature covers a name and bytes, not that they belong together.
    if staged.version_output()? != format!("attest {version}\n") {
        return Err(UpgradeError::UnexpectedVersion(version));
    }
    staged.install()?;
    Ok(Outcome::Installed(version))
}

/// The version to install, or `None` when there is nothing to do.
fn select(request: &Request, source: &dyn ReleaseSource) -> Result<Option<Version>> {
    match &request.target {
        Target::LatestStable => {
            let latest = latest_stable(source)?;
            Ok((latest > request.installed).then_some(latest))
        }
        Target::Exact(version) => {
            if *version == request.installed {
                return Ok(None);
            }
            if *version < request.installed && !request.allow_downgrade {
                return Err(UpgradeError::Downgrade(
                    version.clone(),
                    request.installed.clone(),
                ));
            }
            if !stable_versions(source)?.contains(version) {
                return Err(UpgradeError::NotPublished(version.clone()));
            }
            Ok(Some(version.clone()))
        }
    }
}

fn cargo_command(version: &Version, root: Option<PathBuf>) -> String {
    let mut command = format!("cargo install {PACKAGE} --version {version} --locked");
    if let Some(root) = root {
        let root = root.to_string_lossy().replace('\'', r"'\''");
        command.push_str(&format!(" --root '{root}'"));
    }
    command
}

fn archive_name(version: &Version, os: &str, arch: &str) -> Result<String> {
    match (os, arch) {
        ("linux" | "macos", "x86_64" | "aarch64") => {
            Ok(format!("attest-v{version}-{os}-{arch}.tar.gz"))
        }
        _ => Err(UpgradeError::UnsupportedPlatform(
            arch.to_string(),
            os.to_string(),
        )),
    }
}

/// Download a release's executable, trusting nothing before its signature.
fn verified_binary(
    version: &Version,
    archive: &str,
    source: &dyn ReleaseSource,
    verifier: &dyn SignatureVerifier,
) -> Result<Vec<u8>> {
    let tag = format!("v{version}");
    let commit = source.commit(&tag)?;
    if commit.len() != 40 || !is_lower_hex(&commit) {
        return Err(UpgradeError::InvalidCommit(tag));
    }
    let identity = SignerIdentity { tag, commit };
    let tag = identity.tag();
    let manifest = source.asset(tag, MANIFEST, MAX_MANIFEST_BYTES)?;
    let bundle = source.asset(tag, BUNDLE, MAX_MANIFEST_BYTES)?;
    verifier
        .verify(&manifest, &bundle, &identity)
        .map_err(UpgradeError::Signature)?;

    let expected = manifest_digest(&manifest, archive)?;
    let bytes = source.asset(tag, archive, MAX_ARCHIVE_BYTES)?;
    let actual = ring::digest::digest(&ring::digest::SHA256, &bytes);
    if hex::encode(actual) != expected {
        return Err(UpgradeError::DigestMismatch(archive.to_string()));
    }
    extract(&bytes)
}

fn is_lower_hex(text: &str) -> bool {
    text.bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// The digest a manifest gives for `name`. Two entries for one name would let
/// the reader choose, so they are refused even when they agree.
fn manifest_digest(manifest: &[u8], name: &str) -> Result<String> {
    let text = std::str::from_utf8(manifest).map_err(|_| UpgradeError::MalformedManifest)?;
    let mut found = Vec::new();
    for line in text.lines() {
        let (digest, entry) = line
            .split_once("  ")
            .filter(|(digest, _)| digest.len() == 64 && is_lower_hex(digest))
            .ok_or(UpgradeError::MalformedManifest)?;
        if entry == name {
            found.push(digest);
        }
    }
    match found.as_slice() {
        [digest] => Ok((*digest).to_string()),
        _ => Err(UpgradeError::ManifestEntry {
            name: name.to_string(),
            count: found.len(),
        }),
    }
}

/// The single regular file `attest` of a release archive.
fn extract(archive: &[u8]) -> Result<Vec<u8>> {
    let corrupt = |_| UpgradeError::Archive("it is corrupt".to_string());
    // Decompressed whole before it is parsed: gzip checks its own integrity
    // only at the end of the stream.
    let mut tar = Vec::new();
    flate2::read::GzDecoder::new(archive)
        .take(MAX_ARCHIVE_BYTES + 1)
        .read_to_end(&mut tar)
        .map_err(corrupt)?;
    if tar.len() as u64 > MAX_ARCHIVE_BYTES {
        return Err(UpgradeError::Archive("it is too large".to_string()));
    }

    let mut binary = None;
    for entry in tar::Archive::new(tar.as_slice())
        .entries()
        .map_err(corrupt)?
    {
        let mut entry = entry.map_err(corrupt)?;
        let expected = entry.header().entry_type() == tar::EntryType::Regular
            && entry.path_bytes().as_ref() == b"attest";
        if !expected || binary.is_some() {
            return Err(UpgradeError::Archive(
                "it must hold one regular file named attest and nothing else".to_string(),
            ));
        }
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes).map_err(corrupt)?;
        if bytes.is_empty() || bytes.len() as u64 != entry.size() {
            return Err(UpgradeError::Archive("it is corrupt".to_string()));
        }
        binary = Some(bytes);
    }
    binary.ok_or_else(|| UpgradeError::Archive("it is empty".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Listing(Vec<Release>);

    impl ReleaseSource for Listing {
        fn releases(&self) -> anyhow::Result<Vec<Release>> {
            Ok(self.0.clone())
        }
        fn commit(&self, _: &str) -> anyhow::Result<String> {
            anyhow::bail!("a listing must not resolve a commit")
        }
        fn asset(&self, _: &str, _: &str, _: u64) -> anyhow::Result<Vec<u8>> {
            anyhow::bail!("a listing must not download")
        }
    }

    fn published(tag: &str) -> Release {
        Release {
            tag: tag.to_string(),
            draft: false,
            prerelease: false,
        }
    }

    #[test]
    fn latest_is_numeric_and_ignores_everything_unstable() {
        let mut draft = published("v3.0.0");
        draft.draft = true;
        let mut prerelease = published("v2.0.0");
        prerelease.prerelease = true;
        let source = Listing(vec![
            published("v1.0.2"),
            published("v1.0.10"),
            published("v1.0.9"),
            draft,
            prerelease,
            // Mislabelled as stable on the release page.
            published("v2.0.0-rc.1"),
            published("4.0.0"),
            published("v5.0"),
            published("v06.0.0"),
            published("nightly"),
        ]);
        assert_eq!(latest_stable(&source).unwrap().to_string(), "1.0.10");
        assert!(matches!(
            latest_stable(&Listing(vec![published("v2.0.0-rc.1")])),
            Err(UpgradeError::NoStableRelease)
        ));
    }

    #[test]
    fn a_prerelease_build_is_older_than_its_release() {
        let source = Listing(vec![published("v1.1.0")]);
        let request = |installed: &str| Request {
            installed: Version::parse(installed).unwrap(),
            target: Target::LatestStable,
            allow_downgrade: false,
            automated: false,
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
        };
        let selected = |installed| select(&request(installed), &source).unwrap();
        assert_eq!(selected("1.1.0-rc.1"), Some(Version::new(1, 1, 0)));
        assert_eq!(selected("1.1.0"), None);
        assert_eq!(selected("1.2.0"), None);
    }

    #[test]
    fn archives_exist_for_four_platforms() {
        let version = Version::new(1, 0, 10);
        for os in ["linux", "macos"] {
            for arch in ["x86_64", "aarch64"] {
                assert_eq!(
                    archive_name(&version, os, arch).unwrap(),
                    format!("attest-v1.0.10-{os}-{arch}.tar.gz")
                );
            }
        }
        assert!(archive_name(&version, "windows", "x86_64").is_err());
        assert!(archive_name(&version, "linux", "riscv64").is_err());
    }

    #[test]
    fn ci_is_recognised_from_its_variables() {
        let with = |name: &'static str, value: &'static str| {
            is_automated(move |asked| (asked == name).then(|| value.to_string()))
        };
        assert!(with("CI", "true"));
        assert!(with("CI", "True"));
        assert!(with("CI", "woodpecker"));
        assert!(with("GITHUB_ACTIONS", "true"));
        assert!(with("GITLAB_CI", "true"));
        assert!(with("TF_BUILD", "True"));
        assert!(!with("CI", "false"));
        assert!(!with("CI", ""));
        assert!(!with("HOME", "/home/ci"));
    }

    #[test]
    fn the_cargo_command_is_pinned_and_quotes_its_root() {
        let version = Version::new(1, 1, 0);
        assert_eq!(
            cargo_command(&version, None),
            "cargo install continuum-attest --version 1.1.0 --locked"
        );
        assert_eq!(
            cargo_command(&version, Some(PathBuf::from("/opt/it's here"))),
            r"cargo install continuum-attest --version 1.1.0 --locked --root '/opt/it'\''s here'"
        );
    }

    #[test]
    fn a_malformed_manifest_is_refused_whole() {
        let digest = "a".repeat(64);
        let good = format!("{digest}  one\n{digest}  two\n");
        assert_eq!(manifest_digest(good.as_bytes(), "two").unwrap(), digest);
        for bad in [
            format!("{good}garbage\n"),
            format!("{good}{}  three\n", "A".repeat(64)),
            format!("{good}{}  three\n", "a".repeat(63)),
        ] {
            assert!(matches!(
                manifest_digest(bad.as_bytes(), "two"),
                Err(UpgradeError::MalformedManifest)
            ));
        }
        assert!(manifest_digest(&[0xff], "two").is_err());
    }
}
