//! A release page held in memory and an installed executable in a temporary
//! directory. Only the ports are replaced: what decides, and what writes to
//! the disk, is the production code.

use attest::upgrade::install::ExecutableFile;
use attest::upgrade::{
    Outcome, Release, ReleaseSource, Request, SignatureVerifier, SignerIdentity, Target,
    UpgradeError,
};
use semver::Version;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub const ARCHIVE: &str = "attest-v1.1.0-linux-x86_64.tar.gz";
pub const ORIGINAL: &str = "#!/bin/sh\necho 'attest 1.0.2'\n";

/// An executable that prints what a given version prints.
pub fn program(version: &str) -> Vec<u8> {
    format!("#!/bin/sh\necho 'attest {version}'\n").into_bytes()
}

/// A `.tar.gz` holding these members in this order.
pub fn archive(members: &[(&str, tar::EntryType, &[u8])]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    for (name, kind, bytes) in members {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(*kind);
        header.set_mode(0o755);
        header.set_size(bytes.len() as u64);
        if *kind == tar::EntryType::Symlink {
            header.set_link_name("/bin/sh").unwrap();
        }
        tar.append_data(&mut header, name, *bytes).unwrap();
    }
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(&tar.into_inner().unwrap()).unwrap();
    gzip.finish().unwrap()
}

pub fn sha256(bytes: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, bytes))
}

pub struct Page {
    pub releases: Vec<Release>,
    pub commit: String,
    pub assets: BTreeMap<String, Vec<u8>>,
    /// Every asset asked for, in order.
    pub fetched: RefCell<Vec<String>>,
}

impl ReleaseSource for Page {
    fn releases(&self) -> anyhow::Result<Vec<Release>> {
        Ok(self.releases.clone())
    }
    fn commit(&self, _tag: &str) -> anyhow::Result<String> {
        Ok(self.commit.clone())
    }
    fn asset(&self, _tag: &str, name: &str, _limit: u64) -> anyhow::Result<Vec<u8>> {
        self.fetched.borrow_mut().push(name.to_string());
        self.assets
            .get(name)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no asset {name}"))
    }
}

/// Accepts what the release workflow signed: one manifest, one tag, one commit.
pub struct Signed {
    pub manifest: Vec<u8>,
    pub identity: String,
    pub commit: String,
    pub available: bool,
}

impl SignatureVerifier for Signed {
    fn ready(&self) -> anyhow::Result<()> {
        anyhow::ensure!(self.available, "no Cosign");
        Ok(())
    }
    fn verify(&self, manifest: &[u8], _: &[u8], identity: &SignerIdentity) -> anyhow::Result<()> {
        anyhow::ensure!(manifest == self.manifest, "not the signed bytes");
        anyhow::ensure!(identity.certificate_identity() == self.identity, "identity");
        anyhow::ensure!(identity.commit() == self.commit, "commit");
        Ok(())
    }
}

/// attest 1.0.2 installed by hand, and a genuine release 1.1.0.
pub struct Scene {
    root: tempfile::TempDir,
    pub page: Page,
    pub signed: Signed,
    pub request: Request,
}

impl Scene {
    pub fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("tools")).unwrap();
        let installed = root.path().join("tools/attest");
        std::fs::write(&installed, ORIGINAL).unwrap();
        std::fs::set_permissions(&installed, std::fs::Permissions::from_mode(0o750)).unwrap();

        let commit = "08ad5ce04b36bc60b31b9bc25e699fe6c4f00d72".to_string();
        let mut scene = Scene {
            root,
            page: Page {
                releases: ["v1.0.2", "v1.1.0", "v1.0.1"]
                    .map(|tag| Release {
                        tag: tag.to_string(),
                        draft: false,
                        prerelease: false,
                    })
                    .to_vec(),
                commit: commit.clone(),
                assets: BTreeMap::new(),
                fetched: RefCell::default(),
            },
            signed: Signed {
                manifest: Vec::new(),
                identity: "https://github.com/Alien6-Studio/continuum-attest/.github/workflows/release.yml@refs/tags/v1.1.0".to_string(),
                commit,
                available: true,
            },
            request: Request {
                installed: Version::new(1, 0, 2),
                target: Target::LatestStable,
                allow_downgrade: false,
                automated: false,
                os: "linux".to_string(),
                arch: "x86_64".to_string(),
            },
        };
        scene.release(archive(&[(
            "attest",
            tar::EntryType::Regular,
            &program("1.1.0"),
        )]));
        scene
    }

    /// Publish and sign these archive bytes as the release's.
    pub fn release(&mut self, archive: Vec<u8>) {
        let manifest = format!(
            "{}  attest-sbom.json\n{}  {ARCHIVE}\n",
            sha256(b"sbom"),
            sha256(&archive)
        );
        self.page.assets.insert(ARCHIVE.to_string(), archive);
        self.sign(manifest);
    }

    /// Publish this manifest with a genuine signature.
    pub fn sign(&mut self, manifest: String) {
        self.signed.manifest = manifest.clone().into_bytes();
        self.page
            .assets
            .insert("SHA256SUMS".to_string(), manifest.into_bytes());
        self.page
            .assets
            .insert("SHA256SUMS.sigstore.json".to_string(), b"{}".to_vec());
    }

    pub fn directory(&self) -> PathBuf {
        self.root.path().join("tools")
    }

    pub fn installed(&self) -> PathBuf {
        self.directory().join("attest")
    }

    pub fn upgrade(&self) -> Result<Outcome, UpgradeError> {
        self.upgrade_at(&self.installed())
    }

    pub fn upgrade_at(&self, path: &Path) -> Result<Outcome, UpgradeError> {
        attest::upgrade::upgrade(
            &self.request,
            &self.page,
            &self.signed,
            &ExecutableFile::at(path).unwrap(),
        )
    }

    /// The upgrade is refused, and the installation is what it was.
    pub fn refused(&self) -> UpgradeError {
        let error = self.upgrade().expect_err("the upgrade must be refused");
        self.assert_untouched();
        error
    }

    pub fn assert_untouched(&self) {
        assert_eq!(
            std::fs::read_to_string(self.installed()).unwrap(),
            ORIGINAL,
            "the installed executable was modified"
        );
        assert_eq!(self.files(), ["attest"], "something was left behind");
    }

    pub fn files(&self) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(self.directory())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}
