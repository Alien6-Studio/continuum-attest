//! Write the outputs of a verified package to a new directory.
//!
//! The package is read once: the bytes verification accepted are the bytes
//! written. They are staged beside the destination, which appears in one
//! rename or not at all.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use serde::Serialize;

use crate::storage::Receipt;
use crate::verify::{Policy, ReceiptVerdict};

/// Names whose content changes how ATTEST or Git behaves in the directory
/// holding them: a signed output is data, never a key or a hook.
const RESERVED: [&str; 2] = [".attest", ".git"];

#[derive(Debug, Serialize)]
pub struct Restoration {
    #[serde(flatten)]
    pub verdict: ReceiptVerdict,
    /// Absent when the package was not accepted: nothing was written.
    pub restored: Option<RestoredFiles>,
}

#[derive(Debug, Serialize)]
pub struct RestoredFiles {
    pub destination: String,
    pub files: Vec<RestoredFile>,
}

#[derive(Debug, Serialize)]
pub struct RestoredFile {
    pub path: String,
    /// BLAKE3, as in the receipt.
    pub digest: String,
    pub size: u64,
}

/// Verify `archive` as `verify_with_policy_and_log` does, then create
/// `destination` with the outputs its receipt declares.
///
/// A package that is not accepted is a verdict, with nothing restored. An
/// error means the restoration could not be attempted or completed; the
/// destination does not exist then either.
pub fn restore(
    archive: &Path,
    destination: &Path,
    trust_store: &Path,
    identity_policy: Option<&crate::identity::IdentityPolicy>,
    policy: &Policy,
    log_material: &crate::publication::record::VerificationMaterial<'_>,
) -> Result<Restoration> {
    let destination = Destination::new(destination)?;
    let entries = crate::archive::read_archive(archive)?;
    let files = super::contents(&entries);
    let verdict = super::assess(
        &files,
        &archive.display().to_string(),
        trust_store,
        identity_policy,
        None,
        policy,
        log_material,
    )?;
    if !verdict.passed() {
        return Ok(Restoration {
            verdict,
            restored: None,
        });
    }
    let receipt_bytes = files.get("receipt.yaml").context("missing receipt.yaml")?;
    let outputs = outputs(&serde_yaml::from_slice(receipt_bytes)?, &files)?;
    destination.publish(&outputs)?;
    let files = outputs
        .iter()
        .map(|(path, bytes)| RestoredFile {
            path: path.to_string(),
            digest: blake3::hash(bytes).to_hex().to_string(),
            size: bytes.len() as u64,
        })
        .collect();
    Ok(Restoration {
        verdict,
        restored: Some(RestoredFiles {
            destination: destination.path().display().to_string(),
            files,
        }),
    })
}

/// The declared outputs, each once: several steps may declare the same file,
/// and verification has held every declaration to the same bytes.
fn outputs<'a>(
    receipt: &Receipt,
    files: &BTreeMap<&'a str, &'a [u8]>,
) -> Result<BTreeMap<&'a str, &'a [u8]>> {
    let mut outputs = BTreeMap::new();
    for artifact in super::artifacts(receipt)? {
        super::safe_path(&artifact.path)?;
        ensure!(
            artifact.kind == "file",
            "cannot restore {}: only regular files are supported, not a {}",
            artifact.path,
            artifact.kind
        );
        ensure!(
            !artifact
                .path
                .split('/')
                .any(|part| RESERVED.iter().any(|name| part.eq_ignore_ascii_case(name))),
            "cannot restore {}: {} are never restored",
            artifact.path,
            RESERVED.join(" and ")
        );
        let (path, bytes) = files
            .get_key_value(format!("artifacts/{}", artifact.path).as_str())
            .with_context(|| format!("missing artifact {}", artifact.path))?;
        outputs.insert(&path["artifacts/".len()..], *bytes);
    }
    Ok(outputs)
}

/// A directory to create, in a parent that already exists.
struct Destination {
    parent: PathBuf,
    name: std::ffi::OsString,
}

impl Destination {
    fn new(path: &Path) -> Result<Self> {
        let name = path
            .file_name()
            .with_context(|| format!("{} does not name a new directory", path.display()))?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        ensure!(
            parent.is_dir(),
            "the parent of {} is not an existing directory",
            path.display()
        );
        let destination = Self {
            parent: parent.to_path_buf(),
            name: name.to_os_string(),
        };
        destination.require_absent()?;
        Ok(destination)
    }

    fn path(&self) -> PathBuf {
        self.parent.join(&self.name)
    }

    /// Without following a final link: a dangling one is occupied too.
    fn require_absent(&self) -> Result<()> {
        let path = self.path();
        match std::fs::symlink_metadata(&path) {
            Ok(_) => anyhow::bail!("{} already exists", path.display()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| format!("cannot inspect {}", path.display())),
        }
    }

    fn publish(&self, outputs: &BTreeMap<&str, &[u8]>) -> Result<()> {
        let staging = tempfile::Builder::new()
            .prefix(".attest-restore-")
            .tempdir_in(&self.parent)
            .with_context(|| format!("cannot stage in {}", self.parent.display()))?;
        // The staging directory is private; what it publishes has ordinary
        // permissions, so the tree is built one level down.
        let tree = staging.path().join("outputs");
        std::fs::create_dir(&tree).context("cannot stage the outputs")?;
        write_tree(&tree, outputs)?;
        self.require_absent()?;
        // Should something appear in between, a rename replaces at most an
        // empty directory: it fails on a file, a link or a populated one.
        std::fs::rename(&tree, self.path())
            .with_context(|| format!("cannot create {}", self.path().display()))
    }
}

/// Every name is created, never reused: two paths that this filesystem
/// takes for one (case, normalization) are a collision, not an overwrite.
fn write_tree(root: &Path, outputs: &BTreeMap<&str, &[u8]>) -> Result<()> {
    let mut created = BTreeSet::new();
    for (path, bytes) in outputs {
        for (end, _) in path.match_indices('/') {
            let directory = &path[..end];
            if created.insert(directory) {
                std::fs::create_dir(root.join(directory))
                    .with_context(|| format!("cannot restore {path}: {directory} conflicts"))?;
            }
        }
        let mut file = std::fs::File::create_new(root.join(path))
            .with_context(|| format!("cannot restore {path}"))?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .with_context(|| format!("cannot restore {path}"))?;
    }
    Ok(())
}
