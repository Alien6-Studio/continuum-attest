//! The installed executable on disk: who manages it, and how it is replaced.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use super::{Installation, Ownership, StagedExecutable, PACKAGE};

const VERSION_TIMEOUT: Duration = Duration::from_secs(30);

/// Directories whose content belongs to a package or version manager.
const MANAGED_PREFIXES: [&str; 8] = [
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/nix",
    "/gnu/store",
    "/snap",
];
const MANAGED_COMPONENTS: [&str; 11] = [
    "Cellar",
    "homebrew",
    "linuxbrew",
    ".linuxbrew",
    ".nix-profile",
    ".asdf",
    ".proto",
    "mise",
    "aqua",
    "conda",
    "node_modules",
];

/// Wait for `child`, killing it once `timeout` has passed.
pub(super) fn wait_bounded(child: &mut Child, timeout: Duration) -> Result<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            // Already gone is as good as killed.
            let _ = child.kill();
            let _ = child.wait();
            bail!("timed out after {} seconds", timeout.as_secs());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

pub struct ExecutableFile {
    path: PathBuf,
    default_cargo_root: Option<PathBuf>,
}

impl ExecutableFile {
    /// The executable this process was started from.
    pub fn current() -> Result<Self> {
        Self::at(&std::env::current_exe().context("cannot locate this executable")?)
    }

    /// An executable at a given path. Symbolic links are followed, so that the
    /// file is replaced and the links to it keep working.
    pub fn at(path: &Path) -> Result<Self> {
        let default_cargo_root = std::env::var_os("CARGO_HOME")
            .map(PathBuf::from)
            .or_else(|| Some(PathBuf::from(std::env::var_os("HOME")?).join(".cargo")))
            .and_then(|root| root.canonicalize().ok());
        Ok(Self {
            path: path
                .canonicalize()
                .context("cannot resolve the path of this executable")?,
            default_cargo_root,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn directory(&self) -> Result<&Path> {
        self.path
            .parent()
            .context("this executable has no parent directory")
    }
}

/// What Cargo recorded about `binary` in an installation root.
fn cargo_record(root: &Path, binary: &str) -> Result<Ownership> {
    let unreadable = || Ownership::Unclear("Cargo's installation record is unreadable".to_string());
    let bytes = match std::fs::read(root.join(".crates2.json")) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // The older record alone does not occur with a Cargo that can
            // build this crate.
            return Ok(if root.join(".crates.toml").exists() {
                unreadable()
            } else {
                Ownership::Standalone
            });
        }
        Err(_) => return Ok(unreadable()),
    };
    let Ok(record) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return Ok(unreadable());
    };
    let Some(installs) = record.get("installs").and_then(|value| value.as_object()) else {
        return Ok(unreadable());
    };
    let owner = installs.iter().find(|(_, install)| {
        install
            .get("bins")
            .and_then(|bins| bins.as_array())
            .is_some_and(|bins| bins.iter().any(|name| name.as_str() == Some(binary)))
    });
    Ok(match owner {
        Some((id, _)) if id.split(' ').next() == Some(PACKAGE) => Ownership::Cargo {
            root: Some(root.to_path_buf()),
        },
        Some(_) => Ownership::Unclear("Cargo installed it from another package".to_string()),
        None => Ownership::Unclear("it is in Cargo's directory but not in its record".to_string()),
    })
}

impl Installation for ExecutableFile {
    fn ownership(&self) -> Result<Ownership> {
        let unclear = |reason: &str| Ok(Ownership::Unclear(reason.to_string()));
        if self.path.file_name() != Some("attest".as_ref()) {
            return unclear("it is not named attest");
        }
        let directory = self.directory()?;
        if directory.file_name() == Some("bin".as_ref()) {
            if let Some(root) = directory.parent() {
                match cargo_record(root, "attest")? {
                    Ownership::Standalone => {}
                    Ownership::Cargo { root } => {
                        let root =
                            root.filter(|root| Some(root) != self.default_cargo_root.as_ref());
                        return Ok(Ownership::Cargo { root });
                    }
                    other => return Ok(other),
                }
            }
        }
        if MANAGED_PREFIXES
            .iter()
            .any(|prefix| self.path.starts_with(prefix))
            || self.path.components().any(|component| {
                MANAGED_COMPONENTS
                    .iter()
                    .any(|name| component.as_os_str() == *name)
            })
        {
            return unclear("it is in a directory used by a package manager");
        }
        // Cargo writes this next to what it builds.
        if directory.join(".cargo-lock").exists() || directory.join(".fingerprint").exists() {
            return unclear("it is a Cargo build output");
        }
        let metadata = self.path.metadata()?;
        if !metadata.is_file() {
            return unclear("it is not a regular file");
        }
        #[cfg(unix)]
        if std::os::unix::fs::MetadataExt::nlink(&metadata) > 1 {
            return unclear("another file shares its content through a hard link");
        }
        Ok(Ownership::Standalone)
    }

    fn stage(&self, binary: &[u8]) -> Result<Box<dyn StagedExecutable>> {
        let directory = self.directory()?;
        // The same directory is the same filesystem, without which the final
        // rename would not be atomic.
        let mut file = tempfile::Builder::new()
            .prefix(".attest-upgrade-")
            .tempfile_in(directory)
            .with_context(|| format!("cannot write in {}", directory.display()))?;
        file.write_all(binary)
            .context("cannot write the new executable")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let installed = self.path.metadata()?.permissions().mode();
            let mode = (installed & 0o777) | 0o500;
            file.as_file()
                .set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        file.as_file()
            .sync_all()
            .context("cannot write the new executable")?;
        Ok(Box::new(StagedFile {
            // Closes the file: Linux does not run one that is open for writing.
            staged: file.into_temp_path(),
            target: self.path.clone(),
        }))
    }
}

struct StagedFile {
    staged: tempfile::TempPath,
    target: PathBuf,
}

impl StagedExecutable for StagedFile {
    fn version_output(&self) -> Result<String> {
        let mut command = Command::new(&self.staged);
        command
            .arg("--version")
            .env_clear()
            .envs(std::env::var_os("PATH").map(|path| ("PATH", path)))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut attempts = 0;
        let mut child = loop {
            match command.spawn() {
                Ok(child) => break child,
                // Another thread that forked while the file was still open
                // holds it until its own exec.
                Err(error)
                    if error.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 50 =>
                {
                    attempts += 1;
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(error) => return Err(error).context("the new executable does not run"),
            }
        };
        let status =
            wait_bounded(&mut child, VERSION_TIMEOUT).context("the new executable does not run")?;
        if !status.success() {
            bail!("the new executable does not run");
        }
        let mut output = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            stdout.take(256).read_to_end(&mut output)?;
        }
        Ok(String::from_utf8_lossy(&output).into_owned())
    }

    fn install(self: Box<Self>) -> Result<()> {
        let target = self.target;
        self.staged
            .persist(&target)
            .map_err(|failure| failure.error)
            .with_context(|| format!("cannot replace {}", target.display()))?;
        // The replacement has happened; whether its directory entry already
        // survives a power cut does not change which file is complete.
        #[cfg(unix)]
        if let Some(directory) = target.parent() {
            let _ = std::fs::File::open(directory).and_then(|directory| directory.sync_all());
        }
        Ok(())
    }
}
