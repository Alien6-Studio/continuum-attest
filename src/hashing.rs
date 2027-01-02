//! Manifest-based input/output hashing (`attest-manifest/v1`).
//!
//! Both input and output hashes are `blake3(manifest_bytes)` where the
//! manifest is a canonical text document:
//!
//! ```text
//! attest-manifest/v1\n
//! run:<blake3-hex-of-step.run-utf8-bytes>\n          (input manifests only)
//! f:<blake3-hex-of-file-content> <normalized-relative-path>\n
//! l:<blake3-hex-of-symlink-target-string> <normalized-relative-path>\n
//! ```
//!
//! Entries are sorted by byte-wise lexicographic order of the normalized
//! path. Symlinks are never followed; a symlink escaping the workspace root
//! is an error. A declared path that does not exist is a hard error, never a
//! silent skip. Directories contribute no line themselves (empty directories
//! are invisible to the manifest).

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use thiserror::Error;

/// Manifest format header, first line of every manifest.
pub const MANIFEST_HEADER: &str = "attest-manifest/v1";

#[derive(Debug, Error)]
pub enum HashingError {
    #[error("step '{step}': declared input not found: {path}")]
    MissingInput { step: String, path: PathBuf },

    #[error("step '{step}': declared output not found: {path}")]
    MissingOutput { step: String, path: PathBuf },

    #[error("symlink '{path}' escapes the workspace root (target: {target})")]
    SymlinkEscape { path: PathBuf, target: String },

    #[error(
        "symlink '{path}' points to '{target}', which is not under any declared path of this step; \
         the bytes it leads to would not be attested. Declare the target or remove the link"
    )]
    SymlinkUndeclared { path: PathBuf, target: String },

    #[error("path '{path}' cannot be represented in a manifest: {reason}")]
    InvalidPath { path: PathBuf, reason: String },

    #[error("I/O error on '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Which kind of declared path set is being hashed. Controls the `run:` line
/// and which missing-path error is produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ManifestKind {
    Input,
    Output,
}

/// Feed one labelled field into a hasher, unambiguously.
///
/// Concatenating `key=value` pairs, or joining anything with a separator,
/// makes the hash a function of the concatenation rather than of the fields.
/// A value containing the separator then forges a field: `ZZ_A` holding
/// `one\nZZ_B=two` produced the same bytes as two separate variables, so two
/// different environments shared a cache key and one run was served the
/// other's result. The same shape had already been found in the manifest
/// encoding and in causal event identity; this exists so the next place that
/// needs to hash structured data does not have to rediscover it.
///
/// The length prefix is what makes the encoding injective: no value can
/// masquerade as the end of its own field.
pub fn hash_field(hasher: &mut blake3::Hasher, label: &str, value: &[u8]) {
    // Every length precedes what it measures. That ordering is the whole
    // property: a reader takes the digits, then exactly that many bytes, and
    // nothing inside those bytes can be mistaken for a boundary.
    //
    // The first version of this function wrote the label before its own
    // length, and the label could then absorb the markers: label "a" with
    // value "z:7:0:" encoded identically to label "a:1:6:z" with an empty
    // value. Nothing in the product could reach it, since every call site
    // passes a constant label -- which is precisely why it survived review
    // and needed a test.
    hasher.update(label.len().to_string().as_bytes());
    hasher.update(b":");
    hasher.update(label.as_bytes());
    hasher.update(b":");
    hasher.update(value.len().to_string().as_bytes());
    hasher.update(b":");
    hasher.update(value);
    hasher.update(b"\n");
}

/// Content digests of the regular files one evaluation has already read.
///
/// Steps often declare the same inputs; within one evaluation each file is
/// read once and every step sees the same bytes. Only content digests are
/// shared: which entries a step covers, and whether a link is allowed, depend
/// on that step's own declarations and are decided again each time. Never
/// persisted, so a later run reads the workspace again.
#[derive(Debug, Default)]
pub struct FileDigests {
    known: HashMap<PathBuf, String>,
}

impl FileDigests {
    /// How many distinct files were read.
    pub fn files_read(&self) -> usize {
        self.known.len()
    }

    fn digest(&mut self, path: &Path) -> Result<String, HashingError> {
        if let Some(digest) = self.known.get(path) {
            return Ok(digest.clone());
        }
        let digest = hash_file_streaming(path)?;
        self.known.insert(path.to_path_buf(), digest.clone());
        Ok(digest)
    }
}

/// Hash the declared inputs of a step. The `run` command participates in the
/// hash via a dedicated `run:` line (domain-separated from file contents).
pub fn hash_inputs(
    workspace: &Path,
    step: &str,
    run: &str,
    inputs: &[PathBuf],
) -> Result<String, HashingError> {
    hash_inputs_sharing(workspace, step, run, inputs, &mut FileDigests::default())
}

/// [`hash_inputs`], reading no file that `digests` already knows.
pub fn hash_inputs_sharing(
    workspace: &Path,
    step: &str,
    run: &str,
    inputs: &[PathBuf],
    digests: &mut FileDigests,
) -> Result<String, HashingError> {
    let entries = collect_entries(workspace, step, inputs, ManifestKind::Input, digests)?;
    let manifest = render_manifest(Some(run), &entries);
    Ok(blake3::hash(manifest.as_bytes()).to_hex().to_string())
}

/// Hash the declared outputs of a step (no `run:` line).
pub fn hash_outputs(
    workspace: &Path,
    step: &str,
    outputs: &[PathBuf],
) -> Result<String, HashingError> {
    hash_outputs_sharing(workspace, step, outputs, &mut FileDigests::default())
}

/// [`hash_outputs`], reading no file that `digests` already knows.
pub fn hash_outputs_sharing(
    workspace: &Path,
    step: &str,
    outputs: &[PathBuf],
    digests: &mut FileDigests,
) -> Result<String, HashingError> {
    let entries = collect_entries(workspace, step, outputs, ManifestKind::Output, digests)?;
    let manifest = render_manifest(None, &entries);
    Ok(blake3::hash(manifest.as_bytes()).to_hex().to_string())
}

/// Build the input manifest text. Exposed so callers (e.g. reproducibility
/// diff reports) can show *which* entries diverged, not just that hashes do.
pub fn input_manifest(
    workspace: &Path,
    step: &str,
    run: &str,
    inputs: &[PathBuf],
) -> Result<String, HashingError> {
    let digests = &mut FileDigests::default();
    let entries = collect_entries(workspace, step, inputs, ManifestKind::Input, digests)?;
    Ok(render_manifest(Some(run), &entries))
}

/// Build the output manifest text.
pub fn output_manifest(
    workspace: &Path,
    step: &str,
    outputs: &[PathBuf],
) -> Result<String, HashingError> {
    let digests = &mut FileDigests::default();
    let entries = collect_entries(workspace, step, outputs, ManifestKind::Output, digests)?;
    Ok(render_manifest(None, &entries))
}

/// The manifest text of collected entries. Only an input manifest carries the
/// `run:` line.
fn render_manifest(run: Option<&str>, entries: &BTreeMap<String, String>) -> String {
    let mut manifest = format!("{MANIFEST_HEADER}\n");
    if let Some(run) = run {
        let run_hash = blake3::hash(run.as_bytes()).to_hex();
        manifest.push_str(&format!("run:{run_hash}\n"));
    }
    for (path, line) in entries {
        push_entry(&mut manifest, line, path);
    }
    manifest
}

fn push_entry(manifest: &mut String, line: &str, path: &str) {
    manifest.push_str(line);
    manifest.push(' ');
    manifest.push_str(path);
    manifest.push('\n');
}

/// Collect `(normalized-path, "<kind>:<hex>")` pairs for every declared path.
/// The BTreeMap keys give byte-wise lexicographic ordering and deduplicate
/// overlapping declarations.
fn collect_entries(
    workspace: &Path,
    step: &str,
    declared: &[PathBuf],
    kind: ManifestKind,
    digests: &mut FileDigests,
) -> Result<BTreeMap<String, String>, HashingError> {
    let workspace = lexical_normalize(workspace);
    let mut entries = BTreeMap::new();

    for path in declared {
        let abs = workspace.join(path);
        reject_symlinked_parents(&workspace, path)?;
        let meta = std::fs::symlink_metadata(&abs).map_err(|_| missing_path(step, path, kind))?;

        if meta.is_dir() {
            add_directory(&workspace, &abs, declared, &mut entries, digests)?;
        } else {
            add_entry(&workspace, &abs, declared, &mut entries, digests)?;
        }
    }

    Ok(entries)
}

/// A declared path that is not there, named by the side that declared it.
fn missing_path(step: &str, path: &Path, kind: ManifestKind) -> HashingError {
    let (step, path) = (step.to_string(), path.to_path_buf());
    match kind {
        ManifestKind::Input => HashingError::MissingInput { step, path },
        ManifestKind::Output => HashingError::MissingOutput { step, path },
    }
}

/// Directories a walk keeps open at once.
const MAX_OPEN_DIRECTORIES: usize = 10;

/// Walk a directory tree without following links. The number of open
/// directories is bounded, so a tree deeper than the process's limit on open
/// files is still read to the end.
pub(crate) fn walk(root: &Path) -> walkdir::WalkDir {
    walkdir::WalkDir::new(root)
        .follow_links(false)
        .max_open(MAX_OPEN_DIRECTORIES)
}

/// Add every file below a declared directory. Links are recorded, not
/// followed.
fn add_directory(
    workspace: &Path,
    directory: &Path,
    declared: &[PathBuf],
    entries: &mut BTreeMap<String, String>,
    digests: &mut FileDigests,
) -> Result<(), HashingError> {
    for entry in walk(directory).sort_by_file_name() {
        let entry = entry.map_err(|e| HashingError::Io {
            path: e.path().unwrap_or(directory).to_path_buf(),
            source: e.into(),
        })?;
        if !entry.file_type().is_dir() {
            add_entry(workspace, entry.path(), declared, entries, digests)?;
        }
    }
    Ok(())
}

/// A declared path is looked up by the operating system, which resolves a
/// symlinked parent directory without being asked. Only the last component
/// may be a link (it is recorded as one); every directory above it must be a
/// real directory, so a path never reaches bytes outside what it names.
fn reject_symlinked_parents(workspace: &Path, declared: &Path) -> Result<(), HashingError> {
    let mut current = workspace.to_path_buf();
    let mut components = declared.components().peekable();
    while let Some(component) = components.next() {
        if components.peek().is_none() {
            break;
        }
        current.push(component);
        if let Ok(meta) = std::fs::symlink_metadata(&current) {
            if meta.file_type().is_symlink() {
                return Err(HashingError::InvalidPath {
                    path: current,
                    reason: "a parent directory of a declared path is a symlink".to_string(),
                });
            }
        }
    }
    Ok(())
}

fn add_entry(
    workspace: &Path,
    abs: &Path,
    declared: &[PathBuf],
    entries: &mut BTreeMap<String, String>,
    digests: &mut FileDigests,
) -> Result<(), HashingError> {
    let normalized = normalize_relative(workspace, abs)?;
    let meta = std::fs::symlink_metadata(abs).map_err(|source| HashingError::Io {
        path: abs.to_path_buf(),
        source,
    })?;

    let file_type = meta.file_type();
    if !file_type.is_symlink() && !file_type.is_file() {
        // A FIFO blocks the open forever and a device or socket has no
        // content to attest. Refuse before opening anything.
        return Err(HashingError::InvalidPath {
            path: abs.to_path_buf(),
            reason: "not a regular file, directory or symlink".to_string(),
        });
    }

    let line = if file_type.is_symlink() {
        let target = std::fs::read_link(abs).map_err(|source| HashingError::Io {
            path: abs.to_path_buf(),
            source,
        })?;
        let target_str = target
            .to_str()
            .ok_or_else(|| HashingError::InvalidPath {
                path: abs.to_path_buf(),
                reason: "symlink target is not valid UTF-8".to_string(),
            })?
            .to_string();
        let resolved = check_symlink_containment(workspace, abs, &target, &target_str)?;
        // A link is recorded as a link, never followed. The bytes behind it
        // are attested only if its target lies under a declared path, so a
        // link to anywhere else is refused: a step would read bytes the
        // manifest does not cover.
        let covered = declared.iter().any(|d| {
            let root = lexical_normalize(&workspace.join(d));
            resolved == root || resolved.starts_with(&root)
        });
        if !covered {
            return Err(HashingError::SymlinkUndeclared {
                path: abs.to_path_buf(),
                target: target_str,
            });
        }
        format!("l:{}", blake3::hash(target_str.as_bytes()).to_hex())
    } else {
        format!("f:{}", digests.digest(abs)?)
    };

    entries.insert(normalized, line);
    Ok(())
}

/// Hash a file's content without loading it entirely into memory.
fn hash_file_streaming(path: &Path) -> Result<String, HashingError> {
    let file = std::fs::File::open(path).map_err(|source| HashingError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut reader = std::io::BufReader::with_capacity(64 * 1024, file);
    let mut hasher = blake3::Hasher::new();
    std::io::copy(&mut reader, &mut hasher).map_err(|source| HashingError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    hasher.flush().ok();
    Ok(hasher.finalize().to_hex().to_string())
}

/// Reject symlinks whose target resolves (lexically, without following
/// further links) outside the workspace root.
fn check_symlink_containment(
    workspace: &Path,
    link: &Path,
    target: &Path,
    target_str: &str,
) -> Result<PathBuf, HashingError> {
    let resolved = if target.is_absolute() {
        lexical_normalize(target)
    } else {
        let parent = link.parent().unwrap_or(workspace);
        lexical_normalize(&parent.join(target))
    };
    if !resolved.starts_with(workspace) {
        return Err(HashingError::SymlinkEscape {
            path: link.to_path_buf(),
            target: target_str.to_string(),
        });
    }
    Ok(resolved)
}

/// Purely lexical normalization: removes `.` and resolves `..` against the
/// path itself, never touching the filesystem.
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// Workspace-relative path with `/` separators, raw UTF-8, no `.`/`..`.
fn normalize_relative(workspace: &Path, abs: &Path) -> Result<String, HashingError> {
    let normalized_abs = lexical_normalize(abs);
    let rel = normalized_abs
        .strip_prefix(workspace)
        .map_err(|_| HashingError::InvalidPath {
            path: abs.to_path_buf(),
            reason: "path is outside the workspace root".to_string(),
        })?;

    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(part) => {
                let part = part.to_str().ok_or_else(|| HashingError::InvalidPath {
                    path: abs.to_path_buf(),
                    reason: "path component is not valid UTF-8".to_string(),
                })?;
                // A manifest is a line-delimited document and paths are
                // written into it verbatim. A component carrying a newline
                // would close its own entry and open a forged one, so two
                // different trees could hash identically -- integrity lost
                // without touching BLAKE3. Refusing control characters is
                // what keeps the encoding injective. Rejecting rather than
                // escaping is deliberate: every path that could be hashed
                // before still hashes to the same value, so receipts written
                // by earlier versions stay verifiable.
                if let Some(bad) = part.chars().find(|c| c.is_control()) {
                    return Err(HashingError::InvalidPath {
                        path: abs.to_path_buf(),
                        reason: format!(
                            "path component contains the control character U+{:04X}, \
                             which a manifest cannot represent unambiguously",
                            bad as u32
                        ),
                    });
                }
                parts.push(part);
            }
            _ => {
                return Err(HashingError::InvalidPath {
                    path: abs.to_path_buf(),
                    reason: "path contains non-normal components after normalization".to_string(),
                });
            }
        }
    }
    Ok(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write(dir: &Path, rel: &str, content: &str) {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn paths(names: &[&str]) -> Vec<PathBuf> {
        names.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn boundary_attack() {
        let t1 = tempfile::tempdir().unwrap();
        write(t1.path(), "a", "ab");
        write(t1.path(), "b", "c");
        let t2 = tempfile::tempdir().unwrap();
        write(t2.path(), "a", "a");
        write(t2.path(), "b", "bc");

        let h1 = hash_inputs(t1.path(), "s", "cmd", &paths(&["a", "b"])).unwrap();
        let h2 = hash_inputs(t2.path(), "s", "cmd", &paths(&["a", "b"])).unwrap();
        assert_ne!(h1, h2);
    }

    #[test]
    fn rename_detected() {
        let t1 = tempfile::tempdir().unwrap();
        write(t1.path(), "a", "x");
        write(t1.path(), "b", "y");
        let t2 = tempfile::tempdir().unwrap();
        write(t2.path(), "a", "y");
        write(t2.path(), "b", "x");

        let h1 = hash_inputs(t1.path(), "s", "cmd", &paths(&["a", "b"])).unwrap();
        let h2 = hash_inputs(t2.path(), "s", "cmd", &paths(&["a", "b"])).unwrap();
        assert_ne!(h1, h2);
    }

    #[test]
    fn order_independent() {
        let t = tempfile::tempdir().unwrap();
        write(t.path(), "a", "x");
        write(t.path(), "b", "y");

        let h1 = hash_inputs(t.path(), "s", "cmd", &paths(&["a", "b"])).unwrap();
        let h2 = hash_inputs(t.path(), "s", "cmd", &paths(&["b", "a"])).unwrap();
        assert_eq!(h1, h2);
    }

    #[test]
    fn deterministic_across_runs() {
        let t = tempfile::tempdir().unwrap();
        write(t.path(), "dir/a", "x");
        write(t.path(), "dir/sub/b", "y");

        let h1 = hash_inputs(t.path(), "s", "cmd", &paths(&["dir"])).unwrap();
        let h2 = hash_inputs(t.path(), "s", "cmd", &paths(&["dir"])).unwrap();
        assert_eq!(h1, h2);
    }

    #[test]
    fn missing_input_is_error() {
        let t = tempfile::tempdir().unwrap();
        let err = hash_inputs(t.path(), "build", "cmd", &paths(&["nope.txt"])).unwrap_err();
        assert!(matches!(err, HashingError::MissingInput { .. }));
        assert!(err.to_string().contains("build"));
        assert!(err.to_string().contains("nope.txt"));
    }

    #[test]
    fn missing_output_is_error() {
        let t = tempfile::tempdir().unwrap();
        let err = hash_outputs(t.path(), "build", &paths(&["nope.bin"])).unwrap_err();
        assert!(matches!(err, HashingError::MissingOutput { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_not_followed() {
        let t = tempfile::tempdir().unwrap();
        write(t.path(), "a", "v1");
        std::os::unix::fs::symlink("a", t.path().join("s")).unwrap();

        // The link alone is refused: its target is not declared, so the
        // bytes it leads to would not be attested.
        let err = hash_inputs(t.path(), "s", "cmd", &paths(&["s"])).unwrap_err();
        assert!(
            matches!(err, HashingError::SymlinkUndeclared { .. }),
            "{err}"
        );

        // Declared with its target, the link is recorded as a link: its
        // line hashes the target string, not the content, which the
        // target's own line covers.
        let link_line = |manifest: &str| {
            manifest
                .lines()
                .find(|l| l.starts_with("l:"))
                .map(str::to_string)
                .expect("a link line")
        };
        let m1 = input_manifest(t.path(), "s", "cmd", &paths(&["s", "a"])).unwrap();
        write(t.path(), "a", "v2");
        let m2 = input_manifest(t.path(), "s", "cmd", &paths(&["s", "a"])).unwrap();
        assert_eq!(
            link_line(&m1),
            link_line(&m2),
            "symlink line must hash the target string, not content"
        );
        assert_ne!(m1, m2, "the declared target's own line follows its content");

        let target_line_hash = blake3::hash(b"a").to_hex().to_string();
        assert!(m2.contains(&format!("l:{target_line_hash} s")));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_rejected() {
        let t = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("../../etc/passwd", t.path().join("evil")).unwrap();
        let err = hash_inputs(t.path(), "s", "cmd", &paths(&["evil"])).unwrap_err();
        assert!(matches!(err, HashingError::SymlinkEscape { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_parent_directory_is_refused() {
        let outside = tempfile::tempdir().unwrap();
        write(outside.path(), "app.bin", "host bytes");
        let t = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), t.path().join("out")).unwrap();

        let err = hash_outputs(t.path(), "s", &paths(&["out/app.bin"])).unwrap_err();
        assert!(matches!(err, HashingError::InvalidPath { .. }), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_directory_inside_a_declared_directory_is_not_entered() {
        let outside = tempfile::tempdir().unwrap();
        write(outside.path(), "secret", "host bytes");
        let t = tempfile::tempdir().unwrap();
        write(t.path(), "dir/a", "x");
        std::os::unix::fs::symlink(outside.path(), t.path().join("dir/link")).unwrap();

        // The link is judged as a link (its target is outside), never walked.
        let err = hash_inputs(t.path(), "s", "cmd", &paths(&["dir"])).unwrap_err();
        assert!(
            matches!(
                err,
                HashingError::SymlinkEscape { .. } | HashingError::SymlinkUndeclared { .. }
            ),
            "{err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_is_refused_instead_of_blocking() {
        use std::os::unix::ffi::OsStrExt;
        let t = tempfile::tempdir().unwrap();
        write(t.path(), "dir/a", "x");
        let fifo =
            std::ffi::CString::new(t.path().join("dir/pipe").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

        // Declared on its own, and met while walking a directory. A hang is
        // the failure being tested, so run off-thread and bound the wait.
        for declared in ["dir/pipe", "dir"] {
            let (tx, rx) = std::sync::mpsc::channel();
            let root = t.path().to_path_buf();
            let declared = declared.to_string();
            std::thread::spawn(move || {
                let _ = tx.send(hash_inputs(&root, "s", "cmd", &[PathBuf::from(declared)]));
            });
            let result = rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("hashing blocked on a FIFO");
            assert!(
                matches!(result, Err(HashingError::InvalidPath { .. })),
                "{result:?}"
            );
        }
    }

    #[test]
    fn empty_file_vs_absent() {
        let t1 = tempfile::tempdir().unwrap();
        write(t1.path(), "dir/a", "x");
        write(t1.path(), "dir/empty", "");
        let t2 = tempfile::tempdir().unwrap();
        write(t2.path(), "dir/a", "x");

        let h1 = hash_inputs(t1.path(), "s", "cmd", &paths(&["dir"])).unwrap();
        let h2 = hash_inputs(t2.path(), "s", "cmd", &paths(&["dir"])).unwrap();
        assert_ne!(h1, h2);

        let manifest = input_manifest(t1.path(), "s", "cmd", &paths(&["dir"])).unwrap();
        assert!(manifest.contains("dir/empty"));
    }

    #[test]
    fn run_command_participates_in_input_hash_only() {
        let t = tempfile::tempdir().unwrap();
        write(t.path(), "a", "x");

        let h1 = hash_inputs(t.path(), "s", "cmd-1", &paths(&["a"])).unwrap();
        let h2 = hash_inputs(t.path(), "s", "cmd-2", &paths(&["a"])).unwrap();
        assert_ne!(h1, h2);

        let out = output_manifest(t.path(), "s", &paths(&["a"])).unwrap();
        assert!(!out.contains("run:"));
    }

    #[test]
    fn manifest_sorted_by_byte_order() {
        let t = tempfile::tempdir().unwrap();
        write(t.path(), "dir/Z", "1");
        write(t.path(), "dir/a", "2");
        write(t.path(), "b", "3");

        let manifest = input_manifest(t.path(), "s", "cmd", &paths(&["dir", "b"])).unwrap();
        let entry_paths: Vec<&str> = manifest
            .lines()
            .filter(|l| l.starts_with("f:"))
            .map(|l| l.split_once(' ').unwrap().1)
            .collect();
        assert_eq!(entry_paths, vec!["b", "dir/Z", "dir/a"]);
    }

    #[test]
    #[ignore = "allocates a 100 MB file; run explicitly"]
    fn large_file_streaming() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("big");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(100 * 1024 * 1024).unwrap();
        drop(file);
        hash_inputs(t.path(), "s", "cmd", &paths(&["big"])).unwrap();
    }
}

/// Hash and describe outputs from a single filesystem snapshot.
pub fn outputs_with_artifacts(
    workspace: &Path,
    step: &str,
    outputs: &[PathBuf],
) -> Result<(String, Vec<crate::storage::ArtifactInfo>), HashingError> {
    let digests = &mut FileDigests::default();
    let entries = collect_entries(workspace, step, outputs, ManifestKind::Output, digests)?;
    let mut manifest = format!("{MANIFEST_HEADER}\n");
    let mut artifacts = Vec::new();
    for (path, line) in entries {
        push_entry(&mut manifest, &line, &path);
        artifacts.push(crate::storage::ArtifactInfo {
            step: step.into(),
            path,
            kind: if line.starts_with("l:") {
                "symlink"
            } else {
                "file"
            }
            .into(),
            digest: line[2..].into(),
            algorithm: "blake3".into(),
        });
    }
    Ok((
        blake3::hash(manifest.as_bytes()).to_hex().to_string(),
        artifacts,
    ))
}
