//! The workspace store: cache entries, their clean-up, content addressing and
//! the signatures made with the store's own key.

use attest::crypto::image_verification::ImageVerificationConfig;
use attest::crypto::sign::AttestKeypair;
use attest::storage::content_store::ContentStore;
use attest::storage::{CacheIndex, CacheIndexEntry, Receipt, Storage};
use attest::utc::UtcTime;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

struct Workspace {
    directory: TempDir,
    storage: Storage,
}

impl Workspace {
    async fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let storage = Storage::new(directory.path()).unwrap();
        storage.init().await.unwrap();
        Self { directory, storage }
    }

    fn root(&self) -> &Path {
        self.directory.path()
    }

    fn cached(&self, name: &str) -> PathBuf {
        self.storage.attest_dir().join("cache").join(name)
    }

    /// Replace the cache index with entries `(hash, age in days, size)`.
    fn index(&self, entries: &[(&str, i64, u64)]) {
        let now = UtcTime::now().unix_seconds();
        let entries: HashMap<String, CacheIndexEntry> = entries
            .iter()
            .map(|(hash, age, file_size)| {
                let at = UtcTime::from_unix(now - age * 86_400, 0).unwrap();
                std::fs::write(self.cached(&format!("{hash}.yaml")), "entry").unwrap();
                let entry = CacheIndexEntry {
                    content_hash: hash.to_string(),
                    step_name: "s".to_string(),
                    cached_at: at,
                    file_size: *file_size,
                    access_count: 2,
                    last_accessed: at,
                };
                (hash.to_string(), entry)
            })
            .collect();
        let index = CacheIndex {
            entries,
            last_updated: UtcTime::now(),
        };
        std::fs::write(
            self.cached("index.yaml"),
            serde_yaml::to_string(&index).unwrap(),
        )
        .unwrap();
    }
}

fn step_result() -> attest::storage::StepResult {
    serde_json::from_value(serde_json::json!({
        "name": "s", "input_hash": "i", "output_hash": "o", "duration_secs": 1,
        "exit_code": 0, "cache_hit": false, "stdout": "", "stderr": ""
    }))
    .unwrap()
}

fn unsigned_receipt() -> Receipt {
    serde_json::from_value(serde_json::json!({
        "schema_version": 1, "pipeline_hash": "p", "steps": [step_result()],
        "timestamp": "2025-01-01T00:00:00Z", "total_duration_secs": 1,
        "signature": null, "signer_public_key": null, "attest_version": "1.0.0",
        "causal_events": [], "causal_chain_hash": null
    }))
    .unwrap()
}

#[tokio::test]
async fn statistics_describe_the_index() {
    let workspace = Workspace::new().await;
    workspace.index(&[("old", 30, 100), ("new", 1, 50)]);
    let stats = workspace.storage.get_cache_stats().unwrap();
    assert_eq!(stats.total_entries, 2);
    assert_eq!(stats.total_size_bytes, 150);
    assert_eq!(stats.total_cache_hits, 4);
    assert!(stats.oldest_entry.unwrap() < stats.newest_entry.unwrap());
}

#[tokio::test]
async fn a_store_without_an_index_has_nothing_to_clean() {
    let workspace = Workspace::new().await;
    std::fs::remove_file(workspace.cached("index.yaml")).unwrap();
    let stats = workspace.storage.get_cache_stats().unwrap();
    assert_eq!(stats.total_entries, 0);
    assert!(stats.oldest_entry.is_none());
    let cleaned = workspace.storage.cleanup_cache(0, 0).unwrap();
    assert_eq!(cleaned.removed_entries, 0);
}

#[tokio::test]
async fn cleaning_removes_old_entries() {
    let workspace = Workspace::new().await;
    workspace.index(&[("old", 30, 100), ("new", 1, 50)]);
    let cleaned = workspace.storage.cleanup_cache(1_000, 7).unwrap();
    assert_eq!(cleaned.removed_entries, 1);
    assert_eq!(cleaned.removed_size_bytes, 100);
    assert_eq!(cleaned.remaining_entries, 1);
    assert_eq!(cleaned.remaining_size_bytes, 50);
    assert!(!workspace.cached("old.yaml").exists());
    assert!(workspace.cached("new.yaml").exists());
}

#[tokio::test]
async fn cleaning_drops_the_least_recently_used_first() {
    let workspace = Workspace::new().await;
    workspace.index(&[("third", 1, 40), ("first", 3, 40), ("second", 2, 40)]);
    let cleaned = workspace.storage.cleanup_cache(50, 365).unwrap();
    assert_eq!(cleaned.removed_entries, 2);
    assert!(workspace.cached("third.yaml").exists());
    assert_eq!(
        workspace.storage.get_cache_stats().unwrap().total_entries,
        1
    );
}

#[tokio::test]
async fn an_entry_is_found_again_by_its_content() {
    let workspace = Workspace::new().await;
    std::fs::write(workspace.root().join("in.txt"), "input").unwrap();
    let env = HashMap::from([("MODE".to_string(), "fast".to_string())]);
    let entry = workspace
        .storage
        .create_cache_entry(
            workspace.root(),
            "s",
            "make",
            vec![PathBuf::from("in.txt")],
            vec![PathBuf::from("out.txt")],
            &env,
            step_result(),
            vec!["before".to_string()],
            "shape",
        )
        .unwrap();
    assert_eq!(entry.input_paths, ["in.txt"]);
    assert_eq!(entry.output_paths, ["out.txt"]);
    assert_eq!(entry.dependencies, ["before"]);

    let hash = |env: &HashMap<String, String>| {
        workspace
            .storage
            .compute_content_hash(
                workspace.root(),
                "s",
                "make",
                &[PathBuf::from("in.txt")],
                env,
                "shape",
            )
            .unwrap()
    };
    assert_eq!(entry.content_hash, hash(&env));
    assert_ne!(entry.content_hash, hash(&HashMap::new()));

    workspace.storage.cache_entry(&entry).unwrap();
    let found = workspace
        .storage
        .get_cached_entry(&entry.content_hash)
        .unwrap()
        .expect("the entry is cached");
    assert_eq!(found.environment_hash, entry.environment_hash);
    assert!(workspace
        .storage
        .get_cached_entry("absent")
        .unwrap()
        .is_none());

    // The same entry under another name is not what that name promises.
    let genuine = workspace.cached(&format!("{}.yaml", entry.content_hash));
    let forged = workspace.cached("forged.yaml");
    std::fs::copy(&genuine, &forged).unwrap();
    assert!(workspace
        .storage
        .get_cached_entry("forged")
        .unwrap()
        .is_none());
    assert!(!forged.exists(), "the corrupted entry is removed");
    assert!(genuine.exists());
}

#[tokio::test]
async fn paths_are_hashed_by_content() {
    let workspace = Workspace::new().await;
    let file = workspace.root().join("a");
    std::fs::write(&file, "one").unwrap();
    let before = workspace.storage.hash_path(&file).await.unwrap();
    assert_eq!(before, workspace.storage.hash_path(&file).await.unwrap());
    std::fs::write(&file, "two").unwrap();
    assert_ne!(before, workspace.storage.hash_path(&file).await.unwrap());

    let refusal = workspace
        .storage
        .hash_path(&workspace.root().join("absent"))
        .await
        .unwrap_err();
    assert!(refusal.to_string().contains("Path does not exist"));
    assert_ne!(
        workspace.storage.hash_content("one").unwrap(),
        workspace.storage.hash_content("two").unwrap()
    );
}

#[test]
fn contents_are_stored_under_their_hash() {
    let directory = tempfile::tempdir().unwrap();
    let store = ContentStore::new(directory.path().join("objects"));
    let hash = store.store_content(b"payload").unwrap();
    assert_eq!(hash, store.store_content(b"payload").unwrap());
    assert_eq!(
        store.get_content(&hash).unwrap().as_deref(),
        Some(&b"payload"[..])
    );
    assert!(store.get_content(&"0".repeat(64)).unwrap().is_none());
}

#[tokio::test]
async fn only_the_signing_key_vouches_for_a_receipt() {
    let mut workspace = Workspace::new().await;
    let receipt: Receipt = unsigned_receipt();
    assert!(workspace.storage.get_signer_info().is_none());
    assert!(!workspace.storage.verify_receipt(&receipt).unwrap());
    let refusal = workspace
        .storage
        .timestamp_receipt(&receipt, "https://tsa.invalid")
        .unwrap_err();
    assert!(refusal.to_string().contains("unsigned receipt"));
    let unsigned = workspace.storage.sign_receipt(&receipt).unwrap();
    assert!(unsigned.signature.is_none());

    workspace.storage.set_keypair(AttestKeypair::generate());
    let signed = workspace.storage.sign_receipt(&receipt).unwrap();
    assert!(workspace.storage.verify_receipt(&signed).unwrap());
    let signer = workspace.storage.get_signer_info().unwrap();
    assert_eq!(signer.algorithm, "Ed25519");
    assert_eq!(Some(&signer.public_key), signed.signer_public_key.as_ref());

    let mut altered = signed.clone();
    altered.pipeline_hash.push('0');
    assert!(!workspace.storage.verify_receipt(&altered).unwrap());

    let mut other_key = signed.clone();
    other_key.signer_public_key = Some("zz".to_string());
    assert!(workspace.storage.verify_receipt(&other_key).is_err());

    workspace.storage.set_keypair(AttestKeypair::generate());
    assert!(!workspace.storage.verify_receipt(&signed).unwrap());
}

#[test]
fn an_image_policy_without_trust_is_not_usable() {
    let mut config: ImageVerificationConfig = attest::crypto::get_default_crypto_config();
    config.trusted_keys.clear();
    config.trusted_oidc_issuers.clear();
    assert!(!attest::crypto::validate_crypto_config(&config));
    config
        .trusted_oidc_issuers
        .push("https://issuer.invalid".to_string());
    assert!(attest::crypto::validate_crypto_config(&config));
}
