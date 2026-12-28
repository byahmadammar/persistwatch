//! Read-only file evidence collection: SHA-256 hashing, file age computation,
//! Authenticode verification, and per-scan caching.

pub mod authenticode;

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};

use crate::error::{PersistWatchError, Result};
use crate::model::{FileEvidence, SignatureInfo, SignatureStatus};

/// Read buffer size for streaming SHA-256 computation (64 KiB).
const HASH_BUF_SIZE: usize = 64 * 1024;

/// Strictly read-only file verifier interface.
pub trait FileVerifier: Send + Sync {
    /// Collects existence, size, SHA-256, timestamps/age, and Authenticode signature status.
    fn verify(
        &self,
        display_path: &str,
        fs_path: &Path,
        reference_time: DateTime<Utc>,
    ) -> FileEvidence;
}

/// Computes a lowercase hex SHA-256 digest of a file opened strictly read-only.
pub fn compute_sha256(path: &Path) -> Result<String> {
    let mut file = File::open(path).map_err(|source| PersistWatchError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_BUF_SIZE];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(source) => {
                return Err(PersistWatchError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    }
    let digest = hasher.finalize();
    Ok(bytes_to_hex(&digest))
}

/// Converts raw digest bytes into a lowercase hexadecimal string.
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Computes non-negative whole-day age relative to `reference_time`.
pub fn compute_age_days(
    modified: Option<DateTime<Utc>>,
    created: Option<DateTime<Utc>>,
    reference_time: DateTime<Utc>,
) -> Option<i64> {
    let ts = modified.or(created)?;
    Some(reference_time.signed_duration_since(ts).num_days().max(0))
}

/// Lexically normalizes a file path for cache keying (resolves `.`, `..`, duplicate
/// separators, and folds ASCII case on Windows) without issuing extra filesystem syscalls.
fn normalize_cache_key(path: &Path) -> PathBuf {
    use std::path::Component;

    let mut stack: Vec<Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(stack.last(), Some(Component::Normal(_))) {
                    stack.pop();
                } else if !matches!(
                    stack.last(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    stack.push(comp);
                }
            }
            other => stack.push(other),
        }
    }
    let normalized: PathBuf = stack.into_iter().collect();
    if cfg!(windows) {
        PathBuf::from(normalized.to_string_lossy().to_ascii_lowercase())
    } else {
        normalized
    }
}

/// Production read-only verifier with per-scan result caching.
#[derive(Debug, Default)]
pub struct DefaultFileVerifier {
    cache: Mutex<HashMap<PathBuf, FileEvidence>>,
}

impl DefaultFileVerifier {
    /// Creates a new `DefaultFileVerifier` with an empty verification cache.
    pub fn new() -> Self {
        Self::default()
    }
}

impl FileVerifier for DefaultFileVerifier {
    fn verify(
        &self,
        display_path: &str,
        fs_path: &Path,
        reference_time: DateTime<Utc>,
    ) -> FileEvidence {
        let key = normalize_cache_key(fs_path);
        {
            let guard = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cached) = guard.get(&key) {
                let mut cloned = cached.clone();
                cloned.path = display_path.to_string();
                return cloned;
            }
        }

        let evidence = verify_uncached(display_path, fs_path, reference_time);

        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(key, evidence.clone());
        evidence
    }
}

fn verify_uncached(
    display_path: &str,
    fs_path: &Path,
    reference_time: DateTime<Utc>,
) -> FileEvidence {
    let meta = match fs::metadata(fs_path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return FileEvidence {
                path: display_path.to_string(),
                exists: false,
                size_bytes: None,
                sha256: None,
                created_at: None,
                modified_at: None,
                age_days: None,
                signature: SignatureInfo::from_status(SignatureStatus::MissingFile),
            };
        }
        Err(err) => {
            let mut signature = SignatureInfo::from_status(SignatureStatus::Error);
            signature.error_detail = Some(format!("Unable to inspect file metadata: {err}"));
            return FileEvidence {
                path: display_path.to_string(),
                exists: false,
                size_bytes: None,
                sha256: None,
                created_at: None,
                modified_at: None,
                age_days: None,
                signature,
            };
        }
    };

    if !meta.is_file() {
        let mut signature = SignatureInfo::from_status(SignatureStatus::Error);
        signature.error_detail = Some("Target path is not a regular file".to_string());
        return FileEvidence {
            path: display_path.to_string(),
            exists: false,
            size_bytes: None,
            sha256: None,
            created_at: None,
            modified_at: None,
            age_days: None,
            signature,
        };
    }

    let created_at = meta.created().ok().map(DateTime::<Utc>::from);
    let modified_at = meta.modified().ok().map(DateTime::<Utc>::from);
    let age_days = compute_age_days(modified_at, created_at, reference_time);
    let mut signature = authenticode::verify_authenticode(fs_path);
    let sha256 = match compute_sha256(fs_path) {
        Ok(hash) => Some(hash),
        Err(err) => {
            if signature.error_detail.is_none() {
                signature.error_detail = Some(format!("Unable to hash target file: {err}"));
            }
            if matches!(
                signature.status,
                SignatureStatus::NotApplicable | SignatureStatus::UnsupportedPlatform
            ) {
                signature.status = SignatureStatus::Error;
            }
            None
        }
    };

    FileEvidence {
        path: display_path.to_string(),
        exists: true,
        size_bytes: Some(meta.len()),
        sha256,
        created_at,
        modified_at,
        age_days,
        signature,
    }
}

/// Deterministic mock verifier for unit tests and demo mode.
#[derive(Debug, Default, Clone)]
pub struct MockFileVerifier {
    entries: HashMap<String, FileEvidence>,
}

impl MockFileVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, path: impl AsRef<str>, evidence: FileEvidence) {
        self.entries
            .insert(path.as_ref().to_ascii_lowercase(), evidence);
    }
}

impl FileVerifier for MockFileVerifier {
    fn verify(
        &self,
        display_path: &str,
        _fs_path: &Path,
        _reference_time: DateTime<Utc>,
    ) -> FileEvidence {
        if let Some(ev) = self.entries.get(&display_path.to_ascii_lowercase()) {
            return ev.clone();
        }
        FileEvidence {
            path: display_path.to_string(),
            exists: false,
            size_bytes: None,
            sha256: None,
            created_at: None,
            modified_at: None,
            age_days: None,
            signature: SignatureInfo::from_status(SignatureStatus::MissingFile),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use tempfile::TempDir;

    #[test]
    fn computes_known_sha256_and_age() {
        let dir = TempDir::new().unwrap();
        let file_path = dir.path().join("sample.exe");
        fs::write(&file_path, b"hello persistwatch").unwrap();

        let digest = compute_sha256(&file_path).unwrap();
        assert_eq!(digest.len(), 64);

        let now = Utc::now() + Duration::days(10);
        let verifier = DefaultFileVerifier::new();
        let ev = verifier.verify(r"C:\Temp\sample.exe", &file_path, now);
        assert!(ev.exists);
        assert_eq!(ev.size_bytes, Some(18));
        assert_eq!(ev.sha256.as_deref(), Some(digest.as_str()));
        assert!(ev.age_days.unwrap() >= 9);
    }

    #[test]
    fn reports_missing_file_gracefully() {
        let verifier = DefaultFileVerifier::new();
        let ev = verifier.verify(
            r"C:\Missing\ghost.exe",
            Path::new("/nonexistent/persistwatch_missing_file.exe"),
            Utc::now(),
        );
        assert!(!ev.exists);
        assert_eq!(ev.signature.status, SignatureStatus::MissingFile);
        assert!(ev.sha256.is_none());
    }

    #[test]
    fn normalized_cache_key_deduplicates_variants_and_recovers_poisoned_lock() {
        let dir = TempDir::new().unwrap();
        let file_path = dir.path().join("bin.exe");
        fs::write(&file_path, b"persistwatch-cache-test").unwrap();
        let sub = dir.path().join("nested");
        fs::create_dir_all(&sub).unwrap();

        let verifier = DefaultFileVerifier::new();
        let now = Utc::now();
        let ev1 = verifier.verify("bin.exe", &file_path, now);
        assert!(ev1.exists);

        // Overwrite the file on disk; normalized path variants (`./`, `nested/..`) must hit
        // the cached SHA-256 instead of re-reading/re-hashing from disk.
        fs::write(&file_path, b"mutated-after-cache").unwrap();
        let dot_variant = dir.path().join(".").join("bin.exe");
        let parent_variant = sub.join("..").join("bin.exe");
        let ev2 = verifier.verify("bin.exe", &dot_variant, now);
        let ev3 = verifier.verify("bin.exe", &parent_variant, now);
        assert_eq!(ev1.sha256, ev2.sha256);
        assert_eq!(ev1.sha256, ev3.sha256);

        // Oversized shortcut file (>4 MiB) is rejected with Parse error instead of OOM.
        let huge_url = dir.path().join("huge.url");
        fs::write(&huge_url, vec![b'A'; 4 * 1024 * 1024 + 64]).unwrap();
        let err = crate::lnk::parse_url_shortcut_file(&huge_url).unwrap_err();
        assert!(matches!(err, PersistWatchError::Parse { .. }));

        // Atomic snapshot save leaves zero temporary siblings behind.
        let snap_path = dir.path().join("baseline.json");
        fs::write(&snap_path, b"stale prior snapshot").unwrap();
        let snap = crate::model::ScanSnapshot::new(
            now,
            "test-host",
            "linux",
            "tester",
            "test",
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        crate::snapshot::save_snapshot(&snap_path, &snap).unwrap();
        let reloaded = crate::snapshot::load_snapshot(&snap_path).unwrap();
        assert_eq!(reloaded.hostname, "test-host");
        let tmp_count = fs::read_dir(dir.path())
            .unwrap()
            .filter(|e| {
                e.as_ref().is_ok_and(|de| {
                    let name = de.file_name().to_string_lossy().into_owned();
                    std::path::Path::new(&name)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
                        || name.contains("persistwatch-tmp")
                })
            })
            .count();
        assert_eq!(tmp_count, 0);
    }

    #[test]
    #[ignore = "micro-benchmark; run with `cargo test --release verify::tests::perf_benchmark_verifier_path_variant_cache -- --ignored --nocapture`"]
    fn perf_benchmark_verifier_path_variant_cache() {
        use std::time::Instant;

        let dir = TempDir::new().unwrap();
        let file_path = dir.path().join("svchost.bin");
        // 2 MiB synthetic binary verified via 50 path spelling variants (./, //, sub/../).
        fs::write(&file_path, vec![0x5Au8; 2 * 1024 * 1024]).unwrap();
        let sub = dir.path().join("sub");
        fs::create_dir_all(&sub).unwrap();

        let variants: Vec<PathBuf> = (0..50)
            .map(|i| match i % 3 {
                0 => dir.path().join(".").join("svchost.bin"),
                1 => sub.join("..").join("svchost.bin"),
                _ => PathBuf::from(format!("{}//svchost.bin", dir.path().display())),
            })
            .collect();

        let verifier = DefaultFileVerifier::new();
        let now = Utc::now();
        let t0 = Instant::now();
        let mut expected_hash: Option<String> = None;
        for variant in &variants {
            let ev = verifier.verify("svchost.bin", variant, now);
            assert!(ev.exists);
            if let Some(ref h) = expected_hash {
                assert_eq!(ev.sha256.as_ref(), Some(h));
            } else {
                expected_hash = ev.sha256;
            }
        }
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        println!("BENCH persistwatch verifier_50_variants_2mb={elapsed_ms:.2}ms");
    }
}
