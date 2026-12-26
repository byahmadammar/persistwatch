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
        let n = file
            .read(&mut buf)
            .map_err(|source| PersistWatchError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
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
        if let Ok(guard) = self.cache.lock() {
            if let Some(cached) = guard.get(fs_path) {
                let mut cloned = cached.clone();
                cloned.path = display_path.to_string();
                return cloned;
            }
        }

        let evidence = verify_uncached(display_path, fs_path, reference_time);

        if let Ok(mut guard) = self.cache.lock() {
            guard.insert(fs_path.to_path_buf(), evidence.clone());
        }
        evidence
    }
}

fn verify_uncached(
    display_path: &str,
    fs_path: &Path,
    reference_time: DateTime<Utc>,
) -> FileEvidence {
    let Ok(meta) = fs::metadata(fs_path) else {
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
    };

    if !meta.is_file() {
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

    let created_at = meta.created().ok().map(DateTime::<Utc>::from);
    let modified_at = meta.modified().ok().map(DateTime::<Utc>::from);
    let age_days = compute_age_days(modified_at, created_at, reference_time);
    let sha256 = compute_sha256(fs_path).ok();
    let signature = authenticode::verify_authenticode(fs_path);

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
}
