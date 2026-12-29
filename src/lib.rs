//! `PersistWatch` v1 library root.
//!
//! Provides strictly read-only Windows persistence auditing across Registry
//! Run/RunOnce keys, Startup folders, Scheduled Tasks, Auto-Start Services,
//! Winlogon, IFEO, and Browser Extensions, along with Authenticode verification,
//! SHA-256 hashing, file age inspection, heuristic risk hints, baseline snapshot
//! diffing, JSON/HTML reporting, and an interactive ratatui TUI.

pub mod cli;
pub mod collectors;
pub mod demo;
pub mod engine;
pub mod error;
pub mod lnk;
pub mod model;
pub mod path_util;
pub mod redact;
pub mod registry;
pub mod report;
pub mod risk;
pub mod safety;
pub mod sanitize;
pub mod snapshot;
pub mod tui;
pub mod verify;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{PersistWatchError, Result};

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Atomically writes `bytes` to `path` via a unique sibling temporary file, `sync_all`, and
/// `rename`, removing the temporary file on any error so existing baselines/reports are never
/// truncated. On Unix the destination is created/tightened to owner-only `0600`.
pub(crate) fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| PersistWatchError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let pid = std::process::id();

    let (tmp_path, mut tmp_file) = loop {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{file_name}.persistwatch-tmp-{pid}-{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(source) => {
                return Err(PersistWatchError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    };

    let write_res = (|| -> std::io::Result<()> {
        tmp_file.write_all(bytes)?;
        tmp_file.sync_all()?;
        Ok(())
    })();
    drop(tmp_file);

    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(PersistWatchError::Io {
            path: path.to_path_buf(),
            source,
        });
    }

    let rename_res = match fs::rename(&tmp_path, path) {
        Ok(()) => Ok(()),
        // Windows `rename` fails when the destination already exists; replace the
        // prior file only after the temp write succeeded so reports stay atomic.
        #[cfg(windows)]
        Err(err) if path.is_file() => fs::remove_file(path)
            .and_then(|()| fs::rename(&tmp_path, path))
            .map_err(|_| err),
        Err(err) => Err(err),
    };
    if let Err(source) = rename_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(PersistWatchError::Io {
            path: path.to_path_buf(),
            source,
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| {
            PersistWatchError::Io {
                path: path.to_path_buf(),
                source,
            }
        })?;
    }

    Ok(())
}
