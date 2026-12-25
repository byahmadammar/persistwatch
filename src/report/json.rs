//! Structured JSON report serializers for scan snapshots and baseline diffs.

use std::fs;
use std::path::Path;

use crate::error::{PersistWatchError, Result};
use crate::model::ScanSnapshot;
use crate::snapshot::DiffReport;

/// Serializes a `ScanSnapshot` to pretty-printed JSON.
pub fn render_snapshot_json(snapshot: &ScanSnapshot) -> Result<String> {
    Ok(serde_json::to_string_pretty(snapshot)?)
}

/// Serializes a `DiffReport` to pretty-printed JSON.
pub fn render_diff_json(diff: &DiffReport) -> Result<String> {
    Ok(serde_json::to_string_pretty(diff)?)
}

/// Writes a `ScanSnapshot` as JSON to a user-specified file path.
pub fn write_snapshot_json(path: &Path, snapshot: &ScanSnapshot) -> Result<()> {
    let body = render_snapshot_json(snapshot)?;
    fs::write(path, body).map_err(|source| PersistWatchError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Writes a `DiffReport` as JSON to a user-specified file path.
pub fn write_diff_json(path: &Path, diff: &DiffReport) -> Result<()> {
    let body = render_diff_json(diff)?;
    fs::write(path, body).map_err(|source| PersistWatchError::Io {
        path: path.to_path_buf(),
        source,
    })
}
