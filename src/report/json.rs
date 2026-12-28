//! Structured JSON report serializers for scan snapshots and baseline diffs.

use std::path::Path;

use crate::error::Result;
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

/// Writes a `ScanSnapshot` atomically as JSON to a user-specified file path.
pub fn write_snapshot_json(path: &Path, snapshot: &ScanSnapshot) -> Result<()> {
    let body = render_snapshot_json(snapshot)?;
    crate::write_bytes_atomic(path, body.as_bytes())
}

/// Writes a `DiffReport` atomically as JSON to a user-specified file path.
pub fn write_diff_json(path: &Path, diff: &DiffReport) -> Result<()> {
    let body = render_diff_json(diff)?;
    crate::write_bytes_atomic(path, body.as_bytes())
}
