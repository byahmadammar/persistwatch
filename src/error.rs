//! Typed error definitions for `PersistWatch`.

use std::path::PathBuf;
use thiserror::Error;

/// Top-level error type returned by `PersistWatch` library operations.
#[derive(Debug, Error)]
pub enum PersistWatchError {
    /// I/O failure while reading a persistence source or writing a report.
    #[error("I/O error at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// JSON serialization or deserialization failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Snapshot file uses an unsupported schema version.
    #[error("Unsupported snapshot schema version {found} (supported: {supported})")]
    UnsupportedSchemaVersion { found: u32, supported: u32 },

    /// Invalid category or risk level identifier supplied by the caller.
    #[error("Invalid value '{value}' for {field}")]
    InvalidValue { field: &'static str, value: String },

    /// Failed to parse a structured persistence artifact (XML, LNK, manifest).
    #[error("Parse error in '{source_name}': {message}")]
    Parse {
        source_name: String,
        message: String,
    },

    /// Read-only registry access error.
    #[error("Registry read error at '{key}': {message}")]
    Registry { key: String, message: String },
}

/// Convenience result alias for `PersistWatch` operations.
pub type Result<T> = std::result::Result<T, PersistWatchError>;
