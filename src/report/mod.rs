//! Output report formatters (Terminal Table, JSON, and self-contained HTML).

pub mod html;
pub mod json;
pub mod table;

use std::fmt;
use std::str::FromStr;

use crate::error::PersistWatchError;

/// Supported CLI output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Table,
    Json,
    Html,
}

impl fmt::Display for OutputFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Table => f.write_str("table"),
            Self::Json => f.write_str("json"),
            Self::Html => f.write_str("html"),
        }
    }
}

impl FromStr for OutputFormat {
    type Err = PersistWatchError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "table" | "text" | "txt" => Ok(Self::Table),
            "json" => Ok(Self::Json),
            "html" | "htm" => Ok(Self::Html),
            other => Err(PersistWatchError::InvalidValue {
                field: "format",
                value: other.to_string(),
            }),
        }
    }
}
