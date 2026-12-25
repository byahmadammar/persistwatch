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
pub mod registry;
pub mod report;
pub mod risk;
pub mod safety;
pub mod snapshot;
pub mod tui;
pub mod verify;
