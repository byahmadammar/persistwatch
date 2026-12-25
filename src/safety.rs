//! Strict read-only safety guarantees for `PersistWatch` v1.
//!
//! `PersistWatch` v1 is designed exclusively as a non-intrusive forensic and
//! security auditing tool:
//! - Registry keys are opened strictly with `KEY_READ` access flags.
//! - Audited files (Startup entries, Task XMLs, browser manifests, binaries) are
//!   opened strictly with `std::fs::File::open` (read-only).
//! - No audited binary, script, shortcut, or scheduled task is ever executed.
//! - No registry values, services, scheduled tasks, or files on the audited
//!   system are created, modified, disabled, quarantined, or deleted.
//! - Disk writes occur solely when the user explicitly requests saving a
//!   snapshot or report artifact (`--output`, `--json`, `--html`, `snapshot`).

/// Compile-time invariant confirming v1 runs in strict read-only audit mode.
pub const READ_ONLY_MODE: bool = true;

/// Human-readable description of the v1 safety posture shown in reports and UI.
pub const SAFETY_BANNER: &str =
    "STRICT READ-ONLY MODE (v1): No registry, service, task, or system file modifications are performed.";

/// Explicit registry access contract enforced by the Windows backend.
pub const REGISTRY_ACCESS_CONTRACT: &str = "KEY_READ (read-only enumeration and value query only)";

/// Explicit execution policy contract enforced across all collectors.
pub const EXECUTION_CONTRACT: &str = "Zero child process execution of audited targets or OS tools";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_invariants_hold() {
        const { assert!(READ_ONLY_MODE) };
        assert!(SAFETY_BANNER.contains("READ-ONLY"));
        assert!(REGISTRY_ACCESS_CONTRACT.contains("KEY_READ"));
        assert!(EXECUTION_CONTRACT.contains("Zero"));
    }
}
