//! Baseline JSON snapshot persistence and snapshot diffing engine.
//!
//! Compares a known-good baseline `ScanSnapshot` against a newer snapshot or
//! live scan, flagging newly introduced, modified, or removed entries with
//! actionable diff-specific risk hints.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{PersistWatchError, Result};
use crate::model::{
    Category, PersistenceEntry, RiskHint, RiskLevel, ScanSnapshot, SignatureStatus, SCHEMA_VERSION,
};
use crate::safety::READ_ONLY_MODE;

/// Classification of a persistence entry when comparing current state to a baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffKind {
    Added,
    Changed,
    Removed,
    Unchanged,
}

impl DiffKind {
    /// Short badge label for CLI tables, TUI, and HTML reports.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Added => "ADDED",
            Self::Changed => "CHANGED",
            Self::Removed => "REMOVED",
            Self::Unchanged => "UNCHANGED",
        }
    }

    /// Single-character prefix indicator.
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Added => "+",
            Self::Changed => "~",
            Self::Removed => "-",
            Self::Unchanged => " ",
        }
    }
}

/// Field-level difference between a baseline and current persistence entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldChange {
    pub field: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

/// One compared persistence item in a `DiffReport`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffItem {
    pub kind: DiffKind,
    pub id: String,
    pub category: Category,
    pub name: String,
    pub location: String,
    pub effective_risk: RiskLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<PersistenceEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<PersistenceEntry>,
    #[serde(default)]
    pub field_changes: Vec<FieldChange>,
    #[serde(default)]
    pub diff_risk_hints: Vec<RiskHint>,
}

/// Summary counters for a baseline diff comparison.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffSummary {
    pub added: usize,
    pub changed: usize,
    pub removed: usize,
    pub unchanged: usize,
    pub high_or_critical_changes: usize,
}

/// Complete, versioned JSON-serializable diff report comparing two snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffReport {
    pub schema_version: u32,
    pub tool_version: String,
    pub read_only: bool,
    pub generated_at: DateTime<Utc>,
    pub baseline_captured_at: DateTime<Utc>,
    pub baseline_hostname: String,
    pub current_captured_at: DateTime<Utc>,
    pub current_hostname: String,
    pub summary: DiffSummary,
    pub items: Vec<DiffItem>,
}

/// Saves a `ScanSnapshot` atomically as pretty-printed JSON to the user-requested `path`.
pub fn save_snapshot(path: &Path, snapshot: &ScanSnapshot) -> Result<()> {
    let json = serde_json::to_string_pretty(snapshot)?;
    crate::write_bytes_atomic(path, json.as_bytes())
}

/// Loads and validates a `ScanSnapshot` from a JSON file.
pub fn load_snapshot(path: &Path) -> Result<ScanSnapshot> {
    let raw = fs::read_to_string(path).map_err(|source| PersistWatchError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let snapshot: ScanSnapshot = serde_json::from_str(&raw)?;
    if snapshot.schema_version != SCHEMA_VERSION {
        return Err(PersistWatchError::UnsupportedSchemaVersion {
            found: snapshot.schema_version,
            supported: SCHEMA_VERSION,
        });
    }
    Ok(snapshot)
}

/// Saves a `DiffReport` atomically as pretty-printed JSON to the user-requested `path`.
pub fn save_diff_report(path: &Path, report: &DiffReport) -> Result<()> {
    let json = serde_json::to_string_pretty(report)?;
    crate::write_bytes_atomic(path, json.as_bytes())
}

/// Loads a `DiffReport` from a JSON file.
pub fn load_diff_report(path: &Path) -> Result<DiffReport> {
    let raw = fs::read_to_string(path).map_err(|source| PersistWatchError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let report: DiffReport = serde_json::from_str(&raw)?;
    if report.schema_version != SCHEMA_VERSION {
        return Err(PersistWatchError::UnsupportedSchemaVersion {
            found: report.schema_version,
            supported: SCHEMA_VERSION,
        });
    }
    Ok(report)
}

/// Indexes snapshot entries by ID without silently dropping entries if duplicate IDs occur.
fn index_entries_unique(entries: &[PersistenceEntry]) -> BTreeMap<String, &PersistenceEntry> {
    let mut map = BTreeMap::new();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for entry in entries {
        let count = counts.entry(entry.id.as_str()).or_insert(0);
        *count += 1;
        let key = if *count == 1 {
            entry.id.clone()
        } else {
            format!("{}#{count}", entry.id)
        };
        map.insert(key, entry);
    }
    map
}

/// Compares `baseline` against `current`, generating detailed field-level diffs
/// and diff-specific security risk hints.
pub fn diff_snapshots(
    baseline: &ScanSnapshot,
    current: &ScanSnapshot,
    include_unchanged: bool,
) -> DiffReport {
    let base_map = index_entries_unique(&baseline.entries);
    let curr_map = index_entries_unique(&current.entries);

    let mut summary = DiffSummary::default();
    let mut items = Vec::new();

    // 1. Inspect current entries -> Added, Changed, or Unchanged
    for (id, curr) in &curr_map {
        match base_map.get(id) {
            None => {
                summary.added += 1;
                let mut diff_hints = vec![RiskHint::new(
                    "DIFF_NEW_ENTRY",
                    if curr.risk_level >= RiskLevel::High {
                        curr.risk_level
                    } else if curr
                        .signature_status()
                        .is_some_and(SignatureStatus::is_trusted)
                    {
                        RiskLevel::Low
                    } else {
                        RiskLevel::Medium
                    },
                    "New persistence entry added since baseline",
                    format!(
                        "Entry '{}' in {} was not present in the baseline snapshot.",
                        curr.name, curr.location
                    ),
                    Some(curr.category.default_mitre()),
                )];
                diff_hints.sort_by_key(|a| std::cmp::Reverse(a.severity));

                let effective_risk = curr.risk_level.max(diff_hints[0].severity);
                if effective_risk >= RiskLevel::High {
                    summary.high_or_critical_changes += 1;
                }

                items.push(DiffItem {
                    kind: DiffKind::Added,
                    id: curr.id.clone(),
                    category: curr.category,
                    name: curr.name.clone(),
                    location: curr.location.clone(),
                    effective_risk,
                    baseline: None,
                    current: Some((*curr).clone()),
                    field_changes: Vec::new(),
                    diff_risk_hints: diff_hints,
                });
            }
            Some(base) => {
                let (changes, diff_hints) = compare_entries(base, curr);
                if changes.is_empty() {
                    summary.unchanged += 1;
                    if include_unchanged {
                        items.push(DiffItem {
                            kind: DiffKind::Unchanged,
                            id: curr.id.clone(),
                            category: curr.category,
                            name: curr.name.clone(),
                            location: curr.location.clone(),
                            effective_risk: curr.risk_level,
                            baseline: Some((*base).clone()),
                            current: Some((*curr).clone()),
                            field_changes: Vec::new(),
                            diff_risk_hints: Vec::new(),
                        });
                    }
                } else {
                    summary.changed += 1;
                    let max_diff = diff_hints
                        .iter()
                        .map(|h| h.severity)
                        .max()
                        .unwrap_or(RiskLevel::Low);
                    let effective_risk = curr.risk_level.max(max_diff);
                    if effective_risk >= RiskLevel::High {
                        summary.high_or_critical_changes += 1;
                    }

                    items.push(DiffItem {
                        kind: DiffKind::Changed,
                        id: curr.id.clone(),
                        category: curr.category,
                        name: curr.name.clone(),
                        location: curr.location.clone(),
                        effective_risk,
                        baseline: Some((*base).clone()),
                        current: Some((*curr).clone()),
                        field_changes: changes,
                        diff_risk_hints: diff_hints,
                    });
                }
            }
        }
    }

    // 2. Inspect baseline entries absent from current -> Removed
    for (id, base) in &base_map {
        if !curr_map.contains_key(id) {
            summary.removed += 1;
            items.push(DiffItem {
                kind: DiffKind::Removed,
                id: base.id.clone(),
                category: base.category,
                name: base.name.clone(),
                location: base.location.clone(),
                effective_risk: RiskLevel::Low,
                baseline: Some((*base).clone()),
                current: None,
                field_changes: Vec::new(),
                diff_risk_hints: vec![RiskHint::new(
                    "DIFF_REMOVED_ENTRY",
                    RiskLevel::Low,
                    "Persistence entry removed since baseline",
                    format!(
                        "Entry '{}' in {} is no longer present.",
                        base.name, base.location
                    ),
                    None,
                )],
            });
        }
    }

    // Sort: Added/Changed first (by effective_risk desc), then Removed, then Unchanged.
    items.sort_by(|a, b| {
        kind_sort_rank(a.kind)
            .cmp(&kind_sort_rank(b.kind))
            .then_with(|| b.effective_risk.cmp(&a.effective_risk))
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.name.cmp(&b.name))
    });

    DiffReport {
        schema_version: SCHEMA_VERSION,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        read_only: READ_ONLY_MODE,
        generated_at: Utc::now(),
        baseline_captured_at: baseline.captured_at,
        baseline_hostname: baseline.hostname.clone(),
        current_captured_at: current.captured_at,
        current_hostname: current.hostname.clone(),
        summary,
        items,
    }
}

const fn kind_sort_rank(kind: DiffKind) -> u8 {
    match kind {
        DiffKind::Added => 0,
        DiffKind::Changed => 1,
        DiffKind::Removed => 2,
        DiffKind::Unchanged => 3,
    }
}

fn compare_entries(
    base: &PersistenceEntry,
    curr: &PersistenceEntry,
) -> (Vec<FieldChange>, Vec<RiskHint>) {
    let mut changes = Vec::new();
    let mut hints = Vec::new();
    let mitre = Some(curr.category.default_mitre());

    if base.command != curr.command {
        changes.push(FieldChange {
            field: "command".to_string(),
            before: base.command.clone(),
            after: curr.command.clone(),
        });
        hints.push(RiskHint::new(
            "DIFF_COMMAND_CHANGED",
            RiskLevel::High,
            "Persistence command line modified",
            "The command executed by this persistence entry changed since the baseline snapshot.",
            mitre,
        ));
    }

    if base.target_path != curr.target_path {
        changes.push(FieldChange {
            field: "target_path".to_string(),
            before: base.target_path.clone(),
            after: curr.target_path.clone(),
        });
        hints.push(RiskHint::new(
            "DIFF_TARGET_CHANGED",
            RiskLevel::High,
            "Target binary path changed",
            "Persistence entry now points to a different target path on disk.",
            mitre,
        ));
    }

    if base.enabled != curr.enabled {
        changes.push(FieldChange {
            field: "enabled".to_string(),
            before: Some(base.enabled.to_string()),
            after: Some(curr.enabled.to_string()),
        });
        if !base.enabled && curr.enabled {
            hints.push(RiskHint::new(
                "DIFF_RE_ENABLED",
                RiskLevel::Medium,
                "Previously disabled persistence entry re-enabled",
                "An entry that was disabled in the baseline is now active.",
                mitre,
            ));
        }
    }

    if base.sha256() != curr.sha256() {
        changes.push(FieldChange {
            field: "sha256".to_string(),
            before: base.sha256().map(ToOwned::to_owned),
            after: curr.sha256().map(ToOwned::to_owned),
        });
        let trusted_same_pub = curr
            .signature_status()
            .is_some_and(SignatureStatus::is_trusted)
            && base.publisher() == curr.publisher()
            && curr.publisher().is_some();
        let sev = if trusted_same_pub {
            RiskLevel::Low
        } else {
            RiskLevel::High
        };
        hints.push(RiskHint::new(
            "DIFF_HASH_CHANGED",
            sev,
            "Target binary SHA-256 hash changed",
            if trusted_same_pub {
                "Binary hash changed while retaining a trusted signature from the same publisher (likely a software update)."
            } else {
                "Target binary content changed on disk without a matching trusted publisher signature (possible binary replacement or tampering)."
            },
            mitre,
        ));
    }

    let base_sig = base.signature_status();
    let curr_sig = curr.signature_status();
    if base_sig != curr_sig {
        changes.push(FieldChange {
            field: "signature_status".to_string(),
            before: base_sig.map(|s| s.label().to_string()),
            after: curr_sig.map(|s| s.label().to_string()),
        });
        let degraded = base_sig.is_some_and(SignatureStatus::is_trusted)
            && curr_sig.is_some_and(SignatureStatus::is_concerning);
        if degraded {
            hints.push(RiskHint::new(
                "DIFF_SIGNATURE_DEGRADED",
                RiskLevel::Critical,
                "Authenticode signature trust degraded",
                "Target binary was previously validly signed in the baseline and is now unsigned, invalid, or untrusted.",
                mitre,
            ));
        }
    }

    if base.publisher() != curr.publisher() {
        changes.push(FieldChange {
            field: "publisher".to_string(),
            before: base.publisher().map(ToOwned::to_owned),
            after: curr.publisher().map(ToOwned::to_owned),
        });
        hints.push(RiskHint::new(
            "DIFF_PUBLISHER_CHANGED",
            RiskLevel::High,
            "Code-signing publisher changed",
            "The Authenticode signer identity for this persistence binary changed since the baseline.",
            mitre,
        ));
    }

    // Track significant security metadata changes across all 7 collectors (privilege escalation,
    // COM hijacks, SilentProcessExit flags, service recovery/accounts, extension permissions/URLs).
    for key in [
        "service_dll",
        "start_mode",
        "trigger_start",
        "failure_command",
        "account",
        "triggers",
        "task_hidden",
        "principal_user",
        "run_level",
        "com_clsid",
        "com_hkcu_override",
        "global_flag",
        "reporting_mode",
        "ifeo_use_filter",
        "filter_full_path",
        "winlogon_hkcu_override",
        "winlogon_non_default",
        "permissions",
        "extension_version",
        "update_url",
        "firefox_unsigned",
        "policy_force_installed",
        "sideloaded_or_unpacked",
    ] {
        let bv = base.metadata.get(key);
        let cv = curr.metadata.get(key);
        if bv != cv {
            changes.push(FieldChange {
                field: format!("metadata.{key}"),
                before: bv.cloned(),
                after: cv.cloned(),
            });
            if matches!(
                key,
                "service_dll"
                    | "failure_command"
                    | "account"
                    | "principal_user"
                    | "run_level"
                    | "com_clsid"
                    | "com_hkcu_override"
                    | "global_flag"
                    | "reporting_mode"
                    | "winlogon_hkcu_override"
                    | "winlogon_non_default"
                    | "permissions"
                    | "update_url"
                    | "firefox_unsigned"
                    | "policy_force_installed"
            ) {
                hints.push(RiskHint::new(
                    "DIFF_SECURITY_METADATA_CHANGED",
                    RiskLevel::High,
                    format!("Security-sensitive field '{key}' modified"),
                    format!("Attribute '{key}' changed from {bv:?} to {cv:?}."),
                    mitre,
                ));
            }
        }
    }

    hints.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.code.cmp(&b.code))
    });
    hints.dedup_by(|a, b| a.code == b.code);

    (changes, hints)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FileEvidence, SignatureInfo};
    use tempfile::TempDir;

    fn sample_entry(
        name: &str,
        hash: &str,
        sig: SignatureStatus,
        pub_name: Option<&str>,
    ) -> PersistenceEntry {
        let mut e = PersistenceEntry::new(
            Category::RunKeys,
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            name,
        );
        e.command = Some(format!(r"C:\Program Files\App\{name}.exe"));
        e.target_path = Some(format!(r"C:\Program Files\App\{name}.exe"));
        e.evidence = Some(FileEvidence {
            path: format!(r"C:\Program Files\App\{name}.exe"),
            exists: true,
            size_bytes: Some(1000),
            sha256: Some(hash.to_string()),
            created_at: None,
            modified_at: None,
            age_days: Some(30),
            signature: SignatureInfo {
                status: sig,
                publisher: pub_name.map(ToOwned::to_owned),
                issuer: None,
                is_microsoft: false,
                catalog_path: None,
                error_detail: None,
            },
        });
        e
    }

    #[test]
    fn detects_added_changed_removed_and_signature_degradation() {
        let now = Utc::now();
        let base = ScanSnapshot::new(
            now,
            "WORKSTATION-01",
            "windows",
            "alice",
            "live",
            Category::all().to_vec(),
            vec![
                sample_entry("AppA", "1111", SignatureStatus::Valid, Some("Vendor A")),
                sample_entry("AppB", "2222", SignatureStatus::Valid, Some("Vendor B")),
                sample_entry("OldApp", "3333", SignatureStatus::Valid, Some("Old Corp")),
            ],
            vec![],
        );

        let curr = ScanSnapshot::new(
            now,
            "WORKSTATION-01",
            "windows",
            "alice",
            "live",
            Category::all().to_vec(),
            vec![
                // Unchanged
                sample_entry("AppA", "1111", SignatureStatus::Valid, Some("Vendor A")),
                // Tampered binary: hash changed + signature degraded Valid -> Invalid!
                sample_entry("AppB", "9999", SignatureStatus::Invalid, None),
                // Brand new entry
                sample_entry("NewDropper", "dead", SignatureStatus::Unsigned, None),
            ],
            vec![],
        );

        let report = diff_snapshots(&base, &curr, false);
        assert_eq!(report.summary.added, 1);
        assert_eq!(report.summary.changed, 1);
        assert_eq!(report.summary.removed, 1);
        assert_eq!(report.summary.unchanged, 1);
        assert_eq!(report.items.len(), 3);

        let changed = report
            .items
            .iter()
            .find(|i| i.kind == DiffKind::Changed)
            .unwrap();
        assert_eq!(changed.name, "AppB");
        assert_eq!(changed.effective_risk, RiskLevel::Critical);
        assert!(changed
            .diff_risk_hints
            .iter()
            .any(|h| h.code == "DIFF_SIGNATURE_DEGRADED"));
        assert!(changed
            .diff_risk_hints
            .iter()
            .any(|h| h.code == "DIFF_HASH_CHANGED"));
    }

    #[test]
    fn round_trips_snapshot_json_and_validates_schema() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("baseline.json");
        let snap = ScanSnapshot::new(
            Utc::now(),
            "HOST1",
            "windows",
            "admin",
            "live",
            Category::all().to_vec(),
            vec![sample_entry(
                "AppA",
                "abcd",
                SignatureStatus::Valid,
                Some("Vendor"),
            )],
            vec![],
        );

        save_snapshot(&path, &snap).unwrap();
        let loaded = load_snapshot(&path).unwrap();
        assert_eq!(loaded.hostname, "HOST1");
        assert_eq!(loaded.entries.len(), 1);
        assert!(loaded.read_only);
    }

    #[test]
    fn diffs_privilege_com_and_ifeo_metadata_and_preserves_duplicate_ids() {
        let now = Utc::now();
        let mut base_task = PersistenceEntry::new(Category::ScheduledTasks, r"\Custom", "Updater");
        base_task
            .metadata
            .insert("principal_user".to_string(), r"CORP\User".to_string());
        base_task
            .metadata
            .insert("run_level".to_string(), "LeastPrivilege".to_string());
        base_task
            .metadata
            .insert("com_clsid".to_string(), "{1111}".to_string());
        base_task
            .metadata
            .insert("account".to_string(), "LocalService".to_string());
        base_task
            .metadata
            .insert("global_flag".to_string(), "0x0".to_string());
        base_task
            .metadata
            .insert("reporting_mode".to_string(), "0x0".to_string());

        let mut curr_task = base_task.clone();
        curr_task
            .metadata
            .insert("principal_user".to_string(), "S-1-5-18".to_string());
        curr_task
            .metadata
            .insert("run_level".to_string(), "HighestAvailable".to_string());
        curr_task
            .metadata
            .insert("com_clsid".to_string(), "{9999}".to_string());
        curr_task
            .metadata
            .insert("account".to_string(), "LocalSystem".to_string());
        curr_task
            .metadata
            .insert("global_flag".to_string(), "0x200".to_string());
        curr_task
            .metadata
            .insert("reporting_mode".to_string(), "0x1".to_string());

        let base = ScanSnapshot::new(
            now,
            "H",
            "windows",
            "u",
            "live",
            vec![Category::ScheduledTasks],
            vec![base_task.clone(), base_task],
            vec![],
        );
        let curr = ScanSnapshot::new(
            now,
            "H",
            "windows",
            "u",
            "live",
            vec![Category::ScheduledTasks],
            vec![curr_task.clone(), curr_task],
            vec![],
        );

        let report = diff_snapshots(&base, &curr, false);
        assert_eq!(
            report.summary.changed, 2,
            "both duplicate-ID entries must be preserved and diffed"
        );
        let fields: Vec<&str> = report.items[0]
            .field_changes
            .iter()
            .map(|c| c.field.as_str())
            .collect();
        for expected in [
            "metadata.principal_user",
            "metadata.run_level",
            "metadata.com_clsid",
            "metadata.account",
            "metadata.global_flag",
            "metadata.reporting_mode",
        ] {
            assert!(
                fields.contains(&expected),
                "missing diff for {expected}: {fields:?}"
            );
        }
        assert!(report.items[0]
            .diff_risk_hints
            .iter()
            .any(|h| h.code == "DIFF_SECURITY_METADATA_CHANGED"));
    }
}
