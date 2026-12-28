//! Core domain models for persistence entries, verification evidence, risk hints,
//! and scan snapshots.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::PersistWatchError;
use crate::safety::READ_ONLY_MODE;

/// Current JSON snapshot schema version.
pub const SCHEMA_VERSION: u32 = 1;

/// Supported Windows persistence and autostart categories in `PersistWatch` v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Registry Run, `RunOnce`, `RunOnceEx`, and `Policies\Explorer\Run` keys.
    RunKeys,
    /// Per-user and All Users Windows Startup folders.
    StartupFolders,
    /// Windows Task Scheduler XML definitions.
    ScheduledTasks,
    /// Auto-start Windows services and svchost `ServiceDll` entries.
    Services,
    /// Winlogon Shell, Userinit, Notify, and hijackable logon values.
    Winlogon,
    /// Image File Execution Options (Debugger, `GlobalFlag`/`SilentProcessExit`, `VerifierDlls`).
    Ifeo,
    /// Chromium-based (Chrome, Edge, Brave, Opera, Vivaldi) and Firefox browser extensions.
    BrowserExtensions,
}

impl Category {
    /// Returns all supported persistence categories in canonical display order.
    pub const fn all() -> &'static [Self] {
        &[
            Self::RunKeys,
            Self::StartupFolders,
            Self::ScheduledTasks,
            Self::Services,
            Self::Winlogon,
            Self::Ifeo,
            Self::BrowserExtensions,
        ]
    }

    /// Stable machine-readable identifier used in CLI flags and entry IDs.
    pub const fn cli_name(self) -> &'static str {
        match self {
            Self::RunKeys => "run-keys",
            Self::StartupFolders => "startup",
            Self::ScheduledTasks => "tasks",
            Self::Services => "services",
            Self::Winlogon => "winlogon",
            Self::Ifeo => "ifeo",
            Self::BrowserExtensions => "extensions",
        }
    }

    /// Human-readable category title.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::RunKeys => "Run / RunOnce Keys",
            Self::StartupFolders => "Startup Folders",
            Self::ScheduledTasks => "Scheduled Tasks",
            Self::Services => "Auto-Start Services",
            Self::Winlogon => "Winlogon",
            Self::Ifeo => "IFEO",
            Self::BrowserExtensions => "Browser Extensions",
        }
    }

    /// Compact label for TUI tables and tabs.
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::RunKeys => "RunKeys",
            Self::StartupFolders => "Startup",
            Self::ScheduledTasks => "Tasks",
            Self::Services => "Services",
            Self::Winlogon => "Winlogon",
            Self::Ifeo => "IFEO",
            Self::BrowserExtensions => "BrowserExt",
        }
    }

    /// Default MITRE ATT&CK technique ID associated with this category.
    pub const fn default_mitre(self) -> &'static str {
        match self {
            Self::RunKeys | Self::StartupFolders => "T1547.001",
            Self::ScheduledTasks => "T1053.005",
            Self::Services => "T1543.003",
            Self::Winlogon => "T1547.004",
            Self::Ifeo => "T1546.012",
            Self::BrowserExtensions => "T1176",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name())
    }
}

impl FromStr for Category {
    type Err = PersistWatchError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "run" | "run-keys" | "run_keys" | "runkeys" | "runonce" => Ok(Self::RunKeys),
            "startup" | "startup-folders" | "startup_folders" | "startupfolders" => {
                Ok(Self::StartupFolders)
            }
            "task" | "tasks" | "scheduled-tasks" | "scheduled_tasks" | "scheduledtasks" => {
                Ok(Self::ScheduledTasks)
            }
            "service" | "services" | "auto-services" => Ok(Self::Services),
            "winlogon" | "logon" => Ok(Self::Winlogon),
            "ifeo" | "image-file-execution-options" => Ok(Self::Ifeo),
            "ext" | "extensions" | "browser" | "browser-extensions" | "browser_extensions" => {
                Ok(Self::BrowserExtensions)
            }
            other => Err(PersistWatchError::InvalidValue {
                field: "category",
                value: other.to_string(),
            }),
        }
    }
}

/// Ordered heuristic severity level assigned to entries and individual risk hints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Clean,
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    /// Uppercase badge text for CLI tables, TUI badges, and HTML reports.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Clean => "CLEAN",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    /// Lowercase CSS/JSON identifier.
    pub const fn css_class(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for RiskLevel {
    type Err = PersistWatchError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "clean" | "info" | "none" => Ok(Self::Clean),
            "low" => Ok(Self::Low),
            "medium" | "med" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" | "crit" => Ok(Self::Critical),
            other => Err(PersistWatchError::InvalidValue {
                field: "risk_level",
                value: other.to_string(),
            }),
        }
    }
}

/// Actionable, explainable security finding attached to an entry or diff change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskHint {
    /// Machine-readable rule identifier (e.g., `SIG_INVALID`, `IFEO_DEBUGGER`).
    pub code: String,
    /// Severity level contributed by this finding.
    pub severity: RiskLevel,
    /// Concise finding headline.
    pub title: String,
    /// Detailed explanation and analyst guidance.
    pub description: String,
    /// Optional MITRE ATT&CK technique reference (e.g., `T1546.012`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_attack: Option<String>,
}

impl RiskHint {
    /// Constructs a new `RiskHint`.
    pub fn new(
        code: impl Into<String>,
        severity: RiskLevel,
        title: impl Into<String>,
        description: impl Into<String>,
        mitre_attack: Option<&str>,
    ) -> Self {
        Self {
            code: code.into(),
            severity,
            title: title.into(),
            description: description.into(),
            mitre_attack: mitre_attack.map(ToOwned::to_owned),
        }
    }
}

/// Authenticode verification state for a target binary or script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    /// Valid embedded Authenticode digital signature.
    Valid,
    /// Valid Windows catalog-verified Authenticode signature.
    CatalogSigned,
    /// Target file has no Authenticode or catalog signature.
    Unsigned,
    /// Cryptographic signature is invalid, tampered, or explicitly distrusted.
    Invalid,
    /// Signed by a certificate chaining to an untrusted/self-signed root.
    UntrustedRoot,
    /// Signing certificate has expired without a valid countersignature.
    Expired,
    /// Signing certificate has been revoked.
    Revoked,
    /// Target artifact type does not support Authenticode signing (e.g., JSON manifest).
    NotApplicable,
    /// Referenced target file does not exist on disk.
    MissingFile,
    /// Authenticode verification is unavailable on this non-Windows platform.
    UnsupportedPlatform,
    /// Verification encountered an OS or access error.
    Error,
}

impl SignatureStatus {
    /// Compact human-readable status badge.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Valid => "Valid",
            Self::CatalogSigned => "CatalogSigned",
            Self::Unsigned => "Unsigned",
            Self::Invalid => "Invalid",
            Self::UntrustedRoot => "UntrustedRoot",
            Self::Expired => "Expired",
            Self::Revoked => "Revoked",
            Self::NotApplicable => "N/A",
            Self::MissingFile => "MissingFile",
            Self::UnsupportedPlatform => "UnsupportedOS",
            Self::Error => "Error",
        }
    }

    /// Returns `true` if the binary has a trusted Authenticode or Windows catalog signature.
    pub const fn is_trusted(self) -> bool {
        matches!(self, Self::Valid | Self::CatalogSigned)
    }

    /// Returns `true` if the status represents an unsigned, invalid, untrusted, or errored state.
    pub const fn is_concerning(self) -> bool {
        matches!(
            self,
            Self::Unsigned
                | Self::Invalid
                | Self::UntrustedRoot
                | Self::Expired
                | Self::Revoked
                | Self::MissingFile
                | Self::Error
        )
    }
}

impl fmt::Display for SignatureStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Full Authenticode verification details including signer identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureInfo {
    pub status: SignatureStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default)]
    pub is_microsoft: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_detail: Option<String>,
}

impl SignatureInfo {
    /// Creates a `SignatureInfo` with only a status and no certificate metadata.
    pub const fn from_status(status: SignatureStatus) -> Self {
        Self {
            status,
            publisher: None,
            issuer: None,
            is_microsoft: false,
            catalog_path: None,
            error_detail: None,
        }
    }

    /// Helper to detect whether a certificate subject CN matches an exact first-party
    /// Microsoft code-signing publisher identity.
    ///
    /// Note: callers MUST combine this with `status.is_trusted()` and verified Microsoft
    /// Root CA chain validation rather than trusting the subject name alone.
    pub fn publisher_is_microsoft(publisher: &str) -> bool {
        let norm = publisher.trim().to_ascii_lowercase();
        matches!(
            norm.as_str(),
            "microsoft corporation"
                | "microsoft windows"
                | "microsoft windows publisher"
                | "microsoft windows hardware compatibility publisher"
                | "microsoft windows component publisher"
                | "microsoft windows early launch anti-malware publisher"
                | "microsoft"
        )
    }
}

/// Cryptographic and filesystem verification metadata for a persistence target file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEvidence {
    pub path: String,
    pub exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<DateTime<Utc>>,
    /// Age in whole days relative to the scan timestamp (derived from `modified_at`,
    /// falling back to `created_at`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_days: Option<i64>,
    pub signature: SignatureInfo,
}

/// A single discovered persistence or autostart mechanism entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceEntry {
    /// Deterministic unique identifier used for baseline snapshot comparison.
    pub id: String,
    pub category: Category,
    pub name: String,
    pub location: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<FileEvidence>,
    pub risk_level: RiskLevel,
    pub risk_score: u8,
    #[serde(default)]
    pub risk_hints: Vec<RiskHint>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

impl PersistenceEntry {
    /// Computes the canonical stable ID for a persistence entry.
    pub fn make_id(category: Category, location: &str, name: &str) -> String {
        format!(
            "{}::{}::{}",
            category.cli_name(),
            location.trim().to_ascii_lowercase(),
            name.trim().to_ascii_lowercase()
        )
    }

    /// Creates a new unverified entry with default `Clean` risk prior to enrichment.
    pub fn new(category: Category, location: impl Into<String>, name: impl Into<String>) -> Self {
        let location = location.into();
        let name = name.into();
        let id = Self::make_id(category, &location, &name);
        Self {
            id,
            category,
            name,
            location,
            command: None,
            arguments: None,
            target_path: None,
            enabled: true,
            evidence: None,
            risk_level: RiskLevel::Clean,
            risk_score: 0,
            risk_hints: Vec::new(),
            metadata: BTreeMap::new(),
        }
    }

    /// Returns the signature status if evidence is present.
    pub fn signature_status(&self) -> Option<SignatureStatus> {
        self.evidence.as_ref().map(|e| e.signature.status)
    }

    /// Returns the publisher name if present.
    pub fn publisher(&self) -> Option<&str> {
        self.evidence
            .as_ref()
            .and_then(|e| e.signature.publisher.as_deref())
    }

    /// Returns the SHA-256 hex digest if present.
    pub fn sha256(&self) -> Option<&str> {
        self.evidence.as_ref().and_then(|e| e.sha256.as_deref())
    }

    /// Returns file age in days if present.
    pub fn age_days(&self) -> Option<i64> {
        self.evidence.as_ref().and_then(|e| e.age_days)
    }
}

/// Non-fatal warning recorded during read-only collection (e.g., access denied on a subkey).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorWarning {
    pub category: Category,
    pub location: String,
    pub message: String,
}

/// Aggregate summary metrics computed over a scan snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSummary {
    pub total_entries: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub clean: usize,
    pub unsigned_or_untrusted: usize,
    pub missing_files: usize,
    pub warning_count: usize,
    pub by_category: BTreeMap<String, usize>,
}

impl ScanSummary {
    /// Computes summary metrics from a slice of entries and warnings.
    pub fn compute(entries: &[PersistenceEntry], warnings: &[CollectorWarning]) -> Self {
        let mut summary = Self {
            total_entries: entries.len(),
            warning_count: warnings.len(),
            ..Self::default()
        };

        for entry in entries {
            match entry.risk_level {
                RiskLevel::Critical => summary.critical += 1,
                RiskLevel::High => summary.high += 1,
                RiskLevel::Medium => summary.medium += 1,
                RiskLevel::Low => summary.low += 1,
                RiskLevel::Clean => summary.clean += 1,
            }

            *summary
                .by_category
                .entry(entry.category.cli_name().to_string())
                .or_insert(0) += 1;

            if let Some(ev) = &entry.evidence {
                if !ev.exists || ev.signature.status == SignatureStatus::MissingFile {
                    summary.missing_files += 1;
                } else if ev.signature.status.is_concerning() {
                    summary.unsigned_or_untrusted += 1;
                }
            }
        }

        summary
    }
}

/// Complete, versioned, read-only persistence audit snapshot suitable for JSON storage and diffing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSnapshot {
    pub schema_version: u32,
    pub tool_version: String,
    pub read_only: bool,
    pub captured_at: DateTime<Utc>,
    pub hostname: String,
    pub os: String,
    pub username: String,
    pub mode: String,
    pub collectors: Vec<Category>,
    pub summary: ScanSummary,
    pub entries: Vec<PersistenceEntry>,
    #[serde(default)]
    pub warnings: Vec<CollectorWarning>,
}

impl ScanSnapshot {
    /// Creates a new `ScanSnapshot`, sorting entries deterministically and computing summary counts.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        captured_at: DateTime<Utc>,
        hostname: impl Into<String>,
        os: impl Into<String>,
        username: impl Into<String>,
        mode: impl Into<String>,
        collectors: Vec<Category>,
        mut entries: Vec<PersistenceEntry>,
        warnings: Vec<CollectorWarning>,
    ) -> Self {
        // Deterministic ordering: highest risk first, then category, location, name.
        entries.sort_by(|a, b| {
            b.risk_level
                .cmp(&a.risk_level)
                .then_with(|| b.risk_score.cmp(&a.risk_score))
                .then_with(|| a.category.cmp(&b.category))
                .then_with(|| a.location.cmp(&b.location))
                .then_with(|| a.name.cmp(&b.name))
        });

        let summary = ScanSummary::compute(&entries, &warnings);

        Self {
            schema_version: SCHEMA_VERSION,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            read_only: READ_ONLY_MODE,
            captured_at,
            hostname: hostname.into(),
            os: os.into(),
            username: username.into(),
            mode: mode.into(),
            collectors,
            summary,
            entries,
            warnings,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_category_and_risk_level_aliases() {
        assert_eq!("run-keys".parse::<Category>().unwrap(), Category::RunKeys);
        assert_eq!("runonce".parse::<Category>().unwrap(), Category::RunKeys);
        assert_eq!(
            "startup".parse::<Category>().unwrap(),
            Category::StartupFolders
        );
        assert_eq!(
            "tasks".parse::<Category>().unwrap(),
            Category::ScheduledTasks
        );
        assert_eq!("services".parse::<Category>().unwrap(), Category::Services);
        assert_eq!("winlogon".parse::<Category>().unwrap(), Category::Winlogon);
        assert_eq!("ifeo".parse::<Category>().unwrap(), Category::Ifeo);
        assert_eq!(
            "extensions".parse::<Category>().unwrap(),
            Category::BrowserExtensions
        );
        assert!("bogus".parse::<Category>().is_err());

        assert_eq!("crit".parse::<RiskLevel>().unwrap(), RiskLevel::Critical);
        assert_eq!("med".parse::<RiskLevel>().unwrap(), RiskLevel::Medium);
        assert_eq!("clean".parse::<RiskLevel>().unwrap(), RiskLevel::Clean);
        assert!("bogus".parse::<RiskLevel>().is_err());
        assert!(RiskLevel::Critical > RiskLevel::High);
        assert!(RiskLevel::High > RiskLevel::Medium);
        assert!(RiskLevel::Medium > RiskLevel::Low);
        assert!(RiskLevel::Low > RiskLevel::Clean);
    }

    #[test]
    fn normalizes_entry_ids_and_detects_microsoft_publishers() {
        let id1 = PersistenceEntry::make_id(Category::RunKeys, r"HKLM\SOFTWARE\Run", "MyApp");
        let id2 = PersistenceEntry::make_id(Category::RunKeys, r"hklm\software\run ", " myapp ");
        assert_eq!(id1, id2);

        assert!(SignatureInfo::publisher_is_microsoft(
            "Microsoft Corporation"
        ));
        assert!(SignatureInfo::publisher_is_microsoft("Microsoft Windows"));
        assert!(!SignatureInfo::publisher_is_microsoft("Contoso Ltd."));
        assert!(!SignatureInfo::publisher_is_microsoft(
            "Fake Microsoft Corporation Evil Ltd"
        ));
        assert!(!SignatureInfo::publisher_is_microsoft(
            "Microsoft Windows Imposter"
        ));
    }
}
