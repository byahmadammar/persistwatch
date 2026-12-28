//! Top-level read-only scan pipeline orchestrating collectors, file/Authenticode
//! verification, and heuristic risk evaluation.

use chrono::{DateTime, Utc};

use crate::collectors::{run_collectors, CollectorConfig, CollectorContext};
use crate::model::{Category, ScanSnapshot};
use crate::path_util::EnvMap;
use crate::registry::{system_registry, OfflineRegistryUnavailable, RegistryReader};
use crate::risk::evaluate_all;
use crate::verify::{DefaultFileVerifier, FileVerifier};

/// Metadata describing the host being audited.
#[derive(Debug, Clone)]
pub struct HostIdentity {
    pub hostname: String,
    pub os: String,
    pub username: String,
    pub mode: String,
}

impl HostIdentity {
    /// Detects host metadata from environment variables without executing subprocesses.
    pub fn detect(mode: impl Into<String>) -> Self {
        let hostname = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "unknown-host".to_string());
        let username = std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "unknown-user".to_string());
        let os = format!("{} ({})", std::env::consts::OS, std::env::consts::ARCH);
        Self {
            hostname,
            os,
            username,
            mode: mode.into(),
        }
    }

    /// Returns neutral host metadata for `--offline-root` audits so the analyst's
    /// own workstation hostname and username are never leaked into audited image reports.
    pub fn offline() -> Self {
        Self {
            hostname: "offline-image".to_string(),
            os: "windows (offline-root)".to_string(),
            username: "offline".to_string(),
            mode: "offline".to_string(),
        }
    }
}

/// Executes a full read-only persistence scan using custom providers (used by live
/// scans, offline-root scans, demo mode, and deterministic tests).
pub fn run_scan_with_providers(
    registry: &dyn RegistryReader,
    verifier: &dyn FileVerifier,
    env: &EnvMap,
    config: &CollectorConfig,
    host: &HostIdentity,
    scan_time: DateTime<Utc>,
) -> ScanSnapshot {
    let ctx = CollectorContext {
        registry,
        env,
        config,
    };

    let mut output = run_collectors(&ctx);

    for entry in &mut output.entries {
        if let Some(target) = entry.target_path.clone() {
            let fs_path = ctx.resolve_fs_path(&target);
            let evidence = verifier.verify(&target, &fs_path, scan_time);
            entry.evidence = Some(evidence);
        }
    }

    evaluate_all(&mut output.entries);

    let collectors = if config.categories.is_empty() {
        Category::all().to_vec()
    } else {
        config.categories.clone()
    };

    ScanSnapshot::new(
        scan_time,
        &host.hostname,
        &host.os,
        &host.username,
        &host.mode,
        collectors,
        output.entries,
        output.warnings,
    )
}

/// Executes a live (or offline-root) read-only persistence scan using native OS providers.
///
/// When `config.offline_root` is set, live host registry access (`WindowsRegistry`) is
/// never instantiated; instead [`OfflineRegistryUnavailable`] is bound so the analyst's
/// workstation hives are never contaminated into an offline image audit.
pub fn run_live_scan(config: &CollectorConfig) -> ScanSnapshot {
    let verifier = DefaultFileVerifier::new();
    let (registry, env, host): (Box<dyn RegistryReader>, EnvMap, HostIdentity) =
        match &config.offline_root {
            Some(root) => (
                Box::new(OfflineRegistryUnavailable),
                EnvMap::for_root(root),
                HostIdentity::offline(),
            ),
            None => (
                system_registry(),
                EnvMap::from_system(),
                HostIdentity::detect("live"),
            ),
        };

    run_scan_with_providers(
        registry.as_ref(),
        &verifier,
        &env,
        config,
        &host,
        Utc::now(),
    )
}
