//! Read-only persistence collectors for all 7 Windows autostart vectors.

pub mod browser_ext;
pub mod ifeo;
pub mod run_keys;
pub mod services;
pub mod startup;
pub mod tasks;
pub mod winlogon;

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::model::{Category, CollectorWarning, PersistenceEntry};
use crate::path_util::{map_to_offline_root, EnvMap};
use crate::registry::{RegHive, RegReadResult, RegValue, RegView, RegistryReader};

/// Configuration governing collector selection and read-only scan scope.
#[derive(Debug, Clone)]
pub struct CollectorConfig {
    /// Categories to collect (empty means all categories).
    pub categories: Vec<Category>,
    /// Whether to include disabled tasks / StartupApproved-disabled items.
    pub include_disabled: bool,
    /// Optional offline root directory (e.g., mounted image or test fixture).
    pub offline_root: Option<PathBuf>,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self {
            categories: Category::all().to_vec(),
            include_disabled: false,
            offline_root: None,
        }
    }
}

/// Strictly read-only execution context shared across all collectors.
pub struct CollectorContext<'a> {
    pub registry: &'a dyn RegistryReader,
    pub env: &'a EnvMap,
    pub config: &'a CollectorConfig,
}

impl CollectorContext<'_> {
    /// Resolves a Windows path to a local filesystem path, honoring `offline_root` when set.
    pub fn resolve_fs_path(&self, win_path: &str) -> PathBuf {
        if let Some(root) = &self.config.offline_root {
            map_to_offline_root(win_path, root)
        } else {
            PathBuf::from(win_path)
        }
    }

    /// Returns candidate Windows Startup folders `(scope_label, path)`, honoring
    /// Registry `User Shell Folders` and `Shell Folders` redirections first (to catch
    /// `T1547.001` Startup-folder hijacks) alongside the standard default paths.
    pub fn startup_folders(&self) -> Vec<(&'static str, PathBuf)> {
        let mut folders: Vec<(&'static str, PathBuf)> = Vec::new();
        let mut seen: Vec<String> = Vec::new();

        let mut push_unique = |scope: &'static str, path: PathBuf| {
            let key = path
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            if !key.is_empty() && !seen.contains(&key) {
                seen.push(key);
                folders.push((scope, path));
            }
        };

        // 1. Registry-configured per-user Startup folder (User Shell Folders -> Shell Folders)
        for subkey in [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
        ] {
            if let RegReadResult::Ok(val) =
                self.registry
                    .get_value(RegHive::Hkcu, subkey, "Startup", RegView::View64)
            {
                if let Some(raw) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    let expanded = self.env.expand(raw);
                    push_unique("User", self.resolve_fs_path(&expanded));
                    break;
                }
            }
        }
        if let Some(appdata) = self.env.get("APPDATA") {
            let p = PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup");
            push_unique("User", p);
        }

        // 2. Registry-configured All Users Startup folder (User Shell Folders -> Shell Folders)
        for subkey in [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
        ] {
            if let RegReadResult::Ok(val) =
                self.registry
                    .get_value(RegHive::Hklm, subkey, "Common Startup", RegView::View64)
            {
                if let Some(raw) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    let expanded = self.env.expand(raw);
                    push_unique("All Users", self.resolve_fs_path(&expanded));
                    break;
                }
            }
        }
        if let Some(progdata) = self.env.get("PROGRAMDATA") {
            let p = PathBuf::from(progdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup");
            push_unique("All Users", p);
        }

        folders
    }

    /// Returns the Windows Scheduled Tasks XML root directory.
    pub fn tasks_dir(&self) -> PathBuf {
        PathBuf::from(self.env.system_root())
            .join("System32")
            .join("Tasks")
    }
}

/// Result produced by a single collector run.
#[derive(Debug, Default)]
pub struct CollectorOutput {
    pub entries: Vec<PersistenceEntry>,
    pub warnings: Vec<CollectorWarning>,
}

/// Common interface implemented by every read-only persistence collector.
pub trait Collector: Send + Sync {
    fn category(&self) -> Category;
    fn collect(&self, ctx: &CollectorContext<'_>) -> CollectorOutput;
}

/// Returns all built-in collectors filtered by `categories`.
pub fn build_collectors(categories: &[Category]) -> Vec<Box<dyn Collector>> {
    let selected: Vec<Category> = if categories.is_empty() {
        Category::all().to_vec()
    } else {
        categories.to_vec()
    };

    let mut out: Vec<Box<dyn Collector>> = Vec::new();
    for cat in selected {
        let collector: Box<dyn Collector> = match cat {
            Category::RunKeys => Box::new(run_keys::RunKeysCollector),
            Category::StartupFolders => Box::new(startup::StartupFoldersCollector),
            Category::ScheduledTasks => Box::new(tasks::ScheduledTasksCollector),
            Category::Services => Box::new(services::ServicesCollector),
            Category::Winlogon => Box::new(winlogon::WinlogonCollector),
            Category::Ifeo => Box::new(ifeo::IfeoCollector),
            Category::BrowserExtensions => Box::new(browser_ext::BrowserExtensionsCollector),
        };
        out.push(collector);
    }
    out
}

/// Executes all requested collectors in order and aggregates entries + warnings.
pub fn run_collectors(ctx: &CollectorContext<'_>) -> CollectorOutput {
    let mut combined = CollectorOutput::default();
    for collector in build_collectors(&ctx.config.categories) {
        let mut res = collector.collect(ctx);
        combined.entries.append(&mut res.entries);
        combined.warnings.append(&mut res.warnings);
    }
    combined
}

/// Reads Windows `StartupApproved` binary state table from the Registry to determine
/// whether a Run key or Startup folder entry has been disabled by Task Manager.
///
/// Per Windows `StartupApproved` format, a 12-byte binary blob whose first byte is
/// `0x02` or `0x06` means enabled; odd values such as `0x03`, `0x07`, or `0x01`
/// indicate the entry is disabled.
pub(crate) fn read_startup_approved_disabled(
    registry: &dyn RegistryReader,
    hive: RegHive,
    subkey: &str,
    view: RegView,
) -> BTreeMap<String, bool> {
    let mut disabled = BTreeMap::new();
    if let RegReadResult::Ok(values) = registry.enum_values(hive, subkey, view) {
        for (name, val) in values {
            if let RegValue::Binary(bytes) = val {
                if let Some(&first) = bytes.first() {
                    let is_disabled = (first & 0x01) == 1;
                    disabled.insert(name.to_ascii_lowercase(), is_disabled);
                }
            }
        }
    }
    disabled
}
