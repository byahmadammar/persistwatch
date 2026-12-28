//! Collector for per-user and All Users Windows Startup folders.
//!
//! Parses `.lnk` Shell Links and `.url` Internet Shortcuts strictly in read-only
//! mode without invoking Windows Shell COM APIs or launching targets.

use std::fs;
use std::path::Path;

use crate::collectors::{
    read_startup_approved_disabled, Collector, CollectorContext, CollectorOutput,
};
use crate::lnk::{parse_lnk_file, parse_url_shortcut_file};
use crate::model::{Category, CollectorWarning, PersistenceEntry};
use crate::path_util::{extension_lower, normalize_windows_path, parse_command_line};
use crate::registry::{RegHive, RegView};

/// Read-only collector for Windows Startup folders.
#[derive(Debug, Default, Clone, Copy)]
pub struct StartupFoldersCollector;

impl Collector for StartupFoldersCollector {
    fn category(&self) -> Category {
        Category::StartupFolders
    }

    fn collect(&self, ctx: &CollectorContext<'_>) -> CollectorOutput {
        let mut out = CollectorOutput::default();

        let user_disabled = read_startup_approved_disabled(
            ctx.registry,
            RegHive::Hkcu,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
            RegView::View64,
        );
        let common_disabled = read_startup_approved_disabled(
            ctx.registry,
            RegHive::Hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
            RegView::View64,
        );

        for (scope, folder) in ctx.startup_folders() {
            match fs::symlink_metadata(&folder) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    out.warnings.push(CollectorWarning {
                        category: Category::StartupFolders,
                        location: folder.display().to_string(),
                        message: format!("Unable to inspect Startup folder: {err}"),
                    });
                    continue;
                }
                Ok(_) => {}
            }

            let read_dir = match fs::read_dir(&folder) {
                Ok(rd) => rd,
                Err(err) => {
                    out.warnings.push(CollectorWarning {
                        category: Category::StartupFolders,
                        location: folder.display().to_string(),
                        message: format!("Unable to read Startup folder: {err}"),
                    });
                    continue;
                }
            };

            let disabled_map = if scope == "User" {
                &user_disabled
            } else {
                &common_disabled
            };

            for item in read_dir {
                let dir_entry = match item {
                    Ok(e) => e,
                    Err(err) => {
                        out.warnings.push(CollectorWarning {
                            category: Category::StartupFolders,
                            location: folder.display().to_string(),
                            message: format!("Unable to read Startup folder entry: {err}"),
                        });
                        continue;
                    }
                };
                let path = dir_entry.path();
                if path.is_dir() {
                    continue;
                }

                let file_name = dir_entry.file_name().to_string_lossy().into_owned();
                if file_name.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }

                let is_disabled = disabled_map
                    .get(&file_name.to_ascii_lowercase())
                    .copied()
                    .unwrap_or(false);
                if is_disabled && !ctx.config.include_disabled {
                    continue;
                }

                let entry = inspect_startup_item(
                    &folder,
                    &path,
                    &file_name,
                    scope,
                    !is_disabled,
                    ctx,
                    &mut out.warnings,
                );
                out.entries.push(entry);
            }
        }

        out
    }
}

fn inspect_startup_item(
    folder: &Path,
    file_path: &Path,
    file_name: &str,
    scope: &str,
    enabled: bool,
    ctx: &CollectorContext<'_>,
    warnings: &mut Vec<CollectorWarning>,
) -> PersistenceEntry {
    let location = folder.display().to_string();
    let mut entry = PersistenceEntry::new(Category::StartupFolders, &location, file_name);
    entry.enabled = enabled;
    entry
        .metadata
        .insert("startup_scope".to_string(), scope.to_string());
    entry
        .metadata
        .insert("startup_file".to_string(), file_path.display().to_string());

    match extension_lower(file_name).as_deref() {
        Some("lnk") => {
            entry
                .metadata
                .insert("item_type".to_string(), "Shortcut (.lnk)".to_string());
            match parse_lnk_file(file_path) {
                Ok(lnk) => {
                    if let Some(wd) = lnk.working_dir {
                        entry.metadata.insert("working_dir".to_string(), wd);
                    }
                    if let Some(desc) = lnk.description {
                        entry.metadata.insert("description".to_string(), desc);
                    }
                    if let Some(target_raw) = lnk.target_path {
                        let normalized = normalize_windows_path(&target_raw, ctx.env);
                        let full_cmd = match &lnk.arguments {
                            Some(args) => format!(r#""{normalized}" {args}"#),
                            None => normalized.clone(),
                        };
                        let parsed = parse_command_line(&full_cmd, ctx.env);
                        entry.command = Some(full_cmd);
                        entry.arguments = lnk.arguments;
                        if let Some(hosted) = parsed.hosted_target {
                            entry
                                .metadata
                                .insert("host_executable".to_string(), normalized);
                            entry.target_path = Some(hosted);
                        } else {
                            entry.target_path = Some(normalized);
                        }
                    } else {
                        entry.target_path = Some(file_path.display().to_string());
                    }
                }
                Err(err) => {
                    warnings.push(CollectorWarning {
                        category: Category::StartupFolders,
                        location: file_path.display().to_string(),
                        message: format!("Could not parse .lnk shortcut: {err}"),
                    });
                    entry.target_path = Some(file_path.display().to_string());
                }
            }
        }
        Some("url") => {
            entry.metadata.insert(
                "item_type".to_string(),
                "Internet Shortcut (.url)".to_string(),
            );
            match parse_url_shortcut_file(file_path) {
                Ok(url_info) => {
                    if let Some(url) = url_info.url {
                        entry.command = Some(url.clone());
                        if let Some(local) = url.strip_prefix("file:///") {
                            entry.target_path =
                                Some(normalize_windows_path(&local.replace('/', "\\"), ctx.env));
                        } else {
                            entry.target_path = Some(file_path.display().to_string());
                        }
                    } else {
                        entry.target_path = Some(file_path.display().to_string());
                    }
                    if let Some(icon) = url_info.icon_file {
                        entry.metadata.insert("icon_file".to_string(), icon);
                    }
                }
                Err(err) => {
                    warnings.push(CollectorWarning {
                        category: Category::StartupFolders,
                        location: file_path.display().to_string(),
                        message: format!("Could not parse .url shortcut: {err}"),
                    });
                    entry.target_path = Some(file_path.display().to_string());
                }
            }
        }
        _ => {
            entry
                .metadata
                .insert("item_type".to_string(), "Direct File".to_string());
            let path_str = file_path.display().to_string();
            entry.command = Some(path_str.clone());
            entry.target_path = Some(path_str);
        }
    }

    entry
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::collectors::CollectorConfig;
    use crate::lnk::tests::build_test_lnk;
    use crate::path_util::EnvMap;
    use crate::registry::InMemoryRegistry;
    use tempfile::TempDir;

    #[test]
    fn collects_lnk_script_and_ignores_desktop_ini() {
        let dir = TempDir::new().unwrap();
        let env = EnvMap::for_root(dir.path());

        let user_startup = PathBuf::from(env.get("APPDATA").unwrap())
            .join("Microsoft/Windows/Start Menu/Programs/Startup");
        fs::create_dir_all(&user_startup).unwrap();

        fs::write(user_startup.join("desktop.ini"), "[.ShellClassInfo]\n").unwrap();
        fs::write(user_startup.join("sync.bat"), "@echo off\n").unwrap();
        fs::write(
            user_startup.join("Agent.lnk"),
            build_test_lnk(
                r"C:\Users\Public\agent.exe",
                Some(r"C:\Users\Public"),
                Some("--hidden"),
            ),
        )
        .unwrap();

        let reg = InMemoryRegistry::new();
        let cfg = CollectorConfig {
            offline_root: Some(dir.path().to_path_buf()),
            ..CollectorConfig::default()
        };
        let ctx = CollectorContext {
            registry: &reg,
            env: &env,
            config: &cfg,
        };

        let out = StartupFoldersCollector.collect(&ctx);
        assert_eq!(out.warnings, []);
        assert_eq!(out.entries.len(), 2);

        let lnk_entry = out.entries.iter().find(|e| e.name == "Agent.lnk").unwrap();
        assert_eq!(
            lnk_entry.target_path.as_deref(),
            Some(r"C:\Users\Public\agent.exe")
        );
        assert_eq!(lnk_entry.arguments.as_deref(), Some("--hidden"));
    }
}
