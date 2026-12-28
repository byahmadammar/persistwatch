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
                        if let Some(target) = parse_file_url_to_windows_path(&url, ctx.env) {
                            entry.target_path = Some(target);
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

/// Converts a `file:` URI (case-insensitive, with percent-encoding and UNC `file://host/share`
/// support) into a normalized Windows path.
fn parse_file_url_to_windows_path(url: &str, env: &crate::path_util::EnvMap) -> Option<String> {
    let trimmed = url.trim();
    if !trimmed
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case("file:"))
    {
        return None;
    }
    let rest = &trimmed[5..];
    let raw_win = if let Some(after_triple) = rest.strip_prefix("///") {
        percent_decode(after_triple).replace('/', "\\")
    } else if let Some(after_double) = rest.strip_prefix("//") {
        let decoded = percent_decode(after_double);
        if decoded
            .get(..10)
            .is_some_and(|p| p.eq_ignore_ascii_case("localhost/"))
        {
            decoded[10..].replace('/', "\\")
        } else if decoded.len() >= 2
            && decoded.as_bytes()[0].is_ascii_alphabetic()
            && decoded.as_bytes()[1] == b':'
        {
            decoded.replace('/', "\\")
        } else {
            format!(r"\\{}", decoded.replace('/', "\\"))
        }
    } else {
        percent_decode(rest.trim_start_matches('/')).replace('/', "\\")
    };

    let normalized = normalize_windows_path(&raw_win, env);
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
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

    #[test]
    fn follows_user_shell_folders_startup_redirection_and_decodes_file_urls() {
        use crate::registry::RegValue;

        let dir = TempDir::new().unwrap();
        let env = EnvMap::for_root(dir.path());

        let redirected = dir.path().join("Users/Public/EvilStartup");
        fs::create_dir_all(&redirected).unwrap();
        fs::write(
            redirected.join("local.url"),
            "[InternetShortcut]\r\nURL=FILE:///C:/Users/Public/my%20dropper.exe\r\n",
        )
        .unwrap();
        fs::write(
            redirected.join("unc.url"),
            "[InternetShortcut]\r\nURL=file://attacker.local/share/evil%20tool.exe\r\n",
        )
        .unwrap();

        let mut reg = InMemoryRegistry::new();
        reg.set_value(
            RegHive::Hkcu,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            "Startup",
            RegValue::ExpandString(r"C:\Users\Public\EvilStartup".to_string()),
        );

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

        let local = out.entries.iter().find(|e| e.name == "local.url").unwrap();
        assert_eq!(
            local.target_path.as_deref(),
            Some(r"C:\Users\Public\my dropper.exe")
        );

        let unc = out.entries.iter().find(|e| e.name == "unc.url").unwrap();
        assert_eq!(
            unc.target_path.as_deref(),
            Some(r"\\attacker.local\share\evil tool.exe")
        );
    }

    #[test]
    fn parse_file_url_handles_non_ascii_multibyte_boundaries_without_panicking() {
        let env = EnvMap::default();

        // Multi-byte UTF-8 spanning byte index 5 (scheme check).
        assert_eq!(parse_file_url_to_windows_path("مقالة", &env), None);

        // Multi-byte UTF-8 spanning byte index 10 (`localhost/` check).
        assert_eq!(
            parse_file_url_to_windows_path("file://server_🚀/share/a.exe", &env).as_deref(),
            Some(r"\\server_🚀\share\a.exe")
        );

        // Case-insensitive `file://LOCALHOST/` strips localhost cleanly.
        assert_eq!(
            parse_file_url_to_windows_path("FILE://LOCALHOST/C:/Users/Public/a.exe", &env)
                .as_deref(),
            Some(r"C:\Users\Public\a.exe")
        );
    }
}
