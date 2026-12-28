//! Collector for Windows Registry `Run`, `RunOnce`, `RunOnceEx`, and
//! `Policies\Explorer\Run` keys across HKLM, HKCU, and `WOW6432Node`.

use crate::collectors::{
    read_startup_approved_disabled, Collector, CollectorContext, CollectorOutput,
};
use crate::model::{Category, CollectorWarning, PersistenceEntry};
use crate::path_util::{normalize_windows_path, parse_command_line, strip_runonce_prefix};
use crate::registry::{format_reg_path, RegHive, RegReadResult, RegView};

/// Standard Run / `RunOnce` registry locations to audit in read-only mode.
struct RunKeySpec {
    hive: RegHive,
    subkey: &'static str,
    view: RegView,
    kind: &'static str,
    approved_subkey: Option<&'static str>,
    is_runonce: bool,
    has_subkey_entries: bool,
}

const RUN_KEY_SPECS: &[RunKeySpec] = &[
    RunKeySpec {
        hive: RegHive::Hklm,
        subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        view: RegView::View64,
        kind: "Run",
        approved_subkey: Some(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        ),
        is_runonce: false,
        has_subkey_entries: false,
    },
    RunKeySpec {
        hive: RegHive::Hklm,
        subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        view: RegView::View64,
        kind: "RunOnce",
        approved_subkey: None,
        is_runonce: true,
        has_subkey_entries: false,
    },
    RunKeySpec {
        hive: RegHive::Hklm,
        subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx",
        view: RegView::View64,
        kind: "RunOnceEx",
        approved_subkey: None,
        is_runonce: true,
        has_subkey_entries: true,
    },
    RunKeySpec {
        hive: RegHive::Hklm,
        subkey: r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        view: RegView::View64,
        kind: "Run (WOW64)",
        approved_subkey: Some(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
        ),
        is_runonce: false,
        has_subkey_entries: false,
    },
    RunKeySpec {
        hive: RegHive::Hklm,
        subkey: r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        view: RegView::View64,
        kind: "RunOnce (WOW64)",
        approved_subkey: None,
        is_runonce: true,
        has_subkey_entries: false,
    },
    RunKeySpec {
        hive: RegHive::Hklm,
        subkey: r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx",
        view: RegView::View64,
        kind: "RunOnceEx (WOW64)",
        approved_subkey: None,
        is_runonce: true,
        has_subkey_entries: true,
    },
    RunKeySpec {
        hive: RegHive::Hkcu,
        subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        view: RegView::View64,
        kind: "Run",
        approved_subkey: Some(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        ),
        is_runonce: false,
        has_subkey_entries: false,
    },
    RunKeySpec {
        hive: RegHive::Hkcu,
        subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        view: RegView::View64,
        kind: "RunOnce",
        approved_subkey: None,
        is_runonce: true,
        has_subkey_entries: false,
    },
    RunKeySpec {
        hive: RegHive::Hklm,
        subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        view: RegView::View64,
        kind: "Policy Run",
        approved_subkey: None,
        is_runonce: false,
        has_subkey_entries: false,
    },
    RunKeySpec {
        hive: RegHive::Hkcu,
        subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        view: RegView::View64,
        kind: "Policy Run",
        approved_subkey: None,
        is_runonce: false,
        has_subkey_entries: false,
    },
];

/// Read-only collector for Registry Run and `RunOnce` keys.
#[derive(Debug, Default, Clone, Copy)]
pub struct RunKeysCollector;

impl Collector for RunKeysCollector {
    fn category(&self) -> Category {
        Category::RunKeys
    }

    fn collect(&self, ctx: &CollectorContext<'_>) -> CollectorOutput {
        let mut out = CollectorOutput::default();

        for spec in RUN_KEY_SPECS {
            let location = format_reg_path(spec.hive, spec.subkey);
            let disabled_map = spec
                .approved_subkey
                .map(|sub| read_startup_approved_disabled(ctx.registry, spec.hive, sub, spec.view))
                .unwrap_or_default();

            match ctx.registry.enum_values(spec.hive, spec.subkey, spec.view) {
                RegReadResult::Ok(values) => {
                    for (val_name, val_data) in values {
                        let Some(raw_cmd) = val_data.as_str() else {
                            continue;
                        };
                        let raw_cmd = raw_cmd.trim();
                        if raw_cmd.is_empty() {
                            continue;
                        }
                        if val_name.is_empty() && spec.has_subkey_entries {
                            // RunOnceEx default value is typically a UI title, not a command.
                            continue;
                        }

                        let (clean_name, defer_delete, safe_mode) = if spec.is_runonce {
                            strip_runonce_prefix(&val_name)
                        } else {
                            (val_name.as_str(), false, false)
                        };

                        let is_disabled = disabled_map
                            .get(&val_name.to_ascii_lowercase())
                            .copied()
                            .unwrap_or(false);

                        if is_disabled && !ctx.config.include_disabled {
                            continue;
                        }

                        let entry = build_run_entry(
                            &location,
                            clean_name,
                            &val_name,
                            raw_cmd,
                            spec.hive.short_name(),
                            spec.kind,
                            !is_disabled,
                            defer_delete,
                            safe_mode,
                            ctx,
                        );
                        out.entries.push(entry);
                    }
                }
                RegReadResult::NotFound => {}
                RegReadResult::AccessDenied => {
                    out.warnings.push(CollectorWarning {
                        category: Category::RunKeys,
                        location: location.clone(),
                        message: "Access denied while reading registry key".to_string(),
                    });
                }
                RegReadResult::UnsupportedPlatform => {
                    out.warnings.push(CollectorWarning {
                        category: Category::RunKeys,
                        location: location.clone(),
                        message: "Live Windows Registry enumeration requires Windows (use --demo or --offline-root on non-Windows hosts)".to_string(),
                    });
                    break;
                }
                RegReadResult::OfflineUnavailable => {
                    out.warnings.push(CollectorWarning {
                        category: Category::RunKeys,
                        location: location.clone(),
                        message: "Live host Windows Registry hives were intentionally skipped in --offline-root mode".to_string(),
                    });
                    break;
                }
                RegReadResult::Error(msg) => {
                    out.warnings.push(CollectorWarning {
                        category: Category::RunKeys,
                        location: location.clone(),
                        message: msg,
                    });
                }
            }

            if spec.has_subkey_entries {
                if let RegReadResult::Ok(subkeys) =
                    ctx.registry.enum_subkeys(spec.hive, spec.subkey, spec.view)
                {
                    for child in subkeys {
                        let child_subkey = format!(r"{}\{child}", spec.subkey);
                        let child_loc = format_reg_path(spec.hive, &child_subkey);
                        if let RegReadResult::Ok(child_vals) =
                            ctx.registry
                                .enum_values(spec.hive, &child_subkey, spec.view)
                        {
                            for (val_name, val_data) in child_vals {
                                if val_name.is_empty() {
                                    // Subkey default value is the section title in RunOnceEx.
                                    continue;
                                }
                                let Some(raw_cmd) = val_data.as_str() else {
                                    continue;
                                };
                                let trimmed = raw_cmd.trim();
                                if trimmed.is_empty() {
                                    continue;
                                }
                                // RunOnceEx syntax:
                                // - `||cmd.exe /c ...` (leading `||`): shell command execution
                                // - `dll.dll|ExportName[|args]` (no leading `|`): LoadLibrary + GetProcAddress
                                let entry = if trimmed.starts_with('|') {
                                    let normalized_cmd = trimmed.trim_start_matches('|').trim();
                                    if normalized_cmd.is_empty() {
                                        continue;
                                    }
                                    build_run_entry(
                                        &child_loc,
                                        &val_name,
                                        &val_name,
                                        normalized_cmd,
                                        spec.hive.short_name(),
                                        spec.kind,
                                        true,
                                        false,
                                        false,
                                        ctx,
                                    )
                                } else if let Some((dll_part, export_part)) =
                                    trimmed.split_once('|')
                                {
                                    let dll_clean = dll_part.trim();
                                    if dll_clean.is_empty() {
                                        continue;
                                    }
                                    let norm_dll = normalize_windows_path(dll_clean, ctx.env);
                                    let mut entry = PersistenceEntry::new(
                                        Category::RunKeys,
                                        &child_loc,
                                        &val_name,
                                    );
                                    entry.command = Some(trimmed.to_string());
                                    entry.target_path = Some(norm_dll);
                                    let export_clean = export_part.trim();
                                    if !export_clean.is_empty() {
                                        entry.arguments = Some(export_clean.to_string());
                                        entry.metadata.insert(
                                            "runonceex_dll_export".to_string(),
                                            export_clean.to_string(),
                                        );
                                    }
                                    entry.metadata.insert(
                                        "registry_hive".to_string(),
                                        spec.hive.short_name().to_string(),
                                    );
                                    entry
                                        .metadata
                                        .insert("key_kind".to_string(), spec.kind.to_string());
                                    entry
                                } else {
                                    build_run_entry(
                                        &child_loc,
                                        &val_name,
                                        &val_name,
                                        trimmed,
                                        spec.hive.short_name(),
                                        spec.kind,
                                        true,
                                        false,
                                        false,
                                        ctx,
                                    )
                                };
                                out.entries.push(entry);
                            }
                        }
                    }
                }
            }
        }

        out
    }
}

#[allow(clippy::too_many_arguments)]
fn build_run_entry(
    location: &str,
    display_name: &str,
    raw_value_name: &str,
    raw_cmd: &str,
    hive_name: &str,
    kind: &str,
    enabled: bool,
    defer_delete: bool,
    safe_mode: bool,
    ctx: &CollectorContext<'_>,
) -> PersistenceEntry {
    let parsed = parse_command_line(raw_cmd, ctx.env);
    let mut entry = PersistenceEntry::new(Category::RunKeys, location, raw_value_name);
    entry.name = display_name.to_string();
    entry.command = Some(parsed.raw);
    entry.arguments = parsed.arguments;
    entry.enabled = enabled;

    if let Some(hosted) = parsed.hosted_target {
        entry
            .metadata
            .insert("host_executable".to_string(), parsed.executable);
        entry.target_path = Some(hosted);
    } else if !parsed.executable.is_empty() {
        entry.target_path = Some(parsed.executable);
    }

    entry
        .metadata
        .insert("registry_hive".to_string(), hive_name.to_string());
    entry
        .metadata
        .insert("key_kind".to_string(), kind.to_string());
    if raw_value_name != display_name {
        entry
            .metadata
            .insert("raw_value_name".to_string(), raw_value_name.to_string());
    }
    if defer_delete {
        entry
            .metadata
            .insert("runonce_defer_delete".to_string(), "true".to_string());
    }
    if safe_mode {
        entry
            .metadata
            .insert("runonce_safe_mode".to_string(), "true".to_string());
    }

    entry
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::CollectorConfig;
    use crate::path_util::EnvMap;
    use crate::registry::{InMemoryRegistry, RegValue};

    #[test]
    fn collects_hklm_hkcu_wow64_and_runonce_entries() {
        let mut reg = InMemoryRegistry::new();
        reg.set_value(
            RegHive::Hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "SecurityHealth",
            RegValue::ExpandString(r"%SystemRoot%\System32\SecurityHealthSystray.exe".to_string()),
        );
        reg.set_value(
            RegHive::Hkcu,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            "!Updater",
            RegValue::String(r#"rundll32.exe "C:\Users\Public\payload.dll",Run"#.to_string()),
        );
        reg.set_value(
            RegHive::Hklm,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            "DisabledTool",
            RegValue::String(r"C:\Program Files (x86)\Tool\tool.exe".to_string()),
        );
        // Mark DisabledTool as disabled in StartupApproved\Run32 (first byte 0x03 = disabled)
        reg.set_value(
            RegHive::Hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
            "DisabledTool",
            RegValue::Binary(vec![0x03, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0]),
        );

        let mut env = EnvMap::default();
        env.insert("SystemRoot", r"C:\Windows");
        let cfg = CollectorConfig::default();
        let ctx = CollectorContext {
            registry: &reg,
            env: &env,
            config: &cfg,
        };

        let out = RunKeysCollector.collect(&ctx);
        assert_eq!(out.warnings, []);
        assert_eq!(out.entries.len(), 2);

        let updater = out.entries.iter().find(|e| e.name == "Updater").unwrap();
        assert_eq!(
            updater.target_path.as_deref(),
            Some(r"C:\Users\Public\payload.dll")
        );
        assert_eq!(
            updater
                .metadata
                .get("runonce_defer_delete")
                .map(String::as_str),
            Some("true")
        );

        // With include_disabled = true, DisabledTool appears with enabled == false.
        let cfg_all = CollectorConfig {
            include_disabled: true,
            ..CollectorConfig::default()
        };
        let ctx_all = CollectorContext {
            registry: &reg,
            env: &env,
            config: &cfg_all,
        };
        let out_all = RunKeysCollector.collect(&ctx_all);
        assert_eq!(out_all.entries.len(), 3);
        let disabled = out_all
            .entries
            .iter()
            .find(|e| e.name == "DisabledTool")
            .unwrap();
        assert!(!disabled.enabled);
    }

    #[test]
    fn parses_runonceex_dll_export_and_double_pipe_commands() {
        let mut reg = InMemoryRegistry::new();
        reg.set_value(
            RegHive::Hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0001",
            "DllPersist",
            RegValue::String(r"C:\Users\Public\evil.dll|DllRegisterServer".to_string()),
        );
        reg.set_value(
            RegHive::Hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0001",
            "CmdPersist",
            RegValue::String(r"||cmd.exe /c C:\Users\Public\stage.bat".to_string()),
        );

        let mut env = EnvMap::default();
        env.insert("SystemRoot", r"C:\Windows");
        let cfg = CollectorConfig::default();
        let ctx = CollectorContext {
            registry: &reg,
            env: &env,
            config: &cfg,
        };

        let out = RunKeysCollector.collect(&ctx);
        assert_eq!(out.entries.len(), 2);

        let dll_entry = out
            .entries
            .iter()
            .find(|e| e.name == "DllPersist")
            .expect("RunOnceEx DLL entry");
        assert_eq!(
            dll_entry.target_path.as_deref(),
            Some(r"C:\Users\Public\evil.dll")
        );
        assert_eq!(
            dll_entry
                .metadata
                .get("runonceex_dll_export")
                .map(String::as_str),
            Some("DllRegisterServer")
        );

        let cmd_entry = out
            .entries
            .iter()
            .find(|e| e.name == "CmdPersist")
            .expect("RunOnceEx ||cmd entry");
        assert_eq!(
            cmd_entry.target_path.as_deref(),
            Some(r"C:\Users\Public\stage.bat")
        );
    }
}
