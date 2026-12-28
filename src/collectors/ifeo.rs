//! Read-only collector for Image File Execution Options (IFEO) persistence:
//! - `Debugger` hijacking (MITRE ATT&CK T1546.012)
//! - `GlobalFlag` (`0x200` `FLG_MONITOR_SILENT_PROCESS_EXIT`) paired with
//!   `SilentProcessExit\<target>\MonitorProcess`
//! - `VerifierDlls` DLL injection

use crate::collectors::{Collector, CollectorContext, CollectorOutput};
use crate::model::{Category, CollectorWarning, PersistenceEntry};
use crate::path_util::{normalize_windows_path, parse_command_line, tokenize_args};
use crate::registry::{format_reg_path, RegHive, RegReadResult, RegView};

const IFEO_SUBKEYS: &[(&str, &str, &str)] = &[
    (
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit",
        "64-bit",
    ),
    (
        r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\SilentProcessExit",
        "WOW64",
    ),
];

/// `GlobalFlag` bit enabling Silent Process Exit monitoring (`FLG_MONITOR_SILENT_PROCESS_EXIT`).
const FLG_MONITOR_SILENT_PROCESS_EXIT: u32 = 0x0000_0200;

/// Windows accessibility binaries frequently abused for lock-screen SYSTEM backdoors via IFEO.
pub const ACCESSIBILITY_TARGETS: &[&str] = &[
    "sethc.exe",
    "utilman.exe",
    "osk.exe",
    "magnify.exe",
    "narrator.exe",
    "displayswitch.exe",
    "atbroker.exe",
];

/// Read-only collector for IFEO persistence entries.
#[derive(Debug, Default, Clone, Copy)]
pub struct IfeoCollector;

impl Collector for IfeoCollector {
    fn category(&self) -> Category {
        Category::Ifeo
    }

    fn collect(&self, ctx: &CollectorContext<'_>) -> CollectorOutput {
        let mut out = CollectorOutput::default();

        for &(base_subkey, spe_base_subkey, arch_label) in IFEO_SUBKEYS {
            let base_loc = format_reg_path(RegHive::Hklm, base_subkey);
            let subkeys = match ctx.registry.enum_subkeys(
                RegHive::Hklm,
                base_subkey,
                RegView::View64,
            ) {
                RegReadResult::Ok(keys) => keys,
                RegReadResult::NotFound => continue,
                RegReadResult::AccessDenied => {
                    out.warnings.push(CollectorWarning {
                        category: Category::Ifeo,
                        location: base_loc,
                        message: "Access denied enumerating IFEO registry key".to_string(),
                    });
                    continue;
                }
                RegReadResult::UnsupportedPlatform => {
                    out.warnings.push(CollectorWarning {
                        category: Category::Ifeo,
                        location: base_loc,
                        message: "Live IFEO enumeration requires Windows (use --demo or --offline-root on non-Windows hosts)".to_string(),
                    });
                    break;
                }
                RegReadResult::OfflineUnavailable => {
                    out.warnings.push(CollectorWarning {
                        category: Category::Ifeo,
                        location: base_loc,
                        message: "Live host Windows Registry hives were intentionally skipped in --offline-root mode".to_string(),
                    });
                    break;
                }
                RegReadResult::Error(msg) => {
                    out.warnings.push(CollectorWarning {
                        category: Category::Ifeo,
                        location: base_loc,
                        message: msg,
                    });
                    continue;
                }
            };

            for target_exe in subkeys {
                let target_key = format!(r"{base_subkey}\{target_exe}");
                let target_loc = format_reg_path(RegHive::Hklm, &target_key);
                let is_accessibility = is_accessibility_binary(&target_exe);

                let denied = collect_ifeo_values(
                    ctx,
                    &target_key,
                    &target_loc,
                    &target_exe,
                    None,
                    spe_base_subkey,
                    arch_label,
                    is_accessibility,
                    &mut out,
                );
                if denied {
                    continue;
                }

                // 4. IFEO UseFilter path-filtered child subkeys (T1546.012 evasion):
                //    IFEO\<exe>\UseFilter = 1 with child subkeys like `0`, `1` containing
                //    `FilterFullPath` + `Debugger` / `GlobalFlag` / `VerifierDlls`.
                let use_filter = match ctx.registry.get_value(
                    RegHive::Hklm,
                    &target_key,
                    "UseFilter",
                    RegView::View64,
                ) {
                    RegReadResult::Ok(v) => v.as_dword().is_some_and(|f| f != 0),
                    RegReadResult::AccessDenied => {
                        out.warnings.push(CollectorWarning {
                            category: Category::Ifeo,
                            location: target_loc.clone(),
                            message: "Access denied reading IFEO UseFilter value".to_string(),
                        });
                        false
                    }
                    _ => false,
                };

                if use_filter {
                    match ctx
                        .registry
                        .enum_subkeys(RegHive::Hklm, &target_key, RegView::View64)
                    {
                        RegReadResult::Ok(filter_subkeys) => {
                            for child in filter_subkeys {
                                let child_key = format!(r"{target_key}\{child}");
                                let child_loc = format_reg_path(RegHive::Hklm, &child_key);
                                let filter_full_path = match ctx.registry.get_value(
                                    RegHive::Hklm,
                                    &child_key,
                                    "FilterFullPath",
                                    RegView::View64,
                                ) {
                                    RegReadResult::Ok(v) => v
                                        .as_str()
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty())
                                        .map(ToOwned::to_owned),
                                    RegReadResult::AccessDenied => {
                                        out.warnings.push(CollectorWarning {
                                            category: Category::Ifeo,
                                            location: child_loc.clone(),
                                            message: "Access denied reading IFEO UseFilter subkey"
                                                .to_string(),
                                        });
                                        continue;
                                    }
                                    _ => None,
                                };

                                collect_ifeo_values(
                                    ctx,
                                    &child_key,
                                    &child_loc,
                                    &target_exe,
                                    Some((child.as_str(), filter_full_path.as_deref())),
                                    spe_base_subkey,
                                    arch_label,
                                    is_accessibility,
                                    &mut out,
                                );
                            }
                        }
                        RegReadResult::AccessDenied => {
                            out.warnings.push(CollectorWarning {
                                category: Category::Ifeo,
                                location: target_loc,
                                message: "Access denied enumerating IFEO UseFilter subkeys"
                                    .to_string(),
                            });
                        }
                        _ => {}
                    }
                }
            }
        }

        out
    }
}

/// Inspects `Debugger`, `GlobalFlag`/`SilentProcessExit`, and `VerifierDlls` under a single
/// IFEO target key (or `UseFilter` child subkey). Returns `true` if access to the key itself
/// was denied so callers can skip redundant probes on the same locked key.
#[allow(clippy::too_many_arguments)]
fn collect_ifeo_values(
    ctx: &CollectorContext<'_>,
    target_key: &str,
    target_loc: &str,
    target_exe: &str,
    filter_ctx: Option<(&str, Option<&str>)>,
    spe_base_subkey: &str,
    arch_label: &str,
    is_accessibility: bool,
    out: &mut CollectorOutput,
) -> bool {
    let tag_prefix =
        filter_ctx.map_or_else(String::new, |(child, _)| format!("UseFilter/{child} "));

    let apply_common_meta = |entry: &mut PersistenceEntry, mechanism: &str| {
        entry
            .metadata
            .insert("ifeo_target".to_string(), target_exe.to_string());
        entry
            .metadata
            .insert("ifeo_mechanism".to_string(), mechanism.to_string());
        entry
            .metadata
            .insert("architecture".to_string(), arch_label.to_string());
        if is_accessibility {
            entry
                .metadata
                .insert("ifeo_accessibility_target".to_string(), "true".to_string());
        }
        if let Some((child, filter_path)) = filter_ctx {
            entry
                .metadata
                .insert("ifeo_use_filter".to_string(), "true".to_string());
            entry
                .metadata
                .insert("ifeo_filter_subkey".to_string(), child.to_string());
            if let Some(fp) = filter_path {
                entry
                    .metadata
                    .insert("filter_full_path".to_string(), fp.to_string());
            }
        }
    };

    // 1. Classic IFEO Debugger hijack
    match ctx
        .registry
        .get_value(RegHive::Hklm, target_key, "Debugger", RegView::View64)
    {
        RegReadResult::Ok(val) => {
            if let Some(raw_dbg) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                let parsed = parse_command_line(raw_dbg, ctx.env);
                let mut entry = PersistenceEntry::new(
                    Category::Ifeo,
                    target_loc,
                    format!("{target_exe} [{tag_prefix}Debugger]"),
                );
                entry.command = Some(parsed.raw);
                entry.arguments = parsed.arguments;
                if let Some(hosted) = parsed.hosted_target {
                    entry
                        .metadata
                        .insert("host_executable".to_string(), parsed.executable);
                    entry.target_path = Some(hosted);
                } else if !parsed.executable.is_empty() {
                    entry.target_path = Some(parsed.executable);
                }
                apply_common_meta(&mut entry, "Debugger");
                out.entries.push(entry);
            }
        }
        RegReadResult::AccessDenied => {
            out.warnings.push(CollectorWarning {
                category: Category::Ifeo,
                location: target_loc.to_string(),
                message: "Access denied reading IFEO target registry key".to_string(),
            });
            return true;
        }
        _ => {}
    }

    // 2. GlobalFlag SilentProcessExit persistence
    match ctx
        .registry
        .get_value(RegHive::Hklm, target_key, "GlobalFlag", RegView::View64)
    {
        RegReadResult::Ok(val) => {
            if let Some(flags) = val.as_dword() {
                if (flags & FLG_MONITOR_SILENT_PROCESS_EXIT) != 0 {
                    let spe_subkey = format!(r"{spe_base_subkey}\{target_exe}");
                    let spe_loc = format_reg_path(RegHive::Hklm, &spe_subkey);
                    let monitor_raw = match ctx.registry.get_value(
                        RegHive::Hklm,
                        &spe_subkey,
                        "MonitorProcess",
                        RegView::View64,
                    ) {
                        RegReadResult::Ok(v) => v.as_str().map(ToOwned::to_owned),
                        RegReadResult::AccessDenied => {
                            out.warnings.push(CollectorWarning {
                                category: Category::Ifeo,
                                location: spe_loc.clone(),
                                message: "Access denied reading SilentProcessExit MonitorProcess"
                                    .to_string(),
                            });
                            None
                        }
                        _ => None,
                    };
                    let reporting_mode = match ctx.registry.get_value(
                        RegHive::Hklm,
                        &spe_subkey,
                        "ReportingMode",
                        RegView::View64,
                    ) {
                        RegReadResult::Ok(v) => v.as_dword(),
                        _ => None,
                    };

                    let mut entry = PersistenceEntry::new(
                        Category::Ifeo,
                        target_loc,
                        format!("{target_exe} [{tag_prefix}SilentProcessExit]"),
                    );
                    if let Some(raw_mon) = monitor_raw.filter(|s| !s.trim().is_empty()) {
                        let parsed = parse_command_line(&raw_mon, ctx.env);
                        entry.command = Some(parsed.raw);
                        entry.arguments = parsed.arguments;
                        if let Some(hosted) = parsed.hosted_target {
                            entry
                                .metadata
                                .insert("host_executable".to_string(), parsed.executable);
                            entry.target_path = Some(hosted);
                        } else if !parsed.executable.is_empty() {
                            entry.target_path = Some(parsed.executable);
                        }
                    }
                    apply_common_meta(&mut entry, "SilentProcessExit");
                    entry
                        .metadata
                        .insert("global_flag".to_string(), format!("0x{flags:x}"));
                    if let Some(rm) = reporting_mode {
                        entry
                            .metadata
                            .insert("reporting_mode".to_string(), format!("0x{rm:x}"));
                    }
                    out.entries.push(entry);
                }
            }
        }
        RegReadResult::AccessDenied => {
            out.warnings.push(CollectorWarning {
                category: Category::Ifeo,
                location: target_loc.to_string(),
                message: "Access denied reading IFEO GlobalFlag value".to_string(),
            });
            return true;
        }
        _ => {}
    }

    // 3. VerifierDlls DLL injection (quote-aware tokenization so paths with spaces stay intact)
    match ctx
        .registry
        .get_value(RegHive::Hklm, target_key, "VerifierDlls", RegView::View64)
    {
        RegReadResult::Ok(val) => {
            if let Some(raw_dlls) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                for dll in tokenize_args(raw_dlls) {
                    let norm = normalize_windows_path(&dll, ctx.env);
                    let mut entry = PersistenceEntry::new(
                        Category::Ifeo,
                        target_loc,
                        format!("{target_exe} [{tag_prefix}VerifierDlls: {dll}]"),
                    );
                    entry.command = Some(raw_dlls.to_string());
                    entry.target_path = Some(norm);
                    apply_common_meta(&mut entry, "VerifierDlls");
                    out.entries.push(entry);
                }
            }
        }
        RegReadResult::AccessDenied => {
            out.warnings.push(CollectorWarning {
                category: Category::Ifeo,
                location: target_loc.to_string(),
                message: "Access denied reading IFEO VerifierDlls value".to_string(),
            });
            return true;
        }
        _ => {}
    }

    false
}

/// Returns `true` if `exe_name` matches a Windows accessibility binary often
/// abused for pre-logon SYSTEM backdoors via IFEO.
pub fn is_accessibility_binary(exe_name: &str) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    ACCESSIBILITY_TARGETS.contains(&lower.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::CollectorConfig;
    use crate::path_util::EnvMap;
    use crate::registry::{InMemoryRegistry, RegValue};

    #[test]
    fn collects_debugger_silent_process_exit_and_verifier_dlls() {
        let mut reg = InMemoryRegistry::new();
        reg.set_value(
            RegHive::Hklm,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe",
            "Debugger",
            RegValue::String(r"C:\Windows\System32\cmd.exe".to_string()),
        );
        reg.set_value(
            RegHive::Hklm,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe",
            "GlobalFlag",
            RegValue::Dword(0x200),
        );
        reg.set_value(
            RegHive::Hklm,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\notepad.exe",
            "ReportingMode",
            RegValue::Dword(1),
        );
        reg.set_value(
            RegHive::Hklm,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\notepad.exe",
            "MonitorProcess",
            RegValue::String(r"C:\Users\Public\implant.exe".to_string()),
        );

        let mut env = EnvMap::default();
        env.insert("SystemRoot", r"C:\Windows");
        let cfg = CollectorConfig::default();
        let ctx = CollectorContext {
            registry: &reg,
            env: &env,
            config: &cfg,
        };

        let out = IfeoCollector.collect(&ctx);
        assert_eq!(out.entries.len(), 2);

        let sethc = out
            .entries
            .iter()
            .find(|e| e.name.contains("sethc.exe"))
            .unwrap();
        assert_eq!(
            sethc
                .metadata
                .get("ifeo_accessibility_target")
                .map(String::as_str),
            Some("true")
        );

        let spe = out
            .entries
            .iter()
            .find(|e| e.name.contains("SilentProcessExit"))
            .unwrap();
        assert_eq!(
            spe.target_path.as_deref(),
            Some(r"C:\Users\Public\implant.exe")
        );
    }

    #[test]
    fn collects_use_filter_wow64_silent_exit_quoted_verifier_dlls_and_access_denied() {
        let mut reg = InMemoryRegistry::new();

        // 1. UseFilter child subkey on accessibility binary `utilman.exe`
        reg.set_value(
            RegHive::Hklm,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\utilman.exe",
            "UseFilter",
            RegValue::Dword(1),
        );
        reg.set_value(
            RegHive::Hklm,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\utilman.exe\0",
            "FilterFullPath",
            RegValue::String(r"C:\Windows\System32\utilman.exe".to_string()),
        );
        reg.set_value(
            RegHive::Hklm,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\utilman.exe\0",
            "Debugger",
            RegValue::String(r"C:\Users\Public\shell.exe".to_string()),
        );

        // 2. WOW64 SilentProcessExit paired with WOW6432Node SilentProcessExit + accessibility propagation
        reg.set_value(
            RegHive::Hklm,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\osk.exe",
            "GlobalFlag",
            RegValue::Dword(0x200),
        );
        reg.set_value(
            RegHive::Hklm,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\osk.exe",
            "MonitorProcess",
            RegValue::String(r"C:\Users\Public\wow64_monitor.exe".to_string()),
        );

        // 3. VerifierDlls with quoted path containing spaces
        reg.set_value(
            RegHive::Hklm,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\calc.exe",
            "VerifierDlls",
            RegValue::String(r#""C:\Program Files\My App\inject.dll" second.dll"#.to_string()),
        );

        // 4. AccessDenied on a locked IFEO target subkey
        reg.set_access_denied(
            RegHive::Hklm,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\locked.exe",
        );

        let mut env = EnvMap::default();
        env.insert("SystemRoot", r"C:\Windows");
        let cfg = CollectorConfig::default();
        let ctx = CollectorContext {
            registry: &reg,
            env: &env,
            config: &cfg,
        };

        let out = IfeoCollector.collect(&ctx);
        assert_eq!(out.entries.len(), 4);
        assert!(out
            .warnings
            .iter()
            .any(|w| w.location.contains("locked.exe") && w.message.contains("Access denied")));

        let uf = out
            .entries
            .iter()
            .find(|e| e.name.contains("UseFilter/0"))
            .expect("UseFilter entry");
        assert_eq!(
            uf.target_path.as_deref(),
            Some(r"C:\Users\Public\shell.exe")
        );
        assert_eq!(
            uf.metadata
                .get("ifeo_accessibility_target")
                .map(String::as_str),
            Some("true")
        );
        assert_eq!(
            uf.metadata.get("filter_full_path").map(String::as_str),
            Some(r"C:\Windows\System32\utilman.exe")
        );

        let wow_spe = out
            .entries
            .iter()
            .find(|e| e.name.contains("osk.exe"))
            .expect("WOW64 SilentProcessExit entry");
        assert_eq!(
            wow_spe.target_path.as_deref(),
            Some(r"C:\Users\Public\wow64_monitor.exe")
        );
        assert_eq!(
            wow_spe
                .metadata
                .get("ifeo_accessibility_target")
                .map(String::as_str),
            Some("true")
        );

        assert!(out
            .entries
            .iter()
            .any(|e| e.target_path.as_deref() == Some(r"C:\Program Files\My App\inject.dll")));
        assert!(out
            .entries
            .iter()
            .any(|e| e.target_path.as_deref() == Some(r"C:\Windows\System32\second.dll")));
    }
}
