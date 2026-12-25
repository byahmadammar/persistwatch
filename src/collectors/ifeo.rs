//! Read-only collector for Image File Execution Options (IFEO) persistence:
//! - `Debugger` hijacking (MITRE ATT&CK T1546.012)
//! - `GlobalFlag` (`0x200` `FLG_MONITOR_SILENT_PROCESS_EXIT`) paired with
//!   `SilentProcessExit\<target>\MonitorProcess`
//! - `VerifierDlls` DLL injection

use crate::collectors::{Collector, CollectorContext, CollectorOutput};
use crate::model::{Category, CollectorWarning, PersistenceEntry};
use crate::path_util::{normalize_windows_path, parse_command_line};
use crate::registry::{format_reg_path, RegHive, RegReadResult, RegView};

const IFEO_SUBKEYS: &[(&str, &str)] = &[
    (
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        "64-bit",
    ),
    (
        r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        "WOW64",
    ),
];

const SILENT_PROCESS_EXIT_SUBKEY: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit";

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

        for &(base_subkey, arch_label) in IFEO_SUBKEYS {
            let base_loc = format_reg_path(RegHive::Hklm, base_subkey);
            let subkeys = match ctx
                .registry
                .enum_subkeys(RegHive::Hklm, base_subkey, RegView::View64)
            {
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

                // 1. Classic IFEO Debugger hijack
                if let RegReadResult::Ok(val) = ctx.registry.get_value(
                    RegHive::Hklm,
                    &target_key,
                    "Debugger",
                    RegView::View64,
                ) {
                    if let Some(raw_dbg) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        let parsed = parse_command_line(raw_dbg, ctx.env);
                        let mut entry = PersistenceEntry::new(
                            Category::Ifeo,
                            &target_loc,
                            format!("{target_exe} [Debugger]"),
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
                        entry
                            .metadata
                            .insert("ifeo_target".to_string(), target_exe.clone());
                        entry
                            .metadata
                            .insert("ifeo_mechanism".to_string(), "Debugger".to_string());
                        entry
                            .metadata
                            .insert("architecture".to_string(), arch_label.to_string());
                        if is_accessibility {
                            entry.metadata.insert(
                                "ifeo_accessibility_target".to_string(),
                                "true".to_string(),
                            );
                        }
                        out.entries.push(entry);
                    }
                }

                // 2. GlobalFlag SilentProcessExit persistence
                if let RegReadResult::Ok(val) = ctx.registry.get_value(
                    RegHive::Hklm,
                    &target_key,
                    "GlobalFlag",
                    RegView::View64,
                ) {
                    if let Some(flags) = val.as_dword() {
                        if (flags & FLG_MONITOR_SILENT_PROCESS_EXIT) != 0 {
                            let spe_subkey = format!(r"{SILENT_PROCESS_EXIT_SUBKEY}\{target_exe}");
                            let monitor_raw = match ctx.registry.get_value(
                                RegHive::Hklm,
                                &spe_subkey,
                                "MonitorProcess",
                                RegView::View64,
                            ) {
                                RegReadResult::Ok(v) => v.as_str().map(ToOwned::to_owned),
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
                                &target_loc,
                                format!("{target_exe} [SilentProcessExit]"),
                            );
                            if let Some(raw_mon) = monitor_raw.filter(|s| !s.trim().is_empty()) {
                                let parsed = parse_command_line(&raw_mon, ctx.env);
                                entry.command = Some(parsed.raw);
                                entry.arguments = parsed.arguments;
                                entry.target_path = parsed.hosted_target.or_else(|| {
                                    (!parsed.executable.is_empty()).then_some(parsed.executable)
                                });
                            }
                            entry
                                .metadata
                                .insert("ifeo_target".to_string(), target_exe.clone());
                            entry.metadata.insert(
                                "ifeo_mechanism".to_string(),
                                "SilentProcessExit".to_string(),
                            );
                            entry
                                .metadata
                                .insert("global_flag".to_string(), format!("0x{flags:x}"));
                            if let Some(rm) = reporting_mode {
                                entry
                                    .metadata
                                    .insert("reporting_mode".to_string(), format!("0x{rm:x}"));
                            }
                            entry
                                .metadata
                                .insert("architecture".to_string(), arch_label.to_string());
                            out.entries.push(entry);
                        }
                    }
                }

                // 3. VerifierDlls DLL injection
                if let RegReadResult::Ok(val) = ctx.registry.get_value(
                    RegHive::Hklm,
                    &target_key,
                    "VerifierDlls",
                    RegView::View64,
                ) {
                    if let Some(raw_dlls) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        for dll in raw_dlls.split_whitespace() {
                            let norm = normalize_windows_path(dll, ctx.env);
                            let mut entry = PersistenceEntry::new(
                                Category::Ifeo,
                                &target_loc,
                                format!("{target_exe} [VerifierDlls: {dll}]"),
                            );
                            entry.command = Some(raw_dlls.to_string());
                            entry.target_path = Some(norm);
                            entry
                                .metadata
                                .insert("ifeo_target".to_string(), target_exe.clone());
                            entry
                                .metadata
                                .insert("ifeo_mechanism".to_string(), "VerifierDlls".to_string());
                            entry
                                .metadata
                                .insert("architecture".to_string(), arch_label.to_string());
                            out.entries.push(entry);
                        }
                    }
                }
            }
        }

        out
    }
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
}
