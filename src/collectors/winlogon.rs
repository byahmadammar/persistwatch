//! Read-only collector for Windows Winlogon persistence mechanisms:
//! `Shell`, `Userinit`, `VmApplet`, `Taskman`, `AppSetup`, `GinaDLL`, `UIHost`,
//! `System`, `MPNotify`, HKCU Winlogon overrides, and `Winlogon\Notify\*` DLLs.

use crate::collectors::{Collector, CollectorContext, CollectorOutput};
use crate::model::{Category, CollectorWarning, PersistenceEntry};
use crate::path_util::{
    file_name_lower, normalize_windows_path, parse_command_line, split_winlogon_entries,
};
use crate::registry::{format_reg_path, RegHive, RegReadResult, RegView};

const WINLOGON_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
const WINLOGON_WOW64_SUBKEY: &str =
    r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon";
const WINLOGON_NOTIFY_SUBKEY: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify";

const HKLM_WINLOGON_VALUES: &[&str] = &[
    "Shell", "Userinit", "VmApplet", "Taskman", "AppSetup", "GinaDLL", "UIHost", "System",
    "MPNotify",
];

const HKCU_WINLOGON_VALUES: &[&str] = &["Shell", "Userinit"];

/// Read-only collector for Winlogon persistence keys.
#[derive(Debug, Default, Clone, Copy)]
pub struct WinlogonCollector;

impl Collector for WinlogonCollector {
    fn category(&self) -> Category {
        Category::Winlogon
    }

    fn collect(&self, ctx: &CollectorContext<'_>) -> CollectorOutput {
        let mut out = CollectorOutput::default();
        let mut unsupported_warned = false;

        // 1. HKLM 64-bit Winlogon values
        collect_winlogon_key(
            RegHive::Hklm,
            WINLOGON_SUBKEY,
            HKLM_WINLOGON_VALUES,
            false,
            ctx,
            &mut out,
            &mut unsupported_warned,
        );

        if unsupported_warned {
            return out;
        }

        // 2. HKLM WOW6432Node Winlogon values (only non-default overrides if present)
        collect_winlogon_key(
            RegHive::Hklm,
            WINLOGON_WOW64_SUBKEY,
            &["Shell", "Userinit", "GinaDLL"],
            false,
            ctx,
            &mut out,
            &mut unsupported_warned,
        );

        // 3. HKCU Winlogon (any Shell or Userinit here is a user-level hijack!)
        collect_winlogon_key(
            RegHive::Hkcu,
            WINLOGON_SUBKEY,
            HKCU_WINLOGON_VALUES,
            true,
            ctx,
            &mut out,
            &mut unsupported_warned,
        );

        // 4. HKLM Winlogon\Notify\* DLL packages
        let notify_loc = format_reg_path(RegHive::Hklm, WINLOGON_NOTIFY_SUBKEY);
        match ctx
            .registry
            .enum_subkeys(RegHive::Hklm, WINLOGON_NOTIFY_SUBKEY, RegView::View64)
        {
            RegReadResult::Ok(subkeys) => {
                for pkg in subkeys {
                    let pkg_subkey = format!(r"{WINLOGON_NOTIFY_SUBKEY}\{pkg}");
                    let pkg_loc = format_reg_path(RegHive::Hklm, &pkg_subkey);
                    if let RegReadResult::Ok(val) = ctx.registry.get_value(
                        RegHive::Hklm,
                        &pkg_subkey,
                        "DllName",
                        RegView::View64,
                    ) {
                        if let Some(raw_dll) = val.as_str().map(str::trim).filter(|s| !s.is_empty())
                        {
                            let norm_dll = normalize_windows_path(raw_dll, ctx.env);
                            let mut entry =
                                PersistenceEntry::new(Category::Winlogon, &pkg_loc, &pkg);
                            entry.command = Some(raw_dll.to_string());
                            entry.target_path = Some(norm_dll);
                            entry.metadata.insert(
                                "winlogon_value".to_string(),
                                "Notify\\DllName".to_string(),
                            );
                            entry
                                .metadata
                                .insert("winlogon_non_default".to_string(), "true".to_string());
                            out.entries.push(entry);
                        }
                    }
                }
            }
            RegReadResult::AccessDenied => {
                out.warnings.push(CollectorWarning {
                    category: Category::Winlogon,
                    location: notify_loc,
                    message: "Access denied reading Winlogon\\Notify subkeys".to_string(),
                });
            }
            _ => {}
        }

        out
    }
}

fn collect_winlogon_key(
    hive: RegHive,
    subkey: &str,
    value_names: &[&str],
    is_hkcu_override: bool,
    ctx: &CollectorContext<'_>,
    out: &mut CollectorOutput,
    unsupported_warned: &mut bool,
) {
    let loc = format_reg_path(hive, subkey);
    for &val_name in value_names {
        match ctx
            .registry
            .get_value(hive, subkey, val_name, RegView::View64)
        {
            RegReadResult::Ok(val) => {
                let Some(raw) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                    continue;
                };

                let parts = if matches!(val_name, "Shell" | "Userinit") {
                    split_winlogon_entries(raw)
                } else {
                    vec![raw.to_string()]
                };

                let multi_count = parts.len();
                for (idx, part) in parts.into_iter().enumerate() {
                    let parsed = parse_command_line(&part, ctx.env);
                    let entry_name = if idx == 0 {
                        val_name.to_string()
                    } else {
                        format!("{val_name} [#{}]", idx + 1)
                    };

                    let mut entry = PersistenceEntry::new(Category::Winlogon, &loc, &entry_name);
                    entry.command = Some(part.clone());
                    entry.arguments = parsed.arguments;
                    if let Some(hosted) = parsed.hosted_target {
                        entry
                            .metadata
                            .insert("host_executable".to_string(), parsed.executable.clone());
                        entry.target_path = Some(hosted);
                    } else if !parsed.executable.is_empty() {
                        entry.target_path = Some(parsed.executable.clone());
                    }

                    entry
                        .metadata
                        .insert("winlogon_value".to_string(), val_name.to_string());
                    entry
                        .metadata
                        .insert("registry_hive".to_string(), hive.short_name().to_string());

                    let is_default = if is_hkcu_override {
                        false
                    } else {
                        is_standard_winlogon_item(
                            val_name,
                            &parsed.executable,
                            entry.arguments.as_deref(),
                            ctx.env.system_root(),
                        )
                    };

                    if is_hkcu_override {
                        entry
                            .metadata
                            .insert("winlogon_hkcu_override".to_string(), "true".to_string());
                    }
                    if !is_default {
                        entry
                            .metadata
                            .insert("winlogon_non_default".to_string(), "true".to_string());
                    }
                    if multi_count > 1 {
                        entry.metadata.insert(
                            "winlogon_chained_entries".to_string(),
                            multi_count.to_string(),
                        );
                    }

                    out.entries.push(entry);
                }
            }
            RegReadResult::NotFound => {}
            RegReadResult::AccessDenied => {
                out.warnings.push(CollectorWarning {
                    category: Category::Winlogon,
                    location: loc.clone(),
                    message: format!("Access denied reading Winlogon value '{val_name}'"),
                });
            }
            RegReadResult::UnsupportedPlatform => {
                if !*unsupported_warned {
                    *unsupported_warned = true;
                    out.warnings.push(CollectorWarning {
                        category: Category::Winlogon,
                        location: loc.clone(),
                        message: "Live Winlogon enumeration requires Windows (use --demo or --offline-root on non-Windows hosts)".to_string(),
                    });
                }
                return;
            }
            RegReadResult::OfflineUnavailable => {
                if !*unsupported_warned {
                    *unsupported_warned = true;
                    out.warnings.push(CollectorWarning {
                        category: Category::Winlogon,
                        location: loc.clone(),
                        message: "Live host Windows Registry hives were intentionally skipped in --offline-root mode".to_string(),
                    });
                }
                return;
            }
            RegReadResult::Error(msg) => {
                out.warnings.push(CollectorWarning {
                    category: Category::Winlogon,
                    location: loc.clone(),
                    message: msg,
                });
            }
        }
    }
}

fn is_standard_winlogon_item(
    value_name: &str,
    resolved_exe: &str,
    arguments: Option<&str>,
    system_root: &str,
) -> bool {
    let norm_root = system_root
        .trim_end_matches(['\\', '/'])
        .replace('/', "\\")
        .to_ascii_lowercase();
    let lower_exe = resolved_exe.replace('/', "\\").to_ascii_lowercase();
    let basename = file_name_lower(resolved_exe);
    let trimmed_args = arguments.map(str::trim).filter(|s| !s.is_empty());

    match value_name {
        "Shell" => {
            trimmed_args.is_none()
                && basename == "explorer.exe"
                && lower_exe == format!(r"{norm_root}\explorer.exe")
        }
        "Userinit" => {
            trimmed_args.is_none()
                && basename == "userinit.exe"
                && lower_exe == format!(r"{norm_root}\system32\userinit.exe")
        }
        "UIHost" => {
            trimmed_args.is_none()
                && basename == "logonui.exe"
                && lower_exe == format!(r"{norm_root}\system32\logonui.exe")
        }
        "System" => {
            trimmed_args.is_none()
                && basename == "lsass.exe"
                && lower_exe == format!(r"{norm_root}\system32\lsass.exe")
        }
        "VmApplet" => is_standard_vm_applet(&lower_exe, trimmed_args, &norm_root),
        _ => false,
    }
}

fn is_standard_vm_applet(lower_exe: &str, arguments: Option<&str>, norm_root: &str) -> bool {
    let Some(raw_args) = arguments else {
        return false;
    };
    let norm_args: String = raw_args
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();

    if lower_exe == format!(r"{norm_root}\system32\rundll32.exe") {
        let stripped = norm_args.replace('"', "");
        let sys32_shell32 = format!(r"{norm_root}\system32\shell32.dll");
        return stripped == "shell32,control_rundll sysdm.cpl"
            || stripped == "shell32.dll,control_rundll sysdm.cpl"
            || stripped == format!("{sys32_shell32},control_rundll sysdm.cpl");
    }
    if lower_exe == format!(r"{norm_root}\system32\control.exe") {
        let stripped = norm_args.replace('"', "");
        return stripped == "sysdm.cpl";
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::CollectorConfig;
    use crate::path_util::EnvMap;
    use crate::registry::{InMemoryRegistry, RegValue};

    #[test]
    fn detects_standard_and_hijacked_winlogon_entries() {
        let mut reg = InMemoryRegistry::new();
        reg.set_value(
            RegHive::Hklm,
            WINLOGON_SUBKEY,
            "Shell",
            RegValue::String("explorer.exe".to_string()),
        );
        reg.set_value(
            RegHive::Hklm,
            WINLOGON_SUBKEY,
            "Userinit",
            RegValue::String(
                r"C:\Windows\system32\userinit.exe, C:\Users\Public\backdoor.exe,".to_string(),
            ),
        );
        reg.set_value(
            RegHive::Hkcu,
            WINLOGON_SUBKEY,
            "Shell",
            RegValue::String(r"C:\Users\Alice\AppData\Local\shell_hijack.exe".to_string()),
        );
        reg.set_value(
            RegHive::Hklm,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify\CustomPkg",
            "DllName",
            RegValue::String(r"C:\ProgramData\notify.dll".to_string()),
        );

        let mut env = EnvMap::default();
        env.insert("SystemRoot", r"C:\Windows");
        let cfg = CollectorConfig::default();
        let ctx = CollectorContext {
            registry: &reg,
            env: &env,
            config: &cfg,
        };

        let out = WinlogonCollector.collect(&ctx);
        assert_eq!(out.entries.len(), 5);

        let shell = out
            .entries
            .iter()
            .find(|e| e.location.starts_with("HKLM") && e.name == "Shell")
            .unwrap();
        assert!(!shell.metadata.contains_key("winlogon_non_default"));

        let backdoor = out
            .entries
            .iter()
            .find(|e| e.target_path.as_deref() == Some(r"C:\Users\Public\backdoor.exe"))
            .unwrap();
        assert_eq!(
            backdoor
                .metadata
                .get("winlogon_non_default")
                .map(String::as_str),
            Some("true")
        );

        let hkcu = out
            .entries
            .iter()
            .find(|e| e.location.starts_with("HKCU"))
            .unwrap();
        assert_eq!(
            hkcu.metadata
                .get("winlogon_hkcu_override")
                .map(String::as_str),
            Some("true")
        );
    }

    #[test]
    fn flags_non_system32_winlogon_helpers_and_injected_arguments() {
        let mut reg = InMemoryRegistry::new();
        reg.set_value(
            RegHive::Hklm,
            WINLOGON_SUBKEY,
            "Shell",
            RegValue::String(r"explorer.exe C:\Temp\evil.exe".to_string()),
        );
        reg.set_value(
            RegHive::Hklm,
            WINLOGON_SUBKEY,
            "Userinit",
            RegValue::String(r"C:\Windows\System32\userinit.exe /extra".to_string()),
        );
        reg.set_value(
            RegHive::Hklm,
            WINLOGON_SUBKEY,
            "UIHost",
            RegValue::String(r"C:\Users\Public\logonui.exe".to_string()),
        );
        reg.set_value(
            RegHive::Hklm,
            WINLOGON_SUBKEY,
            "System",
            RegValue::String(r"C:\Users\Public\lsass.exe".to_string()),
        );
        reg.set_value(
            RegHive::Hklm,
            WINLOGON_SUBKEY,
            "VmApplet",
            RegValue::String(r"rundll32.exe C:\Users\Public\evil.dll,Run".to_string()),
        );

        let mut env = EnvMap::default();
        env.insert("SystemRoot", r"C:\Windows");
        let cfg = CollectorConfig::default();
        let ctx = CollectorContext {
            registry: &reg,
            env: &env,
            config: &cfg,
        };

        let out = WinlogonCollector.collect(&ctx);
        assert_eq!(out.entries.len(), 5);
        for entry in &out.entries {
            assert_eq!(
                entry
                    .metadata
                    .get("winlogon_non_default")
                    .map(String::as_str),
                Some("true"),
                "expected winlogon_non_default on {}",
                entry.name
            );
        }

        // Default VmApplet must NOT be flagged non-default.
        assert!(is_standard_winlogon_item(
            "VmApplet",
            r"C:\Windows\System32\rundll32.exe",
            Some(r#"shell32,Control_RunDLL "sysdm.cpl""#),
            r"C:\Windows",
        ));
        assert!(is_standard_winlogon_item(
            "UIHost",
            r"C:\Windows\System32\logonui.exe",
            None,
            r"C:\Windows",
        ));
    }
}
