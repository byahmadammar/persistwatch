//! Read-only collector for Windows auto-start services and `svchost.exe`
//! `Parameters\ServiceDll` definitions under `HKLM\SYSTEM\CurrentControlSet\Services`.

use crate::collectors::{Collector, CollectorContext, CollectorOutput};
use crate::model::{Category, CollectorWarning, PersistenceEntry};
use crate::path_util::{file_name_lower, normalize_windows_path, parse_command_line};
use crate::registry::{format_reg_path, RegHive, RegReadResult, RegView};

const SERVICES_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services";

/// Read-only collector for Windows auto-start services and boot/system drivers.
#[derive(Debug, Default, Clone, Copy)]
pub struct ServicesCollector;

impl Collector for ServicesCollector {
    fn category(&self) -> Category {
        Category::Services
    }

    fn collect(&self, ctx: &CollectorContext<'_>) -> CollectorOutput {
        let mut out = CollectorOutput::default();
        let base_loc = format_reg_path(RegHive::Hklm, SERVICES_SUBKEY);

        let service_names = match ctx.registry.enum_subkeys(
            RegHive::Hklm,
            SERVICES_SUBKEY,
            RegView::View64,
        ) {
            RegReadResult::Ok(names) => names,
            RegReadResult::NotFound => return out,
            RegReadResult::AccessDenied => {
                out.warnings.push(CollectorWarning {
                    category: Category::Services,
                    location: base_loc,
                    message: "Access denied enumerating Windows Services registry key".to_string(),
                });
                return out;
            }
            RegReadResult::UnsupportedPlatform => {
                out.warnings.push(CollectorWarning {
                    category: Category::Services,
                    location: base_loc,
                    message: "Live Windows Services enumeration requires Windows (use --demo or --offline-root on non-Windows hosts)".to_string(),
                });
                return out;
            }
            RegReadResult::OfflineUnavailable => {
                out.warnings.push(CollectorWarning {
                    category: Category::Services,
                    location: base_loc,
                    message: "Live host Windows Registry hives were intentionally skipped in --offline-root mode".to_string(),
                });
                return out;
            }
            RegReadResult::Error(msg) => {
                out.warnings.push(CollectorWarning {
                    category: Category::Services,
                    location: base_loc,
                    message: msg,
                });
                return out;
            }
        };

        for svc_name in service_names {
            let svc_key = format!(r"{SERVICES_SUBKEY}\{svc_name}");
            let svc_loc = format_reg_path(RegHive::Hklm, &svc_key);

            let start_val =
                match ctx
                    .registry
                    .get_value(RegHive::Hklm, &svc_key, "Start", RegView::View64)
                {
                    RegReadResult::Ok(v) => v.as_dword(),
                    RegReadResult::AccessDenied => {
                        out.warnings.push(CollectorWarning {
                            category: Category::Services,
                            location: svc_loc,
                            message: "Access denied reading service configuration".to_string(),
                        });
                        continue;
                    }
                    _ => None,
                };

            let Some(start) = start_val else {
                continue;
            };

            let failure_command = ctx
                .registry
                .get_value(RegHive::Hklm, &svc_key, "FailureCommand", RegView::View64)
                .into_string()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            // Check TriggerInfo subkey (Windows Trigger-Started Services launch automatically
            // on boot/network/USB/firewall events even when Start = 3 Manual).
            let trigger_key = format!(r"{svc_key}\TriggerInfo");
            let has_trigger_info =
                match ctx
                    .registry
                    .enum_subkeys(RegHive::Hklm, &trigger_key, RegView::View64)
                {
                    RegReadResult::Ok(subs) if !subs.is_empty() => true,
                    _ => matches!(
                        ctx.registry
                            .enum_values(RegHive::Hklm, &trigger_key, RegView::View64),
                        RegReadResult::Ok(vals) if !vals.is_empty()
                    ),
                };

            // Start values: 0 = Boot, 1 = System, 2 = Auto, 3 = Manual, 4 = Disabled.
            let is_auto = start <= 2;
            let is_trigger_start = start == 3 && has_trigger_info;
            let is_manual_failure_cmd = start == 3 && failure_command.is_some();
            if !is_auto
                && !is_trigger_start
                && !is_manual_failure_cmd
                && !ctx.config.include_disabled
            {
                continue;
            }

            let svc_type = ctx
                .registry
                .get_value(RegHive::Hklm, &svc_key, "Type", RegView::View64)
                .into_dword();

            let mut image_path =
                match ctx
                    .registry
                    .get_value(RegHive::Hklm, &svc_key, "ImagePath", RegView::View64)
                {
                    RegReadResult::Ok(v) => v
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned),
                    _ => None,
                };

            // Check Parameters\ServiceDll for svchost-hosted DLL services.
            let params_key = format!(r"{svc_key}\Parameters");
            let service_dll = match ctx.registry.get_value(
                RegHive::Hklm,
                &params_key,
                "ServiceDll",
                RegView::View64,
            ) {
                RegReadResult::Ok(v) => v
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned),
                _ => None,
            };

            // Kernel (0x01) and File System (0x02) drivers may omit ImagePath; Windows
            // loads `%SystemRoot%\System32\drivers\<service_name>.sys` by default.
            let mut synthesized_driver = false;
            if image_path.is_none()
                && service_dll.is_none()
                && svc_type.is_some_and(|t| matches!(t & 0xFF, 0x01 | 0x02))
            {
                let sys_root = ctx.env.system_root().trim_end_matches(['\\', '/']);
                image_path = Some(format!(r"{sys_root}\System32\drivers\{svc_name}.sys"));
                synthesized_driver = true;
            }

            if image_path.is_none() && service_dll.is_none() && failure_command.is_none() {
                continue;
            }

            let delayed = ctx
                .registry
                .get_value(RegHive::Hklm, &svc_key, "DelayedAutostart", RegView::View64)
                .into_dword()
                .unwrap_or(0)
                == 1;
            let display_name = ctx
                .registry
                .get_value(RegHive::Hklm, &svc_key, "DisplayName", RegView::View64)
                .into_string();
            let object_name = ctx
                .registry
                .get_value(RegHive::Hklm, &svc_key, "ObjectName", RegView::View64)
                .into_string();

            let start_mode = match (start, delayed, has_trigger_info) {
                (0, _, _) => "Boot",
                (1, _, _) => "System",
                (2, true, _) => "Auto (Delayed)",
                (2, false, _) => "Auto",
                (3, _, true) => "Manual (Trigger Start)",
                (3, _, false) => "Manual",
                (4, _, _) => "Disabled",
                _ => "Unknown",
            };

            if image_path.is_some() || service_dll.is_some() {
                let mut entry = PersistenceEntry::new(Category::Services, &svc_loc, &svc_name);
                entry.enabled = start != 4;
                entry
                    .metadata
                    .insert("start_mode".to_string(), start_mode.to_string());
                if has_trigger_info {
                    entry
                        .metadata
                        .insert("trigger_start".to_string(), "true".to_string());
                }
                if synthesized_driver {
                    entry
                        .metadata
                        .insert("synthesized_driver_path".to_string(), "true".to_string());
                }
                if let Some(t) = svc_type {
                    entry.metadata.insert(
                        "service_type".to_string(),
                        describe_service_type(t).to_string(),
                    );
                }
                if let Some(ref dn) = display_name {
                    entry
                        .metadata
                        .insert("display_name".to_string(), dn.clone());
                }
                if let Some(ref obj) = object_name {
                    entry.metadata.insert("account".to_string(), obj.clone());
                }
                if let Some(ref fc) = failure_command {
                    entry
                        .metadata
                        .insert("failure_command".to_string(), fc.clone());
                }

                if let Some(raw_img) = image_path {
                    let parsed = parse_command_line(&raw_img, ctx.env);
                    entry.command = Some(parsed.raw);
                    entry.arguments = parsed.arguments;

                    let is_svchost = file_name_lower(&parsed.executable) == "svchost.exe";
                    if is_svchost {
                        if let Some(dll_raw) = &service_dll {
                            let norm_dll = normalize_windows_path(dll_raw, ctx.env);
                            entry
                                .metadata
                                .insert("host_executable".to_string(), parsed.executable);
                            entry
                                .metadata
                                .insert("service_dll".to_string(), norm_dll.clone());
                            entry.target_path = Some(norm_dll);
                        } else {
                            entry.target_path = Some(parsed.executable);
                        }
                    } else if let Some(hosted) = parsed.hosted_target {
                        entry
                            .metadata
                            .insert("host_executable".to_string(), parsed.executable);
                        entry.target_path = Some(hosted);
                    } else if !parsed.executable.is_empty() {
                        entry.target_path = Some(parsed.executable);
                    }
                } else if let Some(dll_raw) = service_dll {
                    let norm_dll = normalize_windows_path(&dll_raw, ctx.env);
                    entry.command = Some(norm_dll.clone());
                    entry
                        .metadata
                        .insert("service_dll".to_string(), norm_dll.clone());
                    entry.target_path = Some(norm_dll);
                }

                out.entries.push(entry);
            }

            // Emit a dedicated verifiable entry for `FailureCommand` so the recovery target
            // binary is hashed, Authenticode-verified, and path/LOLBin scored independently.
            if let Some(fc) = failure_command {
                let parsed_fc = parse_command_line(&fc, ctx.env);
                let mut fc_entry = PersistenceEntry::new(
                    Category::Services,
                    &svc_loc,
                    format!("{svc_name} [FailureCommand]"),
                );
                fc_entry.enabled = start != 4;
                fc_entry.command = Some(parsed_fc.raw);
                fc_entry.arguments = parsed_fc.arguments;
                if let Some(hosted) = parsed_fc.hosted_target {
                    fc_entry
                        .metadata
                        .insert("host_executable".to_string(), parsed_fc.executable);
                    fc_entry.target_path = Some(hosted);
                } else if !parsed_fc.executable.is_empty() {
                    fc_entry.target_path = Some(parsed_fc.executable);
                }
                fc_entry.metadata.insert("failure_command".to_string(), fc);
                fc_entry
                    .metadata
                    .insert("parent_service".to_string(), svc_name);
                fc_entry
                    .metadata
                    .insert("start_mode".to_string(), start_mode.to_string());
                if let Some(obj) = object_name {
                    fc_entry.metadata.insert("account".to_string(), obj);
                }
                out.entries.push(fc_entry);
            }
        }

        out
    }
}

fn describe_service_type(svc_type: u32) -> &'static str {
    match svc_type & 0xFF {
        0x01 => "Kernel Driver",
        0x02 => "File System Driver",
        0x10 => "Win32 Own Process",
        0x20 => "Win32 Share Process",
        0x50 | 0x60 => "User Service",
        _ => "Service",
    }
}

trait RegReadExt {
    fn into_dword(self) -> Option<u32>;
    fn into_string(self) -> Option<String>;
}

impl RegReadExt for RegReadResult<crate::registry::RegValue> {
    fn into_dword(self) -> Option<u32> {
        match self {
            RegReadResult::Ok(v) => v.as_dword(),
            _ => None,
        }
    }

    fn into_string(self) -> Option<String> {
        match self {
            RegReadResult::Ok(v) => v.as_str().map(ToOwned::to_owned),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::CollectorConfig;
    use crate::path_util::EnvMap;
    use crate::registry::{InMemoryRegistry, RegValue};

    #[test]
    fn collects_autostart_services_and_resolves_svchost_servicedll() {
        let mut reg = InMemoryRegistry::new();
        // Auto-start svchost service with ServiceDll
        reg.set_value(
            RegHive::Hklm,
            r"SYSTEM\CurrentControlSet\Services\TelemetrySvc",
            "Start",
            RegValue::Dword(2),
        );
        reg.set_value(
            RegHive::Hklm,
            r"SYSTEM\CurrentControlSet\Services\TelemetrySvc",
            "Type",
            RegValue::Dword(0x20),
        );
        reg.set_value(
            RegHive::Hklm,
            r"SYSTEM\CurrentControlSet\Services\TelemetrySvc",
            "DelayedAutostart",
            RegValue::Dword(1),
        );
        reg.set_value(
            RegHive::Hklm,
            r"SYSTEM\CurrentControlSet\Services\TelemetrySvc",
            "ImagePath",
            RegValue::ExpandString(r"%SystemRoot%\System32\svchost.exe -k netsvcs".to_string()),
        );
        reg.set_value(
            RegHive::Hklm,
            r"SYSTEM\CurrentControlSet\Services\TelemetrySvc\Parameters",
            "ServiceDll",
            RegValue::ExpandString(r"%ProgramData%\Custom\telemetry.dll".to_string()),
        );
        // Manual service should be skipped by default
        reg.set_value(
            RegHive::Hklm,
            r"SYSTEM\CurrentControlSet\Services\ManualSvc",
            "Start",
            RegValue::Dword(3),
        );
        reg.set_value(
            RegHive::Hklm,
            r"SYSTEM\CurrentControlSet\Services\ManualSvc",
            "ImagePath",
            RegValue::String(r"C:\Windows\System32\manual.exe".to_string()),
        );

        let mut env = EnvMap::default();
        env.insert("SystemRoot", r"C:\Windows");
        env.insert("ProgramData", r"C:\ProgramData");

        let cfg = CollectorConfig::default();
        let ctx = CollectorContext {
            registry: &reg,
            env: &env,
            config: &cfg,
        };

        let out = ServicesCollector.collect(&ctx);
        assert_eq!(out.entries.len(), 1);
        let svc = &out.entries[0];
        assert_eq!(svc.name, "TelemetrySvc");
        assert_eq!(
            svc.target_path.as_deref(),
            Some(r"C:\ProgramData\Custom\telemetry.dll")
        );
        assert_eq!(
            svc.metadata.get("start_mode").map(String::as_str),
            Some("Auto (Delayed)")
        );
    }

    #[test]
    fn synthesizes_driver_path_collects_trigger_start_and_emits_failure_command_entry() {
        let mut reg = InMemoryRegistry::new();

        // 1. Boot kernel driver with omitted ImagePath -> synthesize System32\drivers\<name>.sys
        reg.set_value(
            RegHive::Hklm,
            r"SYSTEM\CurrentControlSet\Services\RootkitDrv",
            "Start",
            RegValue::Dword(0),
        );
        reg.set_value(
            RegHive::Hklm,
            r"SYSTEM\CurrentControlSet\Services\RootkitDrv",
            "Type",
            RegValue::Dword(1),
        );

        // 2. Manual service (Start=3) with TriggerInfo subkey + FailureCommand
        reg.set_value(
            RegHive::Hklm,
            r"SYSTEM\CurrentControlSet\Services\TriggerSvc",
            "Start",
            RegValue::Dword(3),
        );
        reg.set_value(
            RegHive::Hklm,
            r"SYSTEM\CurrentControlSet\Services\TriggerSvc",
            "Type",
            RegValue::Dword(0x10),
        );
        reg.set_value(
            RegHive::Hklm,
            r"SYSTEM\CurrentControlSet\Services\TriggerSvc",
            "ImagePath",
            RegValue::String(r"C:\Program Files\App\trig.exe".to_string()),
        );
        reg.set_value(
            RegHive::Hklm,
            r"SYSTEM\CurrentControlSet\Services\TriggerSvc",
            "FailureCommand",
            RegValue::String(r"C:\Users\Public\recover.exe --beacon".to_string()),
        );
        reg.set_value(
            RegHive::Hklm,
            r"SYSTEM\CurrentControlSet\Services\TriggerSvc\TriggerInfo\0",
            "Type",
            RegValue::Dword(5),
        );

        let mut env = EnvMap::default();
        env.insert("SystemRoot", r"C:\Windows");
        let cfg = CollectorConfig::default();
        let ctx = CollectorContext {
            registry: &reg,
            env: &env,
            config: &cfg,
        };

        let out = ServicesCollector.collect(&ctx);
        assert_eq!(out.entries.len(), 3);

        let drv = out
            .entries
            .iter()
            .find(|e| e.name == "RootkitDrv")
            .expect("synthesized driver entry");
        assert_eq!(
            drv.target_path.as_deref(),
            Some(r"C:\Windows\System32\drivers\RootkitDrv.sys")
        );
        assert_eq!(
            drv.metadata
                .get("synthesized_driver_path")
                .map(String::as_str),
            Some("true")
        );

        let trig = out
            .entries
            .iter()
            .find(|e| e.name == "TriggerSvc")
            .expect("trigger-start manual service");
        assert_eq!(
            trig.metadata.get("start_mode").map(String::as_str),
            Some("Manual (Trigger Start)")
        );
        assert_eq!(
            trig.metadata.get("trigger_start").map(String::as_str),
            Some("true")
        );

        let fc = out
            .entries
            .iter()
            .find(|e| e.name == "TriggerSvc [FailureCommand]")
            .expect("dedicated FailureCommand entry");
        assert_eq!(
            fc.target_path.as_deref(),
            Some(r"C:\Users\Public\recover.exe")
        );
    }
}
