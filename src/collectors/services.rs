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

            // Start values: 0 = Boot, 1 = System, 2 = Auto, 3 = Manual, 4 = Disabled.
            let is_auto = start <= 2;
            if !is_auto && !ctx.config.include_disabled {
                continue;
            }

            let image_path =
                match ctx
                    .registry
                    .get_value(RegHive::Hklm, &svc_key, "ImagePath", RegView::View64)
                {
                    RegReadResult::Ok(v) => v.as_str().map(ToOwned::to_owned),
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
                RegReadResult::Ok(v) => v.as_str().map(ToOwned::to_owned),
                _ => None,
            };

            if image_path.is_none() && service_dll.is_none() {
                continue;
            }

            let svc_type = ctx
                .registry
                .get_value(RegHive::Hklm, &svc_key, "Type", RegView::View64)
                .into_dword();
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
            let failure_command = ctx
                .registry
                .get_value(RegHive::Hklm, &svc_key, "FailureCommand", RegView::View64)
                .into_string();

            let mut entry = PersistenceEntry::new(Category::Services, &svc_loc, &svc_name);
            entry.enabled = start != 4;

            let start_mode = match (start, delayed) {
                (0, _) => "Boot",
                (1, _) => "System",
                (2, true) => "Auto (Delayed)",
                (2, false) => "Auto",
                (3, _) => "Manual",
                (4, _) => "Disabled",
                _ => "Unknown",
            };
            entry
                .metadata
                .insert("start_mode".to_string(), start_mode.to_string());
            if let Some(t) = svc_type {
                entry.metadata.insert(
                    "service_type".to_string(),
                    describe_service_type(t).to_string(),
                );
            }
            if let Some(dn) = display_name {
                entry.metadata.insert("display_name".to_string(), dn);
            }
            if let Some(obj) = object_name {
                entry.metadata.insert("account".to_string(), obj);
            }
            if let Some(fc) = failure_command.filter(|s| !s.trim().is_empty()) {
                entry.metadata.insert("failure_command".to_string(), fc);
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
}
