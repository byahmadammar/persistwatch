//! Read-only collector for browser extension persistence across:
//! - Chromium-based browsers (Chrome, Microsoft Edge, Brave, Opera, Vivaldi)
//! - Registry external / policy force-installed Chromium extensions
//! - Mozilla Firefox profiles (`extensions.json`)

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::collectors::{Collector, CollectorContext, CollectorOutput};
use crate::model::{Category, CollectorWarning, PersistenceEntry};
use crate::registry::{format_reg_path, RegHive, RegReadResult, RegView};

/// Known Chromium-family browser User Data paths relative to `%LOCALAPPDATA%`.
const CHROMIUM_BROWSERS: &[(&str, &[&str])] = &[
    ("Google Chrome", &["Google", "Chrome", "User Data"]),
    ("Microsoft Edge", &["Microsoft", "Edge", "User Data"]),
    ("Brave", &["BraveSoftware", "Brave-Browser", "User Data"]),
    ("Vivaldi", &["Vivaldi", "User Data"]),
];

/// Registry locations for external / sideloaded Chromium extensions.
const REG_EXTERNAL_EXT_KEYS: &[(RegHive, &str, &str)] = &[
    (
        RegHive::Hklm,
        r"SOFTWARE\Google\Chrome\Extensions",
        "Google Chrome",
    ),
    (
        RegHive::Hklm,
        r"SOFTWARE\WOW6432Node\Google\Chrome\Extensions",
        "Google Chrome",
    ),
    (
        RegHive::Hkcu,
        r"SOFTWARE\Google\Chrome\Extensions",
        "Google Chrome",
    ),
    (
        RegHive::Hklm,
        r"SOFTWARE\Microsoft\Edge\Extensions",
        "Microsoft Edge",
    ),
    (
        RegHive::Hklm,
        r"SOFTWARE\WOW6432Node\Microsoft\Edge\Extensions",
        "Microsoft Edge",
    ),
    (
        RegHive::Hkcu,
        r"SOFTWARE\Microsoft\Edge\Extensions",
        "Microsoft Edge",
    ),
];

/// Registry policy keys for force-installed browser extensions.
const REG_FORCELIST_KEYS: &[(RegHive, &str, &str)] = &[
    (
        RegHive::Hklm,
        r"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist",
        "Google Chrome",
    ),
    (
        RegHive::Hkcu,
        r"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist",
        "Google Chrome",
    ),
    (
        RegHive::Hklm,
        r"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist",
        "Microsoft Edge",
    ),
    (
        RegHive::Hkcu,
        r"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist",
        "Microsoft Edge",
    ),
];

/// Read-only collector for browser extensions.
#[derive(Debug, Default, Clone, Copy)]
pub struct BrowserExtensionsCollector;

impl Collector for BrowserExtensionsCollector {
    fn category(&self) -> Category {
        Category::BrowserExtensions
    }

    fn collect(&self, ctx: &CollectorContext<'_>) -> CollectorOutput {
        let mut out = CollectorOutput::default();

        // 1. Chromium-based browsers under %LOCALAPPDATA%
        if let Some(local_app_data) = ctx.env.get("LOCALAPPDATA") {
            let base = PathBuf::from(local_app_data);
            for &(browser_name, rel_parts) in CHROMIUM_BROWSERS {
                let mut user_data = base.clone();
                for part in rel_parts {
                    user_data.push(part);
                }
                if user_data.is_dir() {
                    collect_chromium_user_data(browser_name, &user_data, &mut out);
                }
            }
        }

        // 2. Opera under %APPDATA%\Opera Software\Opera Stable\Extensions
        if let Some(app_data) = ctx.env.get("APPDATA") {
            let opera_ext = PathBuf::from(app_data)
                .join("Opera Software")
                .join("Opera Stable")
                .join("Extensions");
            if opera_ext.is_dir() {
                collect_chromium_extensions_dir("Opera", "Opera Stable", &opera_ext, &mut out);
            }

            // 3. Mozilla Firefox under %APPDATA%\Mozilla\Firefox\Profiles
            let ff_profiles = PathBuf::from(app_data)
                .join("Mozilla")
                .join("Firefox")
                .join("Profiles");
            if ff_profiles.is_dir() {
                collect_firefox_profiles(&ff_profiles, ctx.config.include_disabled, &mut out);
            }
        }

        // 4. Registry external & force-installed Chromium extensions
        collect_registry_extensions(ctx, &mut out);

        out
    }
}

fn collect_chromium_user_data(browser: &str, user_data: &Path, out: &mut CollectorOutput) {
    let entries = match fs::read_dir(user_data) {
        Ok(rd) => rd,
        Err(err) => {
            out.warnings.push(CollectorWarning {
                category: Category::BrowserExtensions,
                location: user_data.display().to_string(),
                message: format!("Unable to read {browser} User Data directory: {err}"),
            });
            return;
        }
    };

    for dir_res in entries.flatten() {
        let profile_dir = dir_res.path();
        if !profile_dir.is_dir() {
            continue;
        }
        let profile_name = dir_res.file_name().to_string_lossy().into_owned();
        if !(profile_name == "Default"
            || profile_name.starts_with("Profile ")
            || profile_name == "Guest Profile")
        {
            continue;
        }

        let ext_dir = profile_dir.join("Extensions");
        if ext_dir.is_dir() {
            collect_chromium_extensions_dir(browser, &profile_name, &ext_dir, out);
        }
    }
}

fn collect_chromium_extensions_dir(
    browser: &str,
    profile: &str,
    ext_root: &Path,
    out: &mut CollectorOutput,
) {
    let ext_ids = match fs::read_dir(ext_root) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            out.warnings.push(CollectorWarning {
                category: Category::BrowserExtensions,
                location: ext_root.display().to_string(),
                message: format!("Unable to read browser extensions directory: {err}"),
            });
            return;
        }
    };

    for id_entry in ext_ids.flatten() {
        let id_path = id_entry.path();
        if !id_path.is_dir() {
            continue;
        }
        let ext_id = id_entry.file_name().to_string_lossy().into_owned();
        if ext_id.eq_ignore_ascii_case("Temp") {
            continue;
        }

        // Pick the lexicographically latest version directory containing manifest.json.
        let version_rd = match fs::read_dir(&id_path) {
            Ok(rd) => rd,
            Err(err) => {
                out.warnings.push(CollectorWarning {
                    category: Category::BrowserExtensions,
                    location: id_path.display().to_string(),
                    message: format!("Unable to read extension version directory: {err}"),
                });
                continue;
            }
        };
        let mut versions: Vec<PathBuf> = version_rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir() && p.join("manifest.json").is_file())
            .collect();
        versions.sort();

        let Some(latest_ver_dir) = versions.pop() else {
            continue;
        };
        let manifest_path = latest_ver_dir.join("manifest.json");
        let raw_json = match fs::read_to_string(&manifest_path) {
            Ok(s) => s,
            Err(err) => {
                out.warnings.push(CollectorWarning {
                    category: Category::BrowserExtensions,
                    location: manifest_path.display().to_string(),
                    message: format!("Unable to read extension manifest: {err}"),
                });
                continue;
            }
        };

        let cleaned = raw_json.trim_start_matches('\u{feff}');
        let manifest: Value = match serde_json::from_str(cleaned) {
            Ok(v) => v,
            Err(err) => {
                out.warnings.push(CollectorWarning {
                    category: Category::BrowserExtensions,
                    location: manifest_path.display().to_string(),
                    message: format!("Invalid extension manifest.json: {err}"),
                });
                continue;
            }
        };

        let default_locale = manifest.get("default_locale").and_then(Value::as_str);
        let raw_name = manifest
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(&ext_id);
        let resolved_name = resolve_chromium_i18n(raw_name, &latest_ver_dir, default_locale);
        let version = manifest
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("unknown");

        let mut perms = collect_string_array(manifest.get("permissions"));
        perms.extend(collect_string_array(manifest.get("host_permissions")));
        perms.sort();
        perms.dedup();

        let update_url = manifest
            .get("update_url")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        let bg_entry = extract_chromium_background(&manifest);
        let location = format!("{browser} ({profile})");
        let display_name = format!("{resolved_name} [{ext_id}]");

        let mut entry =
            PersistenceEntry::new(Category::BrowserExtensions, &location, &display_name);
        entry.command = Some(manifest_path.display().to_string());
        entry.target_path = Some(manifest_path.display().to_string());
        entry
            .metadata
            .insert("browser".to_string(), browser.to_string());
        entry
            .metadata
            .insert("profile".to_string(), profile.to_string());
        entry.metadata.insert("extension_id".to_string(), ext_id);
        entry
            .metadata
            .insert("extension_name".to_string(), resolved_name);
        entry
            .metadata
            .insert("extension_version".to_string(), version.to_string());
        if let Some(mv) = manifest.get("manifest_version").and_then(Value::as_u64) {
            entry
                .metadata
                .insert("manifest_version".to_string(), mv.to_string());
        }
        if !perms.is_empty() {
            entry
                .metadata
                .insert("permissions".to_string(), perms.join(", "));
        }
        if let Some(url) = update_url {
            let is_official = is_official_store_url(&url);
            entry.metadata.insert("update_url".to_string(), url);
            if !is_official {
                entry
                    .metadata
                    .insert("non_store_update_url".to_string(), "true".to_string());
            }
        } else {
            // Missing update_url often indicates an unpacked/sideloaded extension.
            entry
                .metadata
                .insert("sideloaded_or_unpacked".to_string(), "true".to_string());
        }
        if let Some(bg) = bg_entry {
            entry.metadata.insert("background".to_string(), bg);
        }

        out.entries.push(entry);
    }
}

fn collect_firefox_profiles(
    profiles_dir: &Path,
    include_disabled: bool,
    out: &mut CollectorOutput,
) {
    let profiles = match fs::read_dir(profiles_dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            out.warnings.push(CollectorWarning {
                category: Category::BrowserExtensions,
                location: profiles_dir.display().to_string(),
                message: format!("Unable to read Firefox profiles directory: {err}"),
            });
            return;
        }
    };

    for prof_entry in profiles.flatten() {
        let prof_path = prof_entry.path();
        if !prof_path.is_dir() {
            continue;
        }
        let ext_json = prof_path.join("extensions.json");
        if !ext_json.is_file() {
            continue;
        }
        let profile_name = prof_entry.file_name().to_string_lossy().into_owned();
        let raw = match fs::read_to_string(&ext_json) {
            Ok(s) => s,
            Err(err) => {
                out.warnings.push(CollectorWarning {
                    category: Category::BrowserExtensions,
                    location: ext_json.display().to_string(),
                    message: format!("Unable to read Firefox extensions.json: {err}"),
                });
                continue;
            }
        };

        let parsed: Value = match serde_json::from_str(raw.trim_start_matches('\u{feff}')) {
            Ok(v) => v,
            Err(err) => {
                out.warnings.push(CollectorWarning {
                    category: Category::BrowserExtensions,
                    location: ext_json.display().to_string(),
                    message: format!("Invalid Firefox extensions.json: {err}"),
                });
                continue;
            }
        };

        let Some(addons) = parsed.get("addons").and_then(Value::as_array) else {
            continue;
        };

        for addon in addons {
            let addon_type = addon.get("type").and_then(Value::as_str).unwrap_or("");
            if addon_type != "extension" {
                continue;
            }
            let location_tag = addon
                .get("location")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            // Skip built-in Firefox system add-ons shipped inside omni.ja.
            if location_tag == "app-builtin" {
                continue;
            }

            let active = addon.get("active").and_then(Value::as_bool).unwrap_or(true);
            if !active && !include_disabled {
                continue;
            }

            let ext_id = addon.get("id").and_then(Value::as_str).unwrap_or("unknown");
            let ext_name = addon
                .get("defaultLocale")
                .and_then(|d| d.get("name"))
                .and_then(Value::as_str)
                .unwrap_or(ext_id);
            let version = addon
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let xpi_path = addon.get("path").and_then(Value::as_str);
            let signed_state = addon.get("signedState").and_then(Value::as_i64);

            let mut perms = Vec::new();
            if let Some(up) = addon.get("userPermissions") {
                perms.extend(collect_string_array(up.get("permissions")));
                perms.extend(collect_string_array(up.get("origins")));
            }
            perms.sort();
            perms.dedup();

            let loc = format!("Mozilla Firefox ({profile_name})");
            let mut entry = PersistenceEntry::new(
                Category::BrowserExtensions,
                &loc,
                format!("{ext_name} [{ext_id}]"),
            );
            entry.enabled = active;
            if let Some(p) = xpi_path {
                entry.command = Some(p.to_string());
                entry.target_path = Some(p.to_string());
            } else {
                entry.command = Some(ext_json.display().to_string());
                entry.target_path = Some(ext_json.display().to_string());
            }
            entry
                .metadata
                .insert("browser".to_string(), "Mozilla Firefox".to_string());
            entry
                .metadata
                .insert("profile".to_string(), profile_name.clone());
            entry
                .metadata
                .insert("extension_id".to_string(), ext_id.to_string());
            entry
                .metadata
                .insert("extension_name".to_string(), ext_name.to_string());
            entry
                .metadata
                .insert("extension_version".to_string(), version.to_string());
            entry
                .metadata
                .insert("addon_location".to_string(), location_tag.to_string());
            if let Some(state) = signed_state {
                entry
                    .metadata
                    .insert("firefox_signed_state".to_string(), state.to_string());
                // Firefox signedState <= 0 indicates unsigned or missing signature.
                if state <= 0 {
                    entry
                        .metadata
                        .insert("firefox_unsigned".to_string(), "true".to_string());
                }
            }
            if !perms.is_empty() {
                entry
                    .metadata
                    .insert("permissions".to_string(), perms.join(", "));
            }
            out.entries.push(entry);
        }
    }
}

fn collect_registry_extensions(ctx: &CollectorContext<'_>, out: &mut CollectorOutput) {
    for &(hive, subkey, browser) in REG_EXTERNAL_EXT_KEYS {
        let RegReadResult::Ok(ext_ids) = ctx.registry.enum_subkeys(hive, subkey, RegView::View64)
        else {
            continue;
        };
        for ext_id in ext_ids {
            let ext_key = format!(r"{subkey}\{ext_id}");
            let loc = format_reg_path(hive, &ext_key);
            let crx_path = match ctx
                .registry
                .get_value(hive, &ext_key, "path", RegView::View64)
            {
                RegReadResult::Ok(v) => v.as_str().map(ToOwned::to_owned),
                _ => None,
            };
            let update_url =
                match ctx
                    .registry
                    .get_value(hive, &ext_key, "update_url", RegView::View64)
                {
                    RegReadResult::Ok(v) => v.as_str().map(ToOwned::to_owned),
                    _ => None,
                };

            let mut entry = PersistenceEntry::new(
                Category::BrowserExtensions,
                &loc,
                format!("{browser} External Extension [{ext_id}]"),
            );
            entry.command = crx_path.clone().or_else(|| update_url.clone());
            entry.target_path = crx_path;
            entry
                .metadata
                .insert("browser".to_string(), browser.to_string());
            entry.metadata.insert("extension_id".to_string(), ext_id);
            entry.metadata.insert(
                "registry_external_extension".to_string(),
                "true".to_string(),
            );
            if let Some(url) = update_url {
                if !is_official_store_url(&url) {
                    entry
                        .metadata
                        .insert("non_store_update_url".to_string(), "true".to_string());
                }
                entry.metadata.insert("update_url".to_string(), url);
            }
            out.entries.push(entry);
        }
    }

    for &(hive, subkey, browser) in REG_FORCELIST_KEYS {
        let RegReadResult::Ok(values) = ctx.registry.enum_values(hive, subkey, RegView::View64)
        else {
            continue;
        };
        let loc = format_reg_path(hive, subkey);
        for (idx_name, val) in values {
            let Some(raw) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            let (ext_id, update_url) = match raw.split_once(';') {
                Some((id, url)) => (id.trim(), Some(url.trim().to_string())),
                None => (raw, None),
            };
            let mut entry = PersistenceEntry::new(
                Category::BrowserExtensions,
                &loc,
                format!("{browser} Policy ForceList #{idx_name} [{ext_id}]"),
            );
            entry.command = Some(raw.to_string());
            entry
                .metadata
                .insert("browser".to_string(), browser.to_string());
            entry
                .metadata
                .insert("extension_id".to_string(), ext_id.to_string());
            entry
                .metadata
                .insert("policy_force_installed".to_string(), "true".to_string());
            if let Some(url) = update_url {
                if !is_official_store_url(&url) {
                    entry
                        .metadata
                        .insert("non_store_update_url".to_string(), "true".to_string());
                }
                entry.metadata.insert("update_url".to_string(), url);
            }
            out.entries.push(entry);
        }
    }
}

fn resolve_chromium_i18n(
    raw_name: &str,
    version_dir: &Path,
    default_locale: Option<&str>,
) -> String {
    let Some(inner) = raw_name
        .strip_prefix("__MSG_")
        .and_then(|s| s.strip_suffix("__"))
    else {
        return raw_name.to_string();
    };

    let mut candidate_locales = Vec::new();
    if let Some(loc) = default_locale {
        candidate_locales.push(loc);
    }
    candidate_locales.extend(["en", "en_US", "en_GB"]);

    for locale in candidate_locales {
        let msg_path = version_dir
            .join("_locales")
            .join(locale)
            .join("messages.json");
        let Ok(content) = fs::read_to_string(&msg_path) else {
            continue;
        };
        let Ok(Value::Object(map)) = serde_json::from_str(content.trim_start_matches('\u{feff}'))
        else {
            continue;
        };
        // Lookup case-insensitively per Chromium i18n specification.
        for (k, v) in map {
            if k.eq_ignore_ascii_case(inner) {
                if let Some(msg) = v.get("message").and_then(Value::as_str) {
                    if !msg.trim().is_empty() {
                        return msg.trim().to_string();
                    }
                }
            }
        }
    }

    raw_name.to_string()
}

fn collect_string_array(val: Option<&Value>) -> Vec<String> {
    val.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn extract_chromium_background(manifest: &Value) -> Option<String> {
    let bg = manifest.get("background")?;
    if let Some(sw) = bg.get("service_worker").and_then(Value::as_str) {
        return Some(format!("service_worker: {sw}"));
    }
    if let Some(scripts) = bg.get("scripts").and_then(Value::as_array) {
        let list: Vec<&str> = scripts.iter().filter_map(Value::as_str).collect();
        if !list.is_empty() {
            return Some(format!("scripts: {}", list.join(", ")));
        }
    }
    None
}

fn is_official_store_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("https://clients2.google.com/service/update2/crx")
        || lower.starts_with("https://edge.microsoft.com/extensionwebstorebase/v1/crx")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::CollectorConfig;
    use crate::path_util::EnvMap;
    use crate::registry::{InMemoryRegistry, RegValue};
    use tempfile::TempDir;

    #[test]
    fn collects_chromium_localized_manifest_firefox_and_registry_forcelist() {
        let dir = TempDir::new().unwrap();
        let env = EnvMap::for_root(dir.path());

        // Chrome extension with __MSG_extName__ localization & dangerous permissions
        let chrome_ext_dir = PathBuf::from(env.get("LOCALAPPDATA").unwrap())
            .join("Google/Chrome/User Data/Default/Extensions/abcdefghijklmnop/1.2.3_0");
        fs::create_dir_all(chrome_ext_dir.join("_locales/en")).unwrap();
        fs::write(
            chrome_ext_dir.join("_locales/en/messages.json"),
            r#"{"extName":{"message":"Shadow Proxy Helper"}}"#,
        )
        .unwrap();
        fs::write(
            chrome_ext_dir.join("manifest.json"),
            r#"{
              "manifest_version": 3,
              "name": "__MSG_extName__",
              "version": "1.2.3",
              "default_locale": "en",
              "permissions": ["cookies", "nativeMessaging", "proxy"],
              "host_permissions": ["<all_urls>"],
              "update_url": "https://evil.example/update.xml",
              "background": {"service_worker": "bg.js"}
            }"#,
        )
        .unwrap();

        // Firefox profile with unsigned extension
        let ff_dir = PathBuf::from(env.get("APPDATA").unwrap())
            .join("Mozilla/Firefox/Profiles/abcd1234.default-release");
        fs::create_dir_all(&ff_dir).unwrap();
        fs::write(
            ff_dir.join("extensions.json"),
            r#"{
              "addons": [
                {
                  "id": "helper@untrusted.local",
                  "type": "extension",
                  "active": true,
                  "location": "app-profile",
                  "version": "0.9",
                  "signedState": 0,
                  "defaultLocale": {"name": "Custom Helper"},
                  "userPermissions": {"permissions": ["cookies"], "origins": ["<all_urls>"]}
                }
              ]
            }"#,
        )
        .unwrap();

        // Registry ExtensionInstallForcelist
        let mut reg = InMemoryRegistry::new();
        reg.set_value(
            RegHive::Hklm,
            r"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist",
            "1",
            RegValue::String("zzzzzzzzzzzzzzzz;https://custom.corp/crx.xml".to_string()),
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

        let out = BrowserExtensionsCollector.collect(&ctx);
        assert_eq!(out.warnings, []);
        assert_eq!(out.entries.len(), 3);

        let chrome = out
            .entries
            .iter()
            .find(|e| {
                e.metadata.get("extension_id").map(String::as_str) == Some("abcdefghijklmnop")
            })
            .unwrap();
        assert_eq!(
            chrome.metadata.get("extension_name").map(String::as_str),
            Some("Shadow Proxy Helper")
        );
        assert_eq!(
            chrome
                .metadata
                .get("non_store_update_url")
                .map(String::as_str),
            Some("true")
        );

        let ff = out
            .entries
            .iter()
            .find(|e| e.metadata.get("browser").map(String::as_str) == Some("Mozilla Firefox"))
            .unwrap();
        assert_eq!(
            ff.metadata.get("firefox_unsigned").map(String::as_str),
            Some("true")
        );
    }
}
