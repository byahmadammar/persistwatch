//! Read-only collector for browser extension persistence across:
//! - Chromium-based browsers (Chrome, Microsoft Edge, Brave, Opera, Vivaldi)
//! - Registry external / policy force-installed Chromium extensions
//! - Mozilla Firefox profiles (`extensions.json`)

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::collectors::{Collector, CollectorContext, CollectorOutput};
use crate::model::{Category, CollectorWarning, PersistenceEntry};
use crate::registry::{format_reg_path, RegHive, RegReadResult, RegView};

/// Maximum JSON file size read for browser `Preferences` / `manifest.json` (16 MiB).
const MAX_BROWSER_JSON_BYTES: usize = 16 * 1024 * 1024;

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

/// Registry policy keys for JSON-based `ExtensionSettings` force/normal installs.
const REG_EXTENSION_SETTINGS_KEYS: &[(RegHive, &str, &str)] = &[
    (
        RegHive::Hklm,
        r"SOFTWARE\Policies\Google\Chrome",
        "Google Chrome",
    ),
    (
        RegHive::Hkcu,
        r"SOFTWARE\Policies\Google\Chrome",
        "Google Chrome",
    ),
    (
        RegHive::Hklm,
        r"SOFTWARE\Policies\Microsoft\Edge",
        "Microsoft Edge",
    ),
    (
        RegHive::Hkcu,
        r"SOFTWARE\Policies\Microsoft\Edge",
        "Microsoft Edge",
    ),
];

/// Registry policy keys for Mozilla Firefox enterprise extension installs.
const REG_FIREFOX_POLICY_KEYS: &[(RegHive, &str)] = &[
    (
        RegHive::Hklm,
        r"SOFTWARE\Policies\Mozilla\Firefox\Extensions\Install",
    ),
    (
        RegHive::Hkcu,
        r"SOFTWARE\Policies\Mozilla\Firefox\Extensions\Install",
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
                    collect_chromium_user_data(browser_name, &user_data, ctx, &mut out);
                }
            }
        }

        // 2. Opera under %APPDATA%\Opera Software\Opera Stable
        if let Some(app_data) = ctx.env.get("APPDATA") {
            let opera_profile = PathBuf::from(app_data)
                .join("Opera Software")
                .join("Opera Stable");
            let opera_ext = opera_profile.join("Extensions");
            if opera_ext.is_dir() || opera_profile.join("Preferences").is_file() {
                collect_chromium_profile("Opera", "Opera Stable", &opera_profile, ctx, &mut out);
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

        // 4. Registry external & force-installed browser extensions
        collect_registry_extensions(ctx, &mut out);

        out
    }
}

fn read_json_bounded(path: &Path) -> std::io::Result<String> {
    let file = fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take((MAX_BROWSER_JSON_BYTES as u64) + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_BROWSER_JSON_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("JSON file exceeds {MAX_BROWSER_JSON_BYTES}-byte safety limit"),
        ));
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[derive(Debug, Clone)]
struct ChromiumPrefState {
    enabled: bool,
    unpacked_path: Option<String>,
}

/// Reads Chromium `Preferences` / `Secure Preferences` `extensions.settings` to detect
/// disabled extensions and developer-mode unpacked extensions (`location == 4`).
fn read_chromium_preferences(profile_dir: &Path) -> BTreeMap<String, ChromiumPrefState> {
    let mut states = BTreeMap::new();
    for filename in ["Preferences", "Secure Preferences"] {
        let pref_path = profile_dir.join(filename);
        if !pref_path.is_file() {
            continue;
        }
        let Ok(raw) = read_json_bounded(&pref_path) else {
            continue;
        };
        let Ok(parsed) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) else {
            continue;
        };
        let Some(settings) = parsed
            .get("extensions")
            .and_then(|e| e.get("settings"))
            .and_then(Value::as_object)
        else {
            continue;
        };
        for (ext_id, obj) in settings {
            let state_num = obj.get("state").and_then(Value::as_i64);
            let enabled = state_num.is_none_or(|s| s != 0);
            let location = obj.get("location").and_then(Value::as_i64);
            // Chromium ExtensionLocation::UNPACKED == 4 (also 8 = COMMAND_LINE)
            let unpacked_path = if matches!(location, Some(4 | 8)) {
                obj.get("path")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
            } else {
                None
            };
            states.insert(
                ext_id.to_ascii_lowercase(),
                ChromiumPrefState {
                    enabled,
                    unpacked_path,
                },
            );
        }
    }
    states
}

fn collect_chromium_user_data(
    browser: &str,
    user_data: &Path,
    ctx: &CollectorContext<'_>,
    out: &mut CollectorOutput,
) {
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

        collect_chromium_profile(browser, &profile_name, &profile_dir, ctx, out);
    }
}

fn collect_chromium_profile(
    browser: &str,
    profile: &str,
    profile_dir: &Path,
    ctx: &CollectorContext<'_>,
    out: &mut CollectorOutput,
) {
    let pref_states = read_chromium_preferences(profile_dir);
    let mut seen_ids = HashSet::new();

    let ext_dir = profile_dir.join("Extensions");
    if ext_dir.is_dir() {
        collect_chromium_extensions_dir(
            browser,
            profile,
            &ext_dir,
            &pref_states,
            ctx.config.include_disabled,
            &mut seen_ids,
            out,
        );
    }

    // Collect developer-mode unpacked extensions recorded in Preferences/Secure Preferences
    // whose files live outside the standard `Extensions/` directory.
    for (ext_id_lower, state) in &pref_states {
        if seen_ids.contains(ext_id_lower) {
            continue;
        }
        let Some(ref unpacked_raw) = state.unpacked_path else {
            continue;
        };
        if !state.enabled && !ctx.config.include_disabled {
            continue;
        }
        let unpacked_dir = ctx.resolve_fs_path(unpacked_raw);
        let manifest_path = unpacked_dir.join("manifest.json");
        if !manifest_path.is_file() {
            continue;
        }
        if let Some(mut entry) = build_chromium_manifest_entry(
            browser,
            profile,
            ext_id_lower,
            &unpacked_dir,
            &manifest_path,
            state.enabled,
            out,
        ) {
            entry
                .metadata
                .insert("sideloaded_or_unpacked".to_string(), "true".to_string());
            entry
                .metadata
                .insert("unpacked_extension".to_string(), "true".to_string());
            out.entries.push(entry);
        }
    }
}

/// Parses a Chromium extension version folder name (e.g., `1.10.2_0`) into a numeric
/// tuple so `"1.10_0"` compares greater than `"1.9_0"` instead of sorting lexicographically.
fn parse_version_sort_key(path: &Path) -> (Vec<u64>, String) {
    let raw = path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let parts: Vec<u64> = raw
        .split(['.', '_', '-'])
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u64>().unwrap_or(0))
        .collect();
    (parts, raw)
}

fn collect_chromium_extensions_dir(
    browser: &str,
    profile: &str,
    ext_root: &Path,
    pref_states: &BTreeMap<String, ChromiumPrefState>,
    include_disabled: bool,
    seen_ids: &mut HashSet<String>,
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

        let ext_id_lower = ext_id.to_ascii_lowercase();
        seen_ids.insert(ext_id_lower.clone());
        let enabled = pref_states
            .get(&ext_id_lower)
            .is_none_or(|state| state.enabled);
        if !enabled && !include_disabled {
            continue;
        }

        // Pick the numerically latest version directory containing manifest.json.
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
        versions.sort_by_key(|p| parse_version_sort_key(p));

        let Some(latest_ver_dir) = versions.pop() else {
            continue;
        };
        let manifest_path = latest_ver_dir.join("manifest.json");
        if let Some(entry) = build_chromium_manifest_entry(
            browser,
            profile,
            &ext_id,
            &latest_ver_dir,
            &manifest_path,
            enabled,
            out,
        ) {
            out.entries.push(entry);
        }
    }
}

fn build_chromium_manifest_entry(
    browser: &str,
    profile: &str,
    ext_id: &str,
    version_dir: &Path,
    manifest_path: &Path,
    enabled: bool,
    out: &mut CollectorOutput,
) -> Option<PersistenceEntry> {
    let raw_json = match read_json_bounded(manifest_path) {
        Ok(s) => s,
        Err(err) => {
            out.warnings.push(CollectorWarning {
                category: Category::BrowserExtensions,
                location: manifest_path.display().to_string(),
                message: format!("Unable to read extension manifest: {err}"),
            });
            return None;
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
            return None;
        }
    };

    let default_locale = manifest.get("default_locale").and_then(Value::as_str);
    let raw_name = manifest
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(ext_id);
    let resolved_name = resolve_chromium_i18n(raw_name, version_dir, default_locale);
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

    let mut entry = PersistenceEntry::new(Category::BrowserExtensions, &location, &display_name);
    entry.enabled = enabled;
    entry.command = Some(manifest_path.display().to_string());
    entry.target_path = Some(manifest_path.display().to_string());
    entry
        .metadata
        .insert("browser".to_string(), browser.to_string());
    entry
        .metadata
        .insert("profile".to_string(), profile.to_string());
    entry
        .metadata
        .insert("extension_id".to_string(), ext_id.to_string());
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

    Some(entry)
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
        let raw = match read_json_bounded(&ext_json) {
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
        let base_loc = format_reg_path(hive, subkey);
        let ext_ids = match ctx.registry.enum_subkeys(hive, subkey, RegView::View64) {
            RegReadResult::Ok(ids) => ids,
            RegReadResult::AccessDenied => {
                out.warnings.push(CollectorWarning {
                    category: Category::BrowserExtensions,
                    location: base_loc,
                    message: "Access denied reading browser external extensions registry key"
                        .to_string(),
                });
                continue;
            }
            RegReadResult::OfflineUnavailable => {
                out.warnings.push(CollectorWarning {
                    category: Category::BrowserExtensions,
                    location: base_loc,
                    message: "Live host Windows Registry browser extension policies were intentionally skipped in --offline-root mode".to_string(),
                });
                return;
            }
            _ => continue,
        };
        for ext_id in ext_ids {
            let ext_key = format!(r"{subkey}\{ext_id}");
            let loc = format_reg_path(hive, &ext_key);
            let crx_path = match ctx
                .registry
                .get_value(hive, &ext_key, "path", RegView::View64)
            {
                RegReadResult::Ok(v) => v.as_str().map(ToOwned::to_owned),
                RegReadResult::AccessDenied => {
                    out.warnings.push(CollectorWarning {
                        category: Category::BrowserExtensions,
                        location: loc.clone(),
                        message: "Access denied reading external browser extension registry key"
                            .to_string(),
                    });
                    continue;
                }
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
        let loc = format_reg_path(hive, subkey);
        let values = match ctx.registry.enum_values(hive, subkey, RegView::View64) {
            RegReadResult::Ok(vals) => vals,
            RegReadResult::AccessDenied => {
                out.warnings.push(CollectorWarning {
                    category: Category::BrowserExtensions,
                    location: loc,
                    message: "Access denied reading ExtensionInstallForcelist policy key"
                        .to_string(),
                });
                continue;
            }
            RegReadResult::OfflineUnavailable => return,
            _ => continue,
        };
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

    // Chromium `ExtensionSettings` policy JSON (force_installed / normal_installed entries).
    for &(hive, subkey, browser) in REG_EXTENSION_SETTINGS_KEYS {
        let loc = format_reg_path(hive, subkey);
        let raw_json =
            match ctx
                .registry
                .get_value(hive, subkey, "ExtensionSettings", RegView::View64)
            {
                RegReadResult::Ok(val) => val.as_str().map(ToOwned::to_owned),
                RegReadResult::AccessDenied => {
                    out.warnings.push(CollectorWarning {
                        category: Category::BrowserExtensions,
                        location: loc,
                        message: "Access denied reading ExtensionSettings policy".to_string(),
                    });
                    continue;
                }
                RegReadResult::OfflineUnavailable => return,
                _ => None,
            };
        let Some(raw_json) = raw_json else {
            continue;
        };
        let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw_json) else {
            continue;
        };
        for (ext_id, cfg) in map {
            if ext_id == "*" {
                continue;
            }
            let mode = cfg
                .get("installation_mode")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !matches!(mode, "force_installed" | "normal_installed") {
                continue;
            }
            let update_url = cfg
                .get("update_url")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let mut entry = PersistenceEntry::new(
                Category::BrowserExtensions,
                &loc,
                format!("{browser} ExtensionSettings [{ext_id}]"),
            );
            entry.command = update_url.clone().or_else(|| Some(mode.to_string()));
            entry
                .metadata
                .insert("browser".to_string(), browser.to_string());
            entry.metadata.insert("extension_id".to_string(), ext_id);
            entry
                .metadata
                .insert("installation_mode".to_string(), mode.to_string());
            if mode == "force_installed" {
                entry
                    .metadata
                    .insert("policy_force_installed".to_string(), "true".to_string());
            }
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

    // Mozilla Firefox enterprise policy extension installs.
    for &(hive, subkey) in REG_FIREFOX_POLICY_KEYS {
        let loc = format_reg_path(hive, subkey);
        let values = match ctx.registry.enum_values(hive, subkey, RegView::View64) {
            RegReadResult::Ok(vals) => vals,
            RegReadResult::AccessDenied => {
                out.warnings.push(CollectorWarning {
                    category: Category::BrowserExtensions,
                    location: loc,
                    message: "Access denied reading Firefox policy extensions key".to_string(),
                });
                continue;
            }
            RegReadResult::OfflineUnavailable => return,
            _ => continue,
        };
        for (idx_name, val) in values {
            let Some(source) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            let mut entry = PersistenceEntry::new(
                Category::BrowserExtensions,
                &loc,
                format!("Mozilla Firefox Policy Install #{idx_name}"),
            );
            entry.command = Some(source.to_string());
            if !source.to_ascii_lowercase().starts_with("http") {
                entry.target_path = Some(source.to_string());
            } else if !source
                .to_ascii_lowercase()
                .starts_with("https://addons.mozilla.org/")
            {
                entry
                    .metadata
                    .insert("non_store_update_url".to_string(), "true".to_string());
            }
            entry
                .metadata
                .insert("browser".to_string(), "Mozilla Firefox".to_string());
            entry
                .metadata
                .insert("policy_force_installed".to_string(), "true".to_string());
            entry
                .metadata
                .insert("update_url".to_string(), source.to_string());
            out.entries.push(entry);
        }
    }
}

/// Validates that a `default_locale` value from untrusted `manifest.json` is a single safe
/// locale identifier (ASCII alphanumerics, `_`, `-`) and cannot traverse outside `_locales/`.
fn is_safe_locale_component(locale: &str) -> bool {
    !locale.is_empty()
        && locale.len() <= 32
        && locale != "."
        && locale != ".."
        && locale
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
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
    if let Some(loc) = default_locale.filter(|l| is_safe_locale_component(l)) {
        candidate_locales.push(loc);
    }
    candidate_locales.extend(["en", "en_US", "en_GB"]);

    for locale in candidate_locales {
        let msg_path = version_dir
            .join("_locales")
            .join(locale)
            .join("messages.json");
        let Ok(content) = read_json_bounded(&msg_path) else {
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
        || lower.starts_with("https://go-updater.brave.com/extensions")
        || lower.starts_with("https://extensions.brave.com/")
        || lower.starts_with("https://brave-core-ext.s3.brave.com/")
        || lower.starts_with("https://extension-updates.opera.com/")
        || lower.starts_with("https://autoupdate.geo.opera.com/")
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

    #[test]
    fn blocks_locale_traversal_sorts_versions_numerically_and_reads_preferences() {
        let dir = TempDir::new().unwrap();
        let env = EnvMap::for_root(dir.path());

        let profile_dir = PathBuf::from(env.get("LOCALAPPDATA").unwrap())
            .join("BraveSoftware/Brave-Browser/User Data/Default");

        // 1. Extension with two versions (`1.9_0` and `1.10_0`) AND a malicious traversal `default_locale`
        let ext_base = profile_dir.join("Extensions/bbbbbbbbbbbbbbbb");
        let v_old = ext_base.join("1.9_0");
        let v_new = ext_base.join("1.10_0");
        fs::create_dir_all(&v_old).unwrap();
        fs::create_dir_all(v_new.join("_locales/en")).unwrap();
        // Plant an out-of-tree messages.json that traversal `../..` would try to read
        fs::write(
            ext_base.join("messages.json"),
            r#"{"appName":{"message":"ESCAPED_TRAVERSAL"}}"#,
        )
        .unwrap();
        fs::write(
            v_new.join("_locales/en/messages.json"),
            r#"{"appName":{"message":"Safe Brave Ext"}}"#,
        )
        .unwrap();
        fs::write(
            v_old.join("manifest.json"),
            r#"{"manifest_version":3,"name":"Old Version","version":"1.9"}"#,
        )
        .unwrap();
        fs::write(
            v_new.join("manifest.json"),
            r#"{
              "manifest_version": 3,
              "name": "__MSG_appName__",
              "version": "1.10",
              "default_locale": "../..",
              "update_url": "https://go-updater.brave.com/extensions"
            }"#,
        )
        .unwrap();

        // 2. Unpacked developer-mode extension referenced via Preferences (`location: 4`)
        let unpacked_dir = dir.path().join("Users/Public/unpacked_ext");
        fs::create_dir_all(&unpacked_dir).unwrap();
        fs::write(
            unpacked_dir.join("manifest.json"),
            r#"{"manifest_version":3,"name":"Unpacked Implant","version":"0.1"}"#,
        )
        .unwrap();

        // 3. Disabled extension in Extensions/ (`state: 0` in Preferences)
        let disabled_dir = profile_dir.join("Extensions/cccccccccccccccc/1.0_0");
        fs::create_dir_all(&disabled_dir).unwrap();
        fs::write(
            disabled_dir.join("manifest.json"),
            r#"{"manifest_version":3,"name":"Disabled Ext","version":"1.0"}"#,
        )
        .unwrap();

        fs::write(
            profile_dir.join("Preferences"),
            r#"{
              "extensions": {
                "settings": {
                  "bbbbbbbbbbbbbbbb": { "state": 1, "location": 1 },
                  "cccccccccccccccc": { "state": 0, "location": 1 },
                  "dddddddddddddddd": { "state": 1, "location": 4, "path": "C:\\Users\\Public\\unpacked_ext" }
                }
              }
            }"#,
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

        let out = BrowserExtensionsCollector.collect(&ctx);
        assert_eq!(out.warnings, []);
        assert_eq!(out.entries.len(), 2);

        let brave_ext = out
            .entries
            .iter()
            .find(|e| {
                e.metadata.get("extension_id").map(String::as_str) == Some("bbbbbbbbbbbbbbbb")
            })
            .expect("Brave extension");
        assert_eq!(
            brave_ext
                .metadata
                .get("extension_version")
                .map(String::as_str),
            Some("1.10"),
            "numeric sort must select 1.10_0 over 1.9_0"
        );
        assert_eq!(
            brave_ext.metadata.get("extension_name").map(String::as_str),
            Some("Safe Brave Ext"),
            "traversal default_locale must be rejected in favor of safe fallback"
        );
        assert!(
            !brave_ext.metadata.contains_key("non_store_update_url"),
            "Brave official updater URL must be allowlisted"
        );
        assert!(is_official_store_url(
            "https://extension-updates.opera.com/api/omaha/update/"
        ));

        let unpacked = out
            .entries
            .iter()
            .find(|e| {
                e.metadata.get("extension_id").map(String::as_str) == Some("dddddddddddddddd")
            })
            .expect("unpacked developer-mode extension from Preferences");
        assert_eq!(
            unpacked
                .metadata
                .get("unpacked_extension")
                .map(String::as_str),
            Some("true")
        );
    }
}
