//! Strictly read-only Windows Registry abstraction and in-memory backend.
//!
//! By design, the `RegistryReader` trait exposes **zero** write, create, delete,
//! or set-value methods, enforcing `PersistWatch` v1's read-only safety contract
//! at the type-system level.

use std::collections::BTreeMap;
use std::fmt;

#[cfg(windows)]
pub mod windows;

/// Windows Registry root hive supported by `PersistWatch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RegHive {
    Hklm,
    Hkcu,
    Hku,
}

impl RegHive {
    /// Standard short hive prefix used in display locations.
    pub const fn short_name(self) -> &'static str {
        match self {
            Self::Hklm => "HKLM",
            Self::Hkcu => "HKCU",
            Self::Hku => "HKU",
        }
    }
}

impl fmt::Display for RegHive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.short_name())
    }
}

/// Registry architecture view flag (64-bit vs WOW64 32-bit view).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RegView {
    Default,
    View64,
    View32,
}

/// Typed read-only registry value representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegValue {
    String(String),
    ExpandString(String),
    MultiString(Vec<String>),
    Dword(u32),
    Qword(u64),
    Binary(Vec<u8>),
}

impl RegValue {
    /// Extracts a string representation when the value is `String` or `ExpandString`.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) | Self::ExpandString(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Extracts a `u32` when the value is `Dword`.
    pub fn as_dword(&self) -> Option<u32> {
        match self {
            Self::Dword(v) => Some(*v),
            _ => None,
        }
    }

    /// Converts any registry value to a human-readable string for display/audit.
    pub fn to_display_string(&self) -> String {
        match self {
            Self::String(s) | Self::ExpandString(s) => s.clone(),
            Self::MultiString(items) => items.join("; "),
            Self::Dword(v) => format!("{v} (0x{v:x})"),
            Self::Qword(v) => format!("{v} (0x{v:x})"),
            Self::Binary(bytes) => format!("<binary {} bytes>", bytes.len()),
        }
    }
}

/// Outcome of a read-only registry query distinguishing missing keys from access errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegReadResult<T> {
    Ok(T),
    NotFound,
    AccessDenied,
    UnsupportedPlatform,
    /// Registry access is intentionally disabled during `--offline-root` scans so
    /// the analyst's live host registry hives are never mixed into an offline image audit.
    OfflineUnavailable,
    Error(String),
}

/// Strictly read-only Windows Registry interface.
///
/// No mutating operations exist on this trait.
pub trait RegistryReader: Send + Sync {
    /// Lists all named values directly under `hive\subkey`.
    fn enum_values(
        &self,
        hive: RegHive,
        subkey: &str,
        view: RegView,
    ) -> RegReadResult<Vec<(String, RegValue)>>;

    /// Lists all immediate child subkey names under `hive\subkey`.
    fn enum_subkeys(
        &self,
        hive: RegHive,
        subkey: &str,
        view: RegView,
    ) -> RegReadResult<Vec<String>>;

    /// Reads a single named value under `hive\subkey`.
    fn get_value(
        &self,
        hive: RegHive,
        subkey: &str,
        name: &str,
        view: RegView,
    ) -> RegReadResult<RegValue>;
}

/// Returns the native read-only registry backend for the current platform.
pub fn system_registry() -> Box<dyn RegistryReader> {
    #[cfg(windows)]
    {
        Box::new(windows::WindowsRegistry)
    }
    #[cfg(not(windows))]
    {
        Box::new(UnsupportedRegistry)
    }
}

/// Platform stub used on non-Windows hosts when live registry access is requested.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnsupportedRegistry;

impl RegistryReader for UnsupportedRegistry {
    fn enum_values(
        &self,
        _hive: RegHive,
        _subkey: &str,
        _view: RegView,
    ) -> RegReadResult<Vec<(String, RegValue)>> {
        RegReadResult::UnsupportedPlatform
    }

    fn enum_subkeys(
        &self,
        _hive: RegHive,
        _subkey: &str,
        _view: RegView,
    ) -> RegReadResult<Vec<String>> {
        RegReadResult::UnsupportedPlatform
    }

    fn get_value(
        &self,
        _hive: RegHive,
        _subkey: &str,
        _name: &str,
        _view: RegView,
    ) -> RegReadResult<RegValue> {
        RegReadResult::UnsupportedPlatform
    }
}

/// Read-only stub registry bound in `--offline-root` mode so live host hives
/// (`HKLM`/`HKCU`) are never queried or merged into offline filesystem image audits.
#[derive(Debug, Default, Clone, Copy)]
pub struct OfflineRegistryUnavailable;

impl RegistryReader for OfflineRegistryUnavailable {
    fn enum_values(
        &self,
        _hive: RegHive,
        _subkey: &str,
        _view: RegView,
    ) -> RegReadResult<Vec<(String, RegValue)>> {
        RegReadResult::OfflineUnavailable
    }

    fn enum_subkeys(
        &self,
        _hive: RegHive,
        _subkey: &str,
        _view: RegView,
    ) -> RegReadResult<Vec<String>> {
        RegReadResult::OfflineUnavailable
    }

    fn get_value(
        &self,
        _hive: RegHive,
        _subkey: &str,
        _name: &str,
        _view: RegView,
    ) -> RegReadResult<RegValue> {
        RegReadResult::OfflineUnavailable
    }
}

/// Deterministic in-memory registry store for unit tests, fixtures, and demo mode.
#[derive(Debug, Default, Clone)]
pub struct InMemoryRegistry {
    /// Keyed by `(hive, normalized_lowercase_subkey)`.
    keys: BTreeMap<(RegHive, String), InMemoryKey>,
}

#[derive(Debug, Default, Clone)]
struct InMemoryKey {
    /// Original-case value name -> value (stored keyed by lowercase for Windows case-insensitivity).
    values: BTreeMap<String, (String, RegValue)>,
    /// Original-case child subkey names keyed by lowercase.
    subkeys: BTreeMap<String, String>,
    access_denied: bool,
}

impl InMemoryRegistry {
    /// Creates an empty in-memory registry.
    pub fn new() -> Self {
        Self::default()
    }

    fn norm(subkey: &str) -> String {
        subkey
            .trim()
            .trim_matches('\\')
            .replace('/', "\\")
            .to_ascii_lowercase()
    }

    /// Ensures a key path and all parent subkey links exist.
    pub fn ensure_key(&mut self, hive: RegHive, subkey: &str) {
        let clean = subkey.trim().trim_matches('\\').replace('/', "\\");
        if clean.is_empty() {
            return;
        }
        let mut prefix_orig = String::new();
        for segment in clean.split('\\') {
            if segment.is_empty() {
                continue;
            }
            let parent_norm = prefix_orig.to_ascii_lowercase();
            if !prefix_orig.is_empty() {
                let parent = self.keys.entry((hive, parent_norm)).or_default();
                parent
                    .subkeys
                    .entry(segment.to_ascii_lowercase())
                    .or_insert_with(|| segment.to_string());
                prefix_orig.push('\\');
            }
            prefix_orig.push_str(segment);
            self.keys
                .entry((hive, prefix_orig.to_ascii_lowercase()))
                .or_default();
        }
    }

    /// Inserts a registry value under `hive\subkey`.
    pub fn set_value(
        &mut self,
        hive: RegHive,
        subkey: &str,
        name: impl Into<String>,
        value: RegValue,
    ) {
        self.ensure_key(hive, subkey);
        let name = name.into();
        let norm = Self::norm(subkey);
        if let Some(entry) = self.keys.get_mut(&(hive, norm)) {
            entry
                .values
                .insert(name.to_ascii_lowercase(), (name, value));
        }
    }

    /// Marks a key as returning `AccessDenied` to test graceful permission handling.
    pub fn set_access_denied(&mut self, hive: RegHive, subkey: &str) {
        self.ensure_key(hive, subkey);
        let norm = Self::norm(subkey);
        if let Some(entry) = self.keys.get_mut(&(hive, norm)) {
            entry.access_denied = true;
        }
    }
}

impl RegistryReader for InMemoryRegistry {
    fn enum_values(
        &self,
        hive: RegHive,
        subkey: &str,
        _view: RegView,
    ) -> RegReadResult<Vec<(String, RegValue)>> {
        match self.keys.get(&(hive, Self::norm(subkey))) {
            Some(key) if key.access_denied => RegReadResult::AccessDenied,
            Some(key) => RegReadResult::Ok(
                key.values
                    .values()
                    .map(|(n, v)| (n.clone(), v.clone()))
                    .collect(),
            ),
            None => RegReadResult::NotFound,
        }
    }

    fn enum_subkeys(
        &self,
        hive: RegHive,
        subkey: &str,
        _view: RegView,
    ) -> RegReadResult<Vec<String>> {
        match self.keys.get(&(hive, Self::norm(subkey))) {
            Some(key) if key.access_denied => RegReadResult::AccessDenied,
            Some(key) => RegReadResult::Ok(key.subkeys.values().cloned().collect()),
            None => RegReadResult::NotFound,
        }
    }

    fn get_value(
        &self,
        hive: RegHive,
        subkey: &str,
        name: &str,
        _view: RegView,
    ) -> RegReadResult<RegValue> {
        match self.keys.get(&(hive, Self::norm(subkey))) {
            Some(key) if key.access_denied => RegReadResult::AccessDenied,
            Some(key) => match key.values.get(&name.to_ascii_lowercase()) {
                Some((_, val)) => RegReadResult::Ok(val.clone()),
                None => RegReadResult::NotFound,
            },
            None => RegReadResult::NotFound,
        }
    }
}

/// Formats a canonical display path such as `HKLM\SOFTWARE\Microsoft\...`.
pub fn format_reg_path(hive: RegHive, subkey: &str) -> String {
    let trimmed = subkey.trim_matches('\\');
    if trimmed.is_empty() {
        hive.short_name().to_string()
    } else {
        format!(r"{hive}\{trimmed}")
    }
}
