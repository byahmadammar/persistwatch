//! Native Windows read-only Registry implementation (`KEY_READ` strictly).

use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryInfoKeyW, RegQueryValueExW,
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY,
    KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ, REG_VALUE_TYPE,
};

use super::{RegHive, RegReadResult, RegValue, RegView, RegistryReader};

/// Hard cap on a single registry value data buffer (16 MiB) to prevent unbounded growth / OOM.
const MAX_REG_DATA_BYTES: usize = 16 * 1024 * 1024;
/// Hard cap on registry key/value names in UTF-16 code units (Win32 maximum is 16,383 + NUL).
const MAX_REG_NAME_CHARS: usize = 32 * 1024;
/// Maximum consecutive `ERROR_MORE_DATA` growth retries per entry.
const MAX_MORE_DATA_RETRIES: u32 = 8;

/// Native Windows Registry backend enforcing strict `KEY_READ` access.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsRegistry;

struct HKeyGuard(HKEY);

impl Drop for HKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Handle was returned by RegOpenKeyExW and is uniquely owned by this guard.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn hive_handle(hive: RegHive) -> HKEY {
    match hive {
        RegHive::Hklm => HKEY_LOCAL_MACHINE,
        RegHive::Hkcu => HKEY_CURRENT_USER,
        RegHive::Hku => HKEY_USERS,
    }
}

fn view_flags(view: RegView) -> u32 {
    match view {
        RegView::Default => KEY_READ,
        RegView::View64 => KEY_READ | KEY_WOW64_64KEY,
        RegView::View32 => KEY_READ | KEY_WOW64_32KEY,
    }
}

fn open_read_only(hive: RegHive, subkey: &str, view: RegView) -> RegReadResult<HKeyGuard> {
    let wide = to_wide_nul(subkey);
    let mut handle: HKEY = ptr::null_mut();

    // SAFETY: `wide` is NUL-terminated UTF-16 and strictly opened with `KEY_READ`.
    let status = unsafe {
        RegOpenKeyExW(
            hive_handle(hive),
            wide.as_ptr(),
            0,
            view_flags(view),
            &raw mut handle,
        )
    };

    match status {
        ERROR_SUCCESS => RegReadResult::Ok(HKeyGuard(handle)),
        ERROR_FILE_NOT_FOUND => RegReadResult::NotFound,
        ERROR_ACCESS_DENIED => RegReadResult::AccessDenied,
        code => RegReadResult::Error(format!("RegOpenKeyExW failed with error {code}")),
    }
}

struct KeySizeHints {
    subkey_chars: usize,
    value_name_chars: usize,
    value_data_bytes: usize,
}

fn query_key_size_hints(key: HKEY) -> KeySizeHints {
    let mut max_subkey_len = 0u32;
    let mut max_val_name_len = 0u32;
    let mut max_val_data_len = 0u32;

    // SAFETY: `key` is an open read-only HKEY handle and all non-null out pointers are valid.
    let status = unsafe {
        RegQueryInfoKeyW(
            key,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            &raw mut max_subkey_len,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut max_val_name_len,
            &raw mut max_val_data_len,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };

    if status == ERROR_SUCCESS {
        KeySizeHints {
            subkey_chars: (max_subkey_len as usize)
                .saturating_add(2)
                .clamp(256, MAX_REG_NAME_CHARS),
            value_name_chars: (max_val_name_len as usize)
                .saturating_add(2)
                .clamp(256, MAX_REG_NAME_CHARS),
            value_data_bytes: (max_val_data_len as usize)
                .saturating_add(64)
                .clamp(1024, MAX_REG_DATA_BYTES),
        }
    } else {
        KeySizeHints {
            subkey_chars: 512,
            value_name_chars: 1024,
            value_data_bytes: 4096,
        }
    }
}

fn decode_reg_value(val_type: REG_VALUE_TYPE, data: &[u8]) -> RegValue {
    match val_type {
        REG_SZ => RegValue::String(decode_utf16_nul(data)),
        REG_EXPAND_SZ => RegValue::ExpandString(decode_utf16_nul(data)),
        REG_MULTI_SZ => RegValue::MultiString(decode_utf16_multi(data)),
        REG_DWORD if data.len() >= 4 => {
            RegValue::Dword(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
        }
        REG_QWORD if data.len() >= 8 => RegValue::Qword(u64::from_le_bytes([
            data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
        ])),
        _ => RegValue::Binary(data.to_vec()),
    }
}

fn decode_utf16_nul(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn decode_utf16_multi(bytes: &[u8]) -> Vec<String> {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    units
        .split(|&u| u == 0)
        .filter(|slice| !slice.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

impl RegistryReader for WindowsRegistry {
    fn enum_values(
        &self,
        hive: RegHive,
        subkey: &str,
        view: RegView,
    ) -> RegReadResult<Vec<(String, RegValue)>> {
        let key = match open_read_only(hive, subkey, view) {
            RegReadResult::Ok(k) => k,
            RegReadResult::NotFound => return RegReadResult::NotFound,
            RegReadResult::AccessDenied => return RegReadResult::AccessDenied,
            RegReadResult::UnsupportedPlatform => return RegReadResult::UnsupportedPlatform,
            RegReadResult::OfflineUnavailable => return RegReadResult::OfflineUnavailable,
            RegReadResult::Error(e) => return RegReadResult::Error(e),
        };

        let hints = query_key_size_hints(key.0);
        let mut results = Vec::new();
        let mut index = 0u32;
        let mut retries = 0u32;
        let mut name_buf = vec![0u16; hints.value_name_chars];
        let mut data_buf = vec![0u8; hints.value_data_bytes];

        loop {
            let mut name_len = name_buf.len() as u32;
            let mut data_len = data_buf.len() as u32;
            let mut val_type: REG_VALUE_TYPE = 0;

            // SAFETY: Buffers are validly allocated and lengths match their capacity.
            let status = unsafe {
                RegEnumValueW(
                    key.0,
                    index,
                    name_buf.as_mut_ptr(),
                    &raw mut name_len,
                    ptr::null(),
                    &raw mut val_type,
                    data_buf.as_mut_ptr(),
                    &raw mut data_len,
                )
            };

            match status {
                ERROR_SUCCESS => {
                    let safe_name_len = (name_len as usize).min(name_buf.len());
                    let safe_data_len = (data_len as usize).min(data_buf.len());
                    let name = String::from_utf16_lossy(&name_buf[..safe_name_len]);
                    let value = decode_reg_value(val_type, &data_buf[..safe_data_len]);
                    results.push((name, value));
                    index += 1;
                    retries = 0;
                }
                ERROR_MORE_DATA => {
                    retries += 1;
                    if retries > MAX_MORE_DATA_RETRIES {
                        return RegReadResult::Error(format!(
                            "RegEnumValueW exceeded {MAX_MORE_DATA_RETRIES} retries at index {index}"
                        ));
                    }
                    // Per Win32 docs, `name_len` is NOT updated when `name_buf` is too small,
                    // so always grow both `name_buf` and `data_buf` up to their safety caps.
                    let next_name_len = (name_len as usize)
                        .saturating_add(256)
                        .max(name_buf.len().saturating_mul(2))
                        .min(MAX_REG_NAME_CHARS);
                    let next_data_len = (data_len as usize)
                        .saturating_add(1024)
                        .max(data_buf.len().saturating_mul(2))
                        .min(MAX_REG_DATA_BYTES);
                    if next_name_len == name_buf.len() && next_data_len == data_buf.len() {
                        return RegReadResult::Error(format!(
                            "RegEnumValueW entry at index {index} exceeds buffer safety cap ({MAX_REG_DATA_BYTES} bytes)"
                        ));
                    }
                    name_buf.resize(next_name_len, 0);
                    data_buf.resize(next_data_len, 0);
                }
                ERROR_NO_MORE_ITEMS => break,
                ERROR_ACCESS_DENIED => return RegReadResult::AccessDenied,
                code => {
                    return RegReadResult::Error(format!(
                        "RegEnumValueW failed at index {index} with error {code}"
                    ));
                }
            }
        }

        RegReadResult::Ok(results)
    }

    fn enum_subkeys(
        &self,
        hive: RegHive,
        subkey: &str,
        view: RegView,
    ) -> RegReadResult<Vec<String>> {
        let key = match open_read_only(hive, subkey, view) {
            RegReadResult::Ok(k) => k,
            RegReadResult::NotFound => return RegReadResult::NotFound,
            RegReadResult::AccessDenied => return RegReadResult::AccessDenied,
            RegReadResult::UnsupportedPlatform => return RegReadResult::UnsupportedPlatform,
            RegReadResult::OfflineUnavailable => return RegReadResult::OfflineUnavailable,
            RegReadResult::Error(e) => return RegReadResult::Error(e),
        };

        let hints = query_key_size_hints(key.0);
        let mut results = Vec::new();
        let mut index = 0u32;
        let mut retries = 0u32;
        let mut name_buf = vec![0u16; hints.subkey_chars];

        loop {
            let mut name_len = name_buf.len() as u32;
            // SAFETY: Buffer is validly allocated and `name_len` matches its length.
            let status = unsafe {
                RegEnumKeyExW(
                    key.0,
                    index,
                    name_buf.as_mut_ptr(),
                    &raw mut name_len,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };

            match status {
                ERROR_SUCCESS => {
                    let safe_name_len = (name_len as usize).min(name_buf.len());
                    let name = String::from_utf16_lossy(&name_buf[..safe_name_len]);
                    results.push(name);
                    index += 1;
                    retries = 0;
                }
                ERROR_MORE_DATA => {
                    retries += 1;
                    if retries > MAX_MORE_DATA_RETRIES || name_buf.len() >= MAX_REG_NAME_CHARS {
                        return RegReadResult::Error(format!(
                            "RegEnumKeyExW exceeded buffer growth limit at index {index}"
                        ));
                    }
                    let next_len = name_buf.len().saturating_mul(2).min(MAX_REG_NAME_CHARS);
                    name_buf.resize(next_len, 0);
                }
                ERROR_NO_MORE_ITEMS => break,
                ERROR_ACCESS_DENIED => return RegReadResult::AccessDenied,
                code => {
                    return RegReadResult::Error(format!(
                        "RegEnumKeyExW failed at index {index} with error {code}"
                    ));
                }
            }
        }

        RegReadResult::Ok(results)
    }

    fn get_value(
        &self,
        hive: RegHive,
        subkey: &str,
        name: &str,
        view: RegView,
    ) -> RegReadResult<RegValue> {
        let key = match open_read_only(hive, subkey, view) {
            RegReadResult::Ok(k) => k,
            RegReadResult::NotFound => return RegReadResult::NotFound,
            RegReadResult::AccessDenied => return RegReadResult::AccessDenied,
            RegReadResult::UnsupportedPlatform => return RegReadResult::UnsupportedPlatform,
            RegReadResult::OfflineUnavailable => return RegReadResult::OfflineUnavailable,
            RegReadResult::Error(e) => return RegReadResult::Error(e),
        };

        let wide_name = to_wide_nul(name);
        let mut val_type: REG_VALUE_TYPE = 0;
        let mut data_len = 0u32;

        // SAFETY: First call queries required buffer byte length.
        let status = unsafe {
            RegQueryValueExW(
                key.0,
                wide_name.as_ptr(),
                ptr::null(),
                &raw mut val_type,
                ptr::null_mut(),
                &raw mut data_len,
            )
        };

        match status {
            ERROR_SUCCESS => {}
            ERROR_FILE_NOT_FOUND => return RegReadResult::NotFound,
            ERROR_ACCESS_DENIED => return RegReadResult::AccessDenied,
            code => {
                return RegReadResult::Error(format!("RegQueryValueExW size query failed: {code}"));
            }
        }

        if (data_len as usize) > MAX_REG_DATA_BYTES {
            return RegReadResult::Error(format!(
                "Registry value '{name}' exceeds {MAX_REG_DATA_BYTES}-byte safety cap ({data_len} bytes)"
            ));
        }

        let mut buf_size = (data_len as usize).max(1);
        for _ in 0..=MAX_MORE_DATA_RETRIES {
            let mut data_buf = vec![0u8; buf_size];
            let mut req_len = data_buf.len() as u32;

            // SAFETY: `data_buf` has `req_len` bytes of allocated capacity.
            let status2 = unsafe {
                RegQueryValueExW(
                    key.0,
                    wide_name.as_ptr(),
                    ptr::null(),
                    &raw mut val_type,
                    data_buf.as_mut_ptr(),
                    &raw mut req_len,
                )
            };

            match status2 {
                ERROR_SUCCESS => {
                    let safe_len = (req_len as usize).min(data_buf.len());
                    return RegReadResult::Ok(decode_reg_value(val_type, &data_buf[..safe_len]));
                }
                ERROR_MORE_DATA => {
                    let next_size = (req_len as usize).max(buf_size.saturating_mul(2)).max(256);
                    if next_size > MAX_REG_DATA_BYTES {
                        return RegReadResult::Error(format!(
                            "Registry value '{name}' grew beyond {MAX_REG_DATA_BYTES}-byte safety cap"
                        ));
                    }
                    buf_size = next_size;
                }
                ERROR_FILE_NOT_FOUND => return RegReadResult::NotFound,
                ERROR_ACCESS_DENIED => return RegReadResult::AccessDenied,
                code => return RegReadResult::Error(format!("RegQueryValueExW failed: {code}")),
            }
        }

        RegReadResult::Error(format!(
            "RegQueryValueExW exceeded {MAX_MORE_DATA_RETRIES} retries for value '{name}'"
        ))
    }
}
