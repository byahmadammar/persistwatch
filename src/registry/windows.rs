//! Native Windows read-only Registry implementation (`KEY_READ` strictly).

use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ, REG_VALUE_TYPE,
};

use super::{RegHive, RegReadResult, RegValue, RegView, RegistryReader};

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
            RegReadResult::Error(e) => return RegReadResult::Error(e),
        };

        let mut results = Vec::new();
        let mut index = 0u32;
        let mut name_buf = vec![0u16; 1024];
        let mut data_buf = vec![0u8; 4096];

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
                    ptr::null_mut(),
                    &raw mut val_type,
                    data_buf.as_mut_ptr(),
                    &raw mut data_len,
                )
            };

            match status {
                ERROR_SUCCESS => {
                    let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                    let value = decode_reg_value(val_type, &data_buf[..data_len as usize]);
                    results.push((name, value));
                    index += 1;
                }
                ERROR_MORE_DATA => {
                    if (name_len as usize) >= name_buf.len() {
                        name_buf.resize((name_len as usize).saturating_add(256), 0);
                    }
                    if (data_len as usize) > data_buf.len() {
                        data_buf.resize((data_len as usize).saturating_add(1024), 0);
                    } else {
                        // Guard against API returning ERROR_MORE_DATA without updating size.
                        data_buf.resize(data_buf.len().saturating_mul(2), 0);
                    }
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
            RegReadResult::Error(e) => return RegReadResult::Error(e),
        };

        let mut results = Vec::new();
        let mut index = 0u32;
        let mut name_buf = vec![0u16; 512];

        loop {
            let mut name_len = name_buf.len() as u32;
            // SAFETY: Buffer is validly allocated and `name_len` matches its length.
            let status = unsafe {
                RegEnumKeyExW(
                    key.0,
                    index,
                    name_buf.as_mut_ptr(),
                    &raw mut name_len,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };

            match status {
                ERROR_SUCCESS => {
                    let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                    results.push(name);
                    index += 1;
                }
                ERROR_MORE_DATA => {
                    name_buf.resize(name_buf.len().saturating_mul(2), 0);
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

        let mut data_buf = vec![0u8; data_len as usize];
        // SAFETY: `data_buf` has exact byte capacity reported by the size query.
        let status2 = unsafe {
            RegQueryValueExW(
                key.0,
                wide_name.as_ptr(),
                ptr::null(),
                &raw mut val_type,
                data_buf.as_mut_ptr(),
                &raw mut data_len,
            )
        };

        match status2 {
            ERROR_SUCCESS => {
                data_buf.truncate(data_len as usize);
                RegReadResult::Ok(decode_reg_value(val_type, &data_buf))
            }
            ERROR_FILE_NOT_FOUND => RegReadResult::NotFound,
            ERROR_ACCESS_DENIED => RegReadResult::AccessDenied,
            code => RegReadResult::Error(format!("RegQueryValueExW failed: {code}")),
        }
    }
}
