//! Authenticode digital signature verification (embedded + Windows catalog)
//! and signer publisher/issuer extraction.
//!
//! On Windows (`#[cfg(windows)]`), this module calls Win32 `WinVerifyTrust`,
//! `CryptCATAdmin*`, `WTHelper*`, and `CertGetNameStringW` in strictly
//! read-only, non-interactive (`WTD_UI_NONE`) mode with cache-only revocation
//! checks to prevent network stalls.

use std::path::Path;

use crate::model::{SignatureInfo, SignatureStatus};
use crate::path_util::is_authenticode_signable;

/// Maps a `WinVerifyTrust` `LONG` status code to a strongly-typed `SignatureStatus`.
///
/// Exposed cross-platform so status-code classification can be verified by unit tests
/// on any operating system.
pub fn map_wintrust_status(code: i32, is_catalog: bool) -> SignatureStatus {
    // Win32 / WinTrust HRESULT constants (cast from unsigned hex to i32).
    const ERROR_SUCCESS_I32: i32 = 0;
    const TRUST_E_NOSIGNATURE: i32 = -2_146_762_496; // 0x800B0100
    const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = -2_146_762_749; // 0x800B0003
    const TRUST_E_PROVIDER_UNKNOWN: i32 = -2_146_762_751; // 0x800B0001
    const TRUST_E_SUBJECT_NOT_TRUSTED: i32 = -2_146_762_748; // 0x800B0004
    const TRUST_E_EXPLICIT_DISTRUST: i32 = -2_146_762_479; // 0x800B0111
    const TRUST_E_FAIL: i32 = -2_146_762_485; // 0x800B010B
    const TRUST_E_BAD_DIGEST: i32 = -2_146_869_232; // 0x80096010
    const CRYPT_E_SECURITY_SETTINGS: i32 = -2_146_885_610; // 0x80092026
    const CERT_E_EXPIRED: i32 = -2_146_762_495; // 0x800B0101
    const CERT_E_VALIDITYPERIODNESTING: i32 = -2_146_762_494; // 0x800B0102
    const CERT_E_UNTRUSTEDROOT: i32 = -2_146_762_487; // 0x800B0109
    const CERT_E_CHAINING: i32 = -2_146_762_486; // 0x800B010A
    const CERT_E_REVOKED: i32 = -2_146_762_484; // 0x800B010C

    match code {
        ERROR_SUCCESS_I32 => {
            if is_catalog {
                SignatureStatus::CatalogSigned
            } else {
                SignatureStatus::Valid
            }
        }
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
            SignatureStatus::Unsigned
        }
        TRUST_E_BAD_DIGEST
        | TRUST_E_EXPLICIT_DISTRUST
        | TRUST_E_SUBJECT_NOT_TRUSTED
        | CRYPT_E_SECURITY_SETTINGS
        | TRUST_E_FAIL => SignatureStatus::Invalid,
        CERT_E_UNTRUSTEDROOT | CERT_E_CHAINING => SignatureStatus::UntrustedRoot,
        CERT_E_EXPIRED | CERT_E_VALIDITYPERIODNESTING => SignatureStatus::Expired,
        CERT_E_REVOKED => SignatureStatus::Revoked,
        _ => SignatureStatus::Error,
    }
}

/// Verifies Authenticode signature status and publisher metadata for `path`.
pub fn verify_authenticode(path: &Path) -> SignatureInfo {
    if !path.exists() {
        return SignatureInfo::from_status(SignatureStatus::MissingFile);
    }

    let path_str = path.to_string_lossy();
    if !is_authenticode_signable(&path_str) {
        return SignatureInfo::from_status(SignatureStatus::NotApplicable);
    }

    #[cfg(windows)]
    {
        windows_impl::verify_file_windows(path)
    }
    #[cfg(not(windows))]
    {
        SignatureInfo::from_status(SignatureStatus::UnsupportedPlatform)
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext, CryptCATAdminAcquireContext2,
        CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
        CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext,
        CryptCATCatalogInfoFromContext, CATALOG_INFO,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CertGetNameStringW, CERT_NAME_ISSUER_FLAG, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain,
        WTHelperProvDataFromStateData, WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2,
        WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE,
        WTD_REVOCATION_CHECK_END_CERT, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };

    use super::map_wintrust_status;
    use crate::model::{SignatureInfo, SignatureStatus};

    fn os_to_wide_nul(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn str_to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: Handle was opened via CreateFileW and is uniquely owned.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct CatAdminGuard(isize);
    impl Drop for CatAdminGuard {
        fn drop(&mut self) {
            if self.0 != 0 {
                // SAFETY: Context was acquired via CryptCATAdminAcquireContext(2).
                unsafe {
                    CryptCATAdminReleaseContext(self.0, 0);
                }
            }
        }
    }

    pub fn verify_file_windows(path: &Path) -> SignatureInfo {
        let embedded = verify_embedded(path);
        if embedded.status != SignatureStatus::Unsigned {
            return embedded;
        }

        // Fall back to Windows Catalog verification (needed for inbox Microsoft binaries).
        verify_catalog(path).unwrap_or(embedded)
    }

    fn verify_embedded(path: &Path) -> SignatureInfo {
        let wide_path = os_to_wide_nul(path.as_os_str());
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: wide_path.as_ptr(),
            hFile: ptr::null_mut(),
            pgKnownSubject: ptr::null_mut(),
        };

        let mut trust_data = base_wintrust_data(
            WTD_CHOICE_FILE,
            WINTRUST_DATA_0 {
                pFile: &raw mut file_info,
            },
        );

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // SAFETY: `trust_data` and `file_info` remain live for the duration of the call.
        let status_code = unsafe {
            WinVerifyTrust(
                INVALID_HANDLE_VALUE,
                &raw mut action,
                (&raw mut trust_data).cast(),
            )
        };

        let (publisher, issuer) = extract_signer_names(trust_data.hWVTStateData);
        close_wintrust_state(&mut trust_data, &mut action);

        build_signature_info(status_code, false, publisher, issuer, None)
    }

    fn verify_catalog(path: &Path) -> Option<SignatureInfo> {
        let wide_path = os_to_wide_nul(path.as_os_str());
        // SAFETY: Strictly read-only file open (`GENERIC_READ`, `OPEN_EXISTING`).
        let file_handle = unsafe {
            CreateFileW(
                wide_path.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if file_handle.is_null() || file_handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let file_guard = HandleGuard(file_handle);

        let mut cat_admin: isize = 0;
        let sha256_alg = str_to_wide_nul("SHA256");
        // SAFETY: Acquires read-only Windows catalog lookup context.
        let acquired = unsafe {
            CryptCATAdminAcquireContext2(
                &raw mut cat_admin,
                ptr::null(),
                sha256_alg.as_ptr(),
                ptr::null(),
                0,
            )
        };
        if acquired == 0 {
            // Fallback to legacy SHA1 catalog admin context if SHA256 fails.
            // SAFETY: Standard fallback API.
            if unsafe { CryptCATAdminAcquireContext(&raw mut cat_admin, ptr::null(), 0) } == 0 {
                return None;
            }
        }
        let admin_guard = CatAdminGuard(cat_admin);

        let mut hash_len = 0u32;
        // SAFETY: Size probe for catalog hash buffer.
        unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                admin_guard.0,
                file_guard.0,
                &raw mut hash_len,
                ptr::null_mut(),
                0,
            );
        }
        if hash_len == 0 {
            return None;
        }

        let mut hash_buf = vec![0u8; hash_len as usize];
        // SAFETY: `hash_buf` matches probed `hash_len`.
        let calc_ok = unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                admin_guard.0,
                file_guard.0,
                &raw mut hash_len,
                hash_buf.as_mut_ptr(),
                0,
            )
        };
        if calc_ok == 0 {
            return None;
        }
        hash_buf.truncate(hash_len as usize);

        // SAFETY: Queries catalog database for a catalog matching this file hash.
        let cat_ctx = unsafe {
            CryptCATAdminEnumCatalogFromHash(
                admin_guard.0,
                hash_buf.as_mut_ptr(),
                hash_buf.len() as u32,
                0,
                ptr::null_mut(),
            )
        };
        if cat_ctx == 0 {
            return None;
        }

        let mut cat_info = CATALOG_INFO {
            cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32,
            wszCatalogFile: [0u16; 260],
        };
        // SAFETY: `cat_ctx` is non-zero and owned until released below.
        let info_ok = unsafe { CryptCATCatalogInfoFromContext(cat_ctx, &raw mut cat_info, 0) };
        // SAFETY: Releases catalog enumeration context.
        unsafe {
            CryptCATAdminReleaseCatalogContext(admin_guard.0, cat_ctx, 0);
        }
        if info_ok == 0 {
            return None;
        }

        let nul_pos = cat_info
            .wszCatalogFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(cat_info.wszCatalogFile.len());
        let catalog_path_str = String::from_utf16_lossy(&cat_info.wszCatalogFile[..nul_pos]);

        let mut member_tag_hex = String::with_capacity(hash_buf.len() * 2);
        for b in &hash_buf {
            use std::fmt::Write;
            let _ = write!(&mut member_tag_hex, "{b:02X}");
        }
        let wide_member_tag = str_to_wide_nul(&member_tag_hex);

        let mut wt_cat = WINTRUST_CATALOG_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
            dwCatalogVersion: 0,
            pcwszCatalogFilePath: cat_info.wszCatalogFile.as_ptr(),
            pcwszMemberTag: wide_member_tag.as_ptr(),
            pcwszMemberFilePath: wide_path.as_ptr(),
            hMemberFile: file_guard.0,
            pbCalculatedFileHash: hash_buf.as_mut_ptr(),
            cbCalculatedFileHash: hash_buf.len() as u32,
            pcCatalogContext: ptr::null_mut(),
            hCatAdmin: admin_guard.0,
        };

        let mut trust_data = base_wintrust_data(
            WTD_CHOICE_CATALOG,
            WINTRUST_DATA_0 {
                pCatalog: &raw mut wt_cat,
            },
        );
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;

        // SAFETY: All pointers in `wt_cat` and `trust_data` remain valid during WinVerifyTrust.
        let status_code = unsafe {
            WinVerifyTrust(
                INVALID_HANDLE_VALUE,
                &raw mut action,
                (&raw mut trust_data).cast(),
            )
        };

        let (publisher, issuer) = extract_signer_names(trust_data.hWVTStateData);
        close_wintrust_state(&mut trust_data, &mut action);

        Some(build_signature_info(
            status_code,
            true,
            publisher,
            issuer,
            Some(catalog_path_str),
        ))
    }

    fn base_wintrust_data(choice: u32, union_val: WINTRUST_DATA_0) -> WINTRUST_DATA {
        WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            pPolicyCallbackData: ptr::null_mut(),
            pSIPClientData: ptr::null_mut(),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: choice,
            Anonymous: union_val,
            dwStateAction: WTD_STATEACTION_VERIFY,
            hWVTStateData: ptr::null_mut(),
            pwszURLReference: ptr::null_mut(),
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_END_CERT,
            dwUIContext: 0,
            pSignatureSettings: ptr::null_mut(),
        }
    }

    fn close_wintrust_state(trust_data: &mut WINTRUST_DATA, action: &mut windows_sys::core::GUID) {
        if !trust_data.hWVTStateData.is_null() {
            trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
            // SAFETY: Releases provider state allocated by `WTD_STATEACTION_VERIFY`.
            unsafe {
                WinVerifyTrust(
                    INVALID_HANDLE_VALUE,
                    action,
                    ptr::from_mut::<WINTRUST_DATA>(trust_data).cast(),
                );
            }
        }
    }

    fn extract_signer_names(state_data: HANDLE) -> (Option<String>, Option<String>) {
        if state_data.is_null() {
            return (None, None);
        }

        // SAFETY: `state_data` is a live handle returned by WinVerifyTrust(WTD_STATEACTION_VERIFY).
        let prov_data = unsafe { WTHelperProvDataFromStateData(state_data) };
        if prov_data.is_null() {
            return (None, None);
        }

        // SAFETY: Queries primary signer (index 0, not countersigner).
        let signer = unsafe { WTHelperGetProvSignerFromChain(prov_data, 0, 0, 0) };
        if signer.is_null() {
            return (None, None);
        }

        // SAFETY: Queries leaf certificate (index 0) from signer chain.
        let prov_cert = unsafe { WTHelperGetProvCertFromChain(signer, 0) };
        if prov_cert.is_null() {
            return (None, None);
        }

        // SAFETY: `prov_cert` is non-null and valid while `state_data` is open.
        let cert_ctx = unsafe { (*prov_cert).pCert };
        if cert_ctx.is_null() {
            return (None, None);
        }

        let publisher = cert_name_string(cert_ctx, 0);
        let issuer = cert_name_string(cert_ctx, CERT_NAME_ISSUER_FLAG);
        (publisher, issuer)
    }

    fn cert_name_string(
        cert_ctx: *const windows_sys::Win32::Security::Cryptography::CERT_CONTEXT,
        flags: u32,
    ) -> Option<String> {
        // SAFETY: First call queries required UTF-16 character count including NUL.
        let len = unsafe {
            CertGetNameStringW(
                cert_ctx,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                flags,
                ptr::null(),
                ptr::null_mut(),
                0,
            )
        };
        if len <= 1 {
            return None;
        }
        let mut buf = vec![0u16; len as usize];
        // SAFETY: `buf` holds `len` UTF-16 code units.
        let written = unsafe {
            CertGetNameStringW(
                cert_ctx,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                flags,
                ptr::null(),
                buf.as_mut_ptr(),
                len,
            )
        };
        if written <= 1 {
            return None;
        }
        let text = String::from_utf16_lossy(&buf[..(written as usize).saturating_sub(1)]);
        let trimmed = text.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    fn build_signature_info(
        status_code: i32,
        is_catalog: bool,
        publisher: Option<String>,
        issuer: Option<String>,
        catalog_path: Option<String>,
    ) -> SignatureInfo {
        let status = map_wintrust_status(status_code, is_catalog);
        let is_microsoft = publisher
            .as_deref()
            .is_some_and(SignatureInfo::publisher_is_microsoft);
        let error_detail = if status == SignatureStatus::Error {
            Some(format!(
                "WinVerifyTrust returned 0x{:08X}",
                status_code as u32
            ))
        } else {
            None
        };

        SignatureInfo {
            status,
            publisher,
            issuer,
            is_microsoft,
            catalog_path,
            error_detail,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_wintrust_codes_accurately() {
        assert_eq!(map_wintrust_status(0, false), SignatureStatus::Valid);
        assert_eq!(map_wintrust_status(0, true), SignatureStatus::CatalogSigned);
        assert_eq!(
            map_wintrust_status(0x800B_0100_u32.cast_signed(), false),
            SignatureStatus::Unsigned
        );
        assert_eq!(
            map_wintrust_status(0x8009_6010_u32.cast_signed(), false),
            SignatureStatus::Invalid
        );
        assert_eq!(
            map_wintrust_status(0x800B_0109_u32.cast_signed(), false),
            SignatureStatus::UntrustedRoot
        );
        assert_eq!(
            map_wintrust_status(0x800B_0101_u32.cast_signed(), false),
            SignatureStatus::Expired
        );
        assert_eq!(
            map_wintrust_status(0x800B_010C_u32.cast_signed(), false),
            SignatureStatus::Revoked
        );
        assert_eq!(
            map_wintrust_status(0x8000_FFFF_u32.cast_signed(), false),
            SignatureStatus::Error
        );
    }
}
