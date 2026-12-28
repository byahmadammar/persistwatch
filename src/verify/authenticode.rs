//! Authenticode digital signature verification (embedded + Windows catalog)
//! and signer publisher/issuer extraction.
//!
//! On Windows (`#[cfg(windows)]`), this module calls Win32 `WinVerifyTrust`,
//! `CryptCATAdmin*`, `WTHelper*`, and `CertGetNameStringW` in strictly
//! read-only, non-interactive (`WTD_UI_NONE`) mode with cache-only revocation
//! checks to prevent network stalls.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::model::{SignatureInfo, SignatureStatus};
use crate::path_util::is_authenticode_signable;

/// Known first-party Microsoft Root CA certificate SHA-256 thumbprints (lowercase hex).
///
/// Used alongside `WinVerifyTrust` chain trust (`status.is_trusted()`) and exact leaf
/// subject CN matching to prevent certificate spoofing (e.g., self-signed or third-party
/// certificates claiming `CN=Microsoft Corporation`).
pub const MICROSOFT_ROOT_CA_SHA256: &[&str] = &[
    // Microsoft Root Certificate Authority 2011 (MicRooCerAut2011_2011_03_22.crt)
    "847df6a78497943f27fc72eb93f9a637320a02b561d0a91b09e87a7807ed7c61",
    // Microsoft Root Certificate Authority 2010 (MicRooCerAut_2010-06-23.crt)
    "df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e",
    // Microsoft ECC Product Root Certificate Authority 2018
    "caca93b9d23d2b6fa76e8b8471931e0df3ec6f63af3cdbb936c41954a1872326",
    // Microsoft RSA Root Certificate Authority 2017
    "c741f70f4b2a8d88bf2e71c14122ef53ef10eba0cfa5e64cfa20f418853073e0",
    // Microsoft ECC Root Certificate Authority 2017
    "358df39d764af9e1b766e9c972df352ee15cfac227af6ad1d70e8e4a6edcba02",
    // Microsoft Root Certificate Authority (2001)
    "885de64c340e3ea70658f01e1145f957fcda27aabeea1ab9faa9fdb0102d4077",
    // Microsoft Root Authority (1997)
    "f38406e540d7a9d90cb4a9479299640ffb6df9e224ecc7a01c0d9558d8dad77d",
];

/// Returns `true` iff `status` is cryptographically trusted (`Valid` or `CatalogSigned`),
/// the leaf `publisher` matches an exact first-party Microsoft signer CN, AND the verified
/// certificate chain's root CA matches a known Microsoft Root CA SHA-256 thumbprint.
pub fn is_verified_microsoft_signer(
    status: SignatureStatus,
    publisher: Option<&str>,
    root_sha256: Option<&str>,
) -> bool {
    if !status.is_trusted() {
        return false;
    }
    if !publisher.is_some_and(SignatureInfo::publisher_is_microsoft) {
        return false;
    }
    let Some(root_hex) = root_sha256 else {
        return false;
    };
    MICROSOFT_ROOT_CA_SHA256
        .iter()
        .any(|known| known.eq_ignore_ascii_case(root_hex.trim()))
}

/// Sniffs the first two bytes of `path` in strict read-only mode to detect PE/MZ
/// binaries regardless of filename extension (e.g., renamed `.dat`, `.bin`, or `.tmp` DLLs).
pub fn has_pe_magic(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 2];
    file.read_exact(&mut magic).is_ok() && magic == *b"MZ"
}

/// Maps a `WinVerifyTrust` `LONG` status code to a strongly-typed `SignatureStatus`.
///
/// Exposed cross-platform so status-code classification can be verified by unit tests
/// on any operating system.
pub fn map_wintrust_status(code: i32, is_catalog: bool) -> SignatureStatus {
    // Compare as unsigned Win32 HRESULT bit patterns (MSRV 1.85 compatible).
    const ERROR_SUCCESS_U32: u32 = 0x0000_0000;
    const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
    const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B_0003;
    const TRUST_E_PROVIDER_UNKNOWN: u32 = 0x800B_0001;
    const TRUST_E_SUBJECT_NOT_TRUSTED: u32 = 0x800B_0004;
    const TRUST_E_EXPLICIT_DISTRUST: u32 = 0x800B_0111;
    const TRUST_E_FAIL: u32 = 0x800B_010B;
    const TRUST_E_BAD_DIGEST: u32 = 0x8009_6010;
    const TRUST_E_TIME_STAMP: u32 = 0x8009_6005;
    const CRYPT_E_SECURITY_SETTINGS: u32 = 0x8009_2026;
    const CERT_E_EXPIRED: u32 = 0x800B_0101;
    const CERT_E_VALIDITYPERIODNESTING: u32 = 0x800B_0102;
    const CERT_E_PURPOSE: u32 = 0x800B_0106;
    const CERT_E_UNTRUSTEDROOT: u32 = 0x800B_0109;
    const CERT_E_CHAINING: u32 = 0x800B_010A;
    const CERT_E_REVOKED: u32 = 0x800B_010C;
    const CERT_E_UNTRUSTEDTESTROOT: u32 = 0x800B_010D;
    const CERT_E_WRONG_USAGE: u32 = 0x800B_0110;

    let raw = u32::from_ne_bytes(code.to_ne_bytes());
    match raw {
        ERROR_SUCCESS_U32 => {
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
        | TRUST_E_TIME_STAMP
        | CRYPT_E_SECURITY_SETTINGS
        | TRUST_E_FAIL
        | CERT_E_PURPOSE
        | CERT_E_WRONG_USAGE => SignatureStatus::Invalid,
        CERT_E_UNTRUSTEDROOT | CERT_E_CHAINING | CERT_E_UNTRUSTEDTESTROOT => {
            SignatureStatus::UntrustedRoot
        }
        CERT_E_EXPIRED | CERT_E_VALIDITYPERIODNESTING => SignatureStatus::Expired,
        CERT_E_REVOKED => SignatureStatus::Revoked,
        // Includes CRYPT_E_FILE_ERROR (0x8009_2003) and any unrecognized OS/crypto errors.
        _ => SignatureStatus::Error,
    }
}

/// Verifies Authenticode signature status and publisher metadata for `path`.
pub fn verify_authenticode(path: &Path) -> SignatureInfo {
    if !path.exists() {
        return SignatureInfo::from_status(SignatureStatus::MissingFile);
    }

    let path_str = path.to_string_lossy();
    if !is_authenticode_signable(&path_str) && !has_pe_magic(path) {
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
    use std::fmt::Write as _;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;

    use sha2::{Digest, Sha256};
    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext, CryptCATAdminAcquireContext2,
        CryptCATAdminCalcHashFromFileHandle, CryptCATAdminCalcHashFromFileHandle2,
        CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
        CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CryptCATClose,
        CryptCATEnumerateMember, CryptCATOpen, CATALOG_INFO, CRYPTCATMEMBER,
        CRYPTCAT_OPEN_EXISTING,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CertGetNameStringW, CERT_CONTEXT, CERT_NAME_ISSUER_FLAG, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain,
        WTHelperProvDataFromStateData, WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2,
        WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE,
        WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };

    use super::{is_verified_microsoft_signer, map_wintrust_status};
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

    struct CatHandleGuard(HANDLE);
    impl Drop for CatHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: Handle was opened via CryptCATOpen and is uniquely owned.
                unsafe {
                    CryptCATClose(self.0);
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

        let (publisher, issuer, root_sha256) = extract_signer_info(trust_data.hWVTStateData);
        close_wintrust_state(&mut trust_data, &mut action);

        build_signature_info(
            status_code,
            false,
            publisher,
            issuer,
            root_sha256.as_deref(),
            None,
        )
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

        // Try SHA-256 catalogs first; if none validate as trusted, fall back to legacy SHA-1.
        let sha256_res = verify_catalog_for_algorithm(&wide_path, file_guard.0, "SHA256");
        if sha256_res
            .as_ref()
            .is_some_and(|info| info.status.is_trusted())
        {
            return sha256_res;
        }

        let sha1_res = verify_catalog_for_algorithm(&wide_path, file_guard.0, "SHA1");
        if sha1_res
            .as_ref()
            .is_some_and(|info| info.status.is_trusted())
        {
            return sha1_res;
        }

        sha256_res.or(sha1_res)
    }

    fn verify_catalog_for_algorithm(
        wide_path: &[u16],
        file_handle: HANDLE,
        alg_name: &str,
    ) -> Option<SignatureInfo> {
        let mut cat_admin: isize = 0;
        let alg_wide = str_to_wide_nul(alg_name);
        let mut used_legacy_sha1 = false;

        // SAFETY: Acquires read-only Windows catalog lookup context for `alg_name`.
        let acquired = unsafe {
            CryptCATAdminAcquireContext2(
                &raw mut cat_admin,
                ptr::null(),
                alg_wide.as_ptr(),
                ptr::null(),
                0,
            )
        };
        if acquired == 0 {
            if alg_name != "SHA1" {
                return None;
            }
            // SAFETY: Legacy SHA-1 fallback context API.
            if unsafe { CryptCATAdminAcquireContext(&raw mut cat_admin, ptr::null(), 0) } == 0 {
                return None;
            }
            used_legacy_sha1 = true;
        }
        let admin_guard = CatAdminGuard(cat_admin);

        let mut hash_len = 0u32;
        if used_legacy_sha1 {
            // SAFETY: Size probe for legacy SHA-1 catalog hash.
            unsafe {
                CryptCATAdminCalcHashFromFileHandle(
                    file_handle,
                    &raw mut hash_len,
                    ptr::null_mut(),
                    0,
                );
            }
        } else {
            // SAFETY: Size probe for catalog hash buffer.
            unsafe {
                CryptCATAdminCalcHashFromFileHandle2(
                    admin_guard.0,
                    file_handle,
                    &raw mut hash_len,
                    ptr::null_mut(),
                    0,
                );
            }
        }
        if hash_len == 0 {
            return None;
        }

        let mut hash_buf = vec![0u8; hash_len as usize];
        let calc_ok = if used_legacy_sha1 {
            // SAFETY: `hash_buf` matches probed `hash_len`.
            unsafe {
                CryptCATAdminCalcHashFromFileHandle(
                    file_handle,
                    &raw mut hash_len,
                    hash_buf.as_mut_ptr(),
                    0,
                )
            }
        } else {
            // SAFETY: `hash_buf` matches probed `hash_len`.
            unsafe {
                CryptCATAdminCalcHashFromFileHandle2(
                    admin_guard.0,
                    file_handle,
                    &raw mut hash_len,
                    hash_buf.as_mut_ptr(),
                    0,
                )
            }
        };
        if calc_ok == 0 {
            return None;
        }
        hash_buf.truncate((hash_len as usize).min(hash_buf.len()));

        let mut member_tag_hex = String::with_capacity(hash_buf.len() * 2);
        for b in &hash_buf {
            let _ = write!(&mut member_tag_hex, "{b:02X}");
        }
        let default_member_tag = str_to_wide_nul(&member_tag_hex);

        let mut prev_ctx: isize = 0;
        let mut best_failure: Option<SignatureInfo> = None;

        // Enumerate EVERY matching catalog (superseded/expired catalogs may precede a valid one).
        // Per Win32 docs, `CryptCATAdminEnumCatalogFromHash` automatically releases `prev_ctx`
        // when called again, so we only release `prev_ctx` manually if exiting the loop early.
        loop {
            // SAFETY: Passes `admin_guard.0` and `prev_ctx` to enumerate all matching catalogs.
            let cat_ctx = unsafe {
                CryptCATAdminEnumCatalogFromHash(
                    admin_guard.0,
                    hash_buf.as_ptr(),
                    hash_buf.len() as u32,
                    0,
                    &raw mut prev_ctx,
                )
            };
            if cat_ctx == 0 {
                break;
            }
            prev_ctx = cat_ctx;

            let mut cat_info = CATALOG_INFO {
                cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32,
                wszCatalogFile: [0u16; 260],
            };
            // SAFETY: `cat_ctx` is non-zero and valid until the next enum call or release.
            let info_ok = unsafe { CryptCATCatalogInfoFromContext(cat_ctx, &raw mut cat_info, 0) };
            if info_ok == 0 {
                continue;
            }

            let nul_pos = cat_info
                .wszCatalogFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(cat_info.wszCatalogFile.len());
            let catalog_path_str = String::from_utf16_lossy(&cat_info.wszCatalogFile[..nul_pos]);
            let wide_cat_path = str_to_wide_nul(&catalog_path_str);

            let mut sig = verify_catalog_entry(
                admin_guard.0,
                file_handle,
                wide_path,
                &wide_cat_path,
                &catalog_path_str,
                &default_member_tag,
                &mut hash_buf,
            );

            // Some OEM / third-party catalogs use custom reference tags instead of uppercase hex.
            if sig.status == SignatureStatus::Unsigned {
                if let Some(custom_tag) = find_catalog_member_tag(&wide_cat_path, &hash_buf)
                    .filter(|tag| tag != &default_member_tag)
                {
                    sig = verify_catalog_entry(
                        admin_guard.0,
                        file_handle,
                        wide_path,
                        &wide_cat_path,
                        &catalog_path_str,
                        &custom_tag,
                        &mut hash_buf,
                    );
                }
            }

            if sig.status.is_trusted() {
                // SAFETY: Early loop exit — release the active catalog handle cleanly.
                unsafe {
                    CryptCATAdminReleaseCatalogContext(admin_guard.0, prev_ctx, 0);
                }
                return Some(sig);
            }

            if best_failure.is_none() && sig.status != SignatureStatus::Unsigned {
                best_failure = Some(sig);
            }
        }

        best_failure
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_catalog_entry(
        cat_admin: isize,
        file_handle: HANDLE,
        wide_member_path: &[u16],
        wide_cat_path: &[u16],
        catalog_path_str: &str,
        wide_member_tag: &[u16],
        hash_buf: &mut [u8],
    ) -> SignatureInfo {
        let mut wt_cat = WINTRUST_CATALOG_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
            dwCatalogVersion: 0,
            pcwszCatalogFilePath: wide_cat_path.as_ptr(),
            pcwszMemberTag: wide_member_tag.as_ptr(),
            pcwszMemberFilePath: wide_member_path.as_ptr(),
            hMemberFile: file_handle,
            pbCalculatedFileHash: hash_buf.as_mut_ptr(),
            cbCalculatedFileHash: hash_buf.len() as u32,
            pcCatalogContext: ptr::null_mut(),
            hCatAdmin: cat_admin,
        };

        let mut trust_data = base_wintrust_data(
            WTD_CHOICE_CATALOG,
            WINTRUST_DATA_0 {
                pCatalog: &raw mut wt_cat,
            },
        );
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;

        // SAFETY: All pointers in `wt_cat` and `trust_data` remain live during WinVerifyTrust.
        let status_code = unsafe {
            WinVerifyTrust(
                INVALID_HANDLE_VALUE,
                &raw mut action,
                (&raw mut trust_data).cast(),
            )
        };

        let (publisher, issuer, root_sha256) = extract_signer_info(trust_data.hWVTStateData);
        close_wintrust_state(&mut trust_data, &mut action);

        build_signature_info(
            status_code,
            true,
            publisher,
            issuer,
            root_sha256.as_deref(),
            Some(catalog_path_str.to_string()),
        )
    }

    fn find_catalog_member_tag(wide_cat_path: &[u16], hash_buf: &[u8]) -> Option<Vec<u16>> {
        // SAFETY: Strictly opens an existing catalog file read-only (`CRYPTCAT_OPEN_EXISTING`).
        let cat_handle =
            unsafe { CryptCATOpen(wide_cat_path.as_ptr(), CRYPTCAT_OPEN_EXISTING, 0, 0, 0) };
        if cat_handle.is_null() || cat_handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let cat_guard = CatHandleGuard(cat_handle);

        let mut prev_member: *mut CRYPTCATMEMBER = ptr::null_mut();
        loop {
            // SAFETY: Enumerates catalog members owned by `cat_guard.0`.
            let member = unsafe { CryptCATEnumerateMember(cat_guard.0, prev_member) };
            if member.is_null() {
                return None;
            }
            prev_member = member;

            // SAFETY: `member` is a valid non-null pointer owned by the open catalog store.
            let (indirect, tag_ptr) =
                unsafe { ((*member).pIndirectData, (*member).pwszReferenceTag) };
            if indirect.is_null() || tag_ptr.is_null() {
                continue;
            }
            // SAFETY: `indirect` is non-null and valid while `cat_guard` is open.
            let digest = unsafe { (*indirect).Digest };
            if digest.pbData.is_null() || (digest.cbData as usize) != hash_buf.len() {
                continue;
            }
            // SAFETY: `digest.pbData` points to `digest.cbData` bytes inside the catalog member.
            let digest_bytes =
                unsafe { std::slice::from_raw_parts(digest.pbData, digest.cbData as usize) };
            if digest_bytes == hash_buf {
                let mut wide = Vec::new();
                for offset in 0..4096 {
                    // SAFETY: Walks NUL-terminated UTF-16 `pwszReferenceTag` up to 4096 code units.
                    let unit = unsafe { *tag_ptr.add(offset) };
                    wide.push(unit);
                    if unit == 0 {
                        return Some(wide);
                    }
                }
                wide.push(0);
                return Some(wide);
            }
        }
    }

    fn base_wintrust_data(choice: u32, union_val: WINTRUST_DATA_0) -> WINTRUST_DATA {
        WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            pPolicyCallbackData: ptr::null_mut(),
            pSIPClientData: ptr::null_mut(),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
            dwUnionChoice: choice,
            Anonymous: union_val,
            dwStateAction: WTD_STATEACTION_VERIFY,
            hWVTStateData: ptr::null_mut(),
            pwszURLReference: ptr::null_mut(),
            dwProvFlags: WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | WTD_CACHE_ONLY_URL_RETRIEVAL,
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

    fn extract_signer_info(state_data: HANDLE) -> (Option<String>, Option<String>, Option<String>) {
        if state_data.is_null() {
            return (None, None, None);
        }

        // SAFETY: `state_data` is a live handle returned by WinVerifyTrust(WTD_STATEACTION_VERIFY).
        let prov_data = unsafe { WTHelperProvDataFromStateData(state_data) };
        if prov_data.is_null() {
            return (None, None, None);
        }

        // SAFETY: Queries primary signer (index 0, not countersigner).
        let signer = unsafe { WTHelperGetProvSignerFromChain(prov_data, 0, 0, 0) };
        if signer.is_null() {
            return (None, None, None);
        }

        // SAFETY: Queries leaf certificate (index 0) from signer chain.
        let prov_cert = unsafe { WTHelperGetProvCertFromChain(signer, 0) };
        let (publisher, issuer) = if prov_cert.is_null() {
            (None, None)
        } else {
            // SAFETY: `prov_cert` is non-null and valid while `state_data` is open.
            let cert_ctx = unsafe { (*prov_cert).pCert };
            if cert_ctx.is_null() {
                (None, None)
            } else {
                (
                    cert_name_string(cert_ctx, 0),
                    cert_name_string(cert_ctx, CERT_NAME_ISSUER_FLAG),
                )
            }
        };

        // Extract the root CA certificate (last element in verified chain) for thumbprint pinning.
        // SAFETY: `signer` is non-null and valid while `state_data` is open.
        let chain_len = unsafe { (*signer).csCertChain };
        let root_sha256 = if chain_len > 0 {
            // SAFETY: `chain_len - 1` is the valid last index in the signer's certificate chain.
            let root_prov_cert = unsafe { WTHelperGetProvCertFromChain(signer, chain_len - 1) };
            if root_prov_cert.is_null() {
                None
            } else {
                // SAFETY: `root_prov_cert` is non-null and valid while `state_data` is open.
                let root_ctx = unsafe { (*root_prov_cert).pCert };
                cert_sha256_hex(root_ctx)
            }
        } else {
            None
        };

        (publisher, issuer, root_sha256)
    }

    fn cert_sha256_hex(cert_ctx: *const CERT_CONTEXT) -> Option<String> {
        if cert_ctx.is_null() {
            return None;
        }
        // SAFETY: `cert_ctx` is a valid CERT_CONTEXT owned by the open WinVerifyTrust state.
        let (ptr, len) = unsafe {
            (
                (*cert_ctx).pbCertEncoded,
                (*cert_ctx).cbCertEncoded as usize,
            )
        };
        if ptr.is_null() || len == 0 {
            return None;
        }
        // SAFETY: `pbCertEncoded` points to `cbCertEncoded` initialized DER bytes.
        let der = unsafe { std::slice::from_raw_parts(ptr, len) };
        let digest = Sha256::digest(der);
        Some(crate::verify::bytes_to_hex(&digest))
    }

    fn cert_name_string(cert_ctx: *const CERT_CONTEXT, flags: u32) -> Option<String> {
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
        let safe_end = (written as usize).min(buf.len()).saturating_sub(1);
        let text = String::from_utf16_lossy(&buf[..safe_end]);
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
        root_sha256: Option<&str>,
        catalog_path: Option<String>,
    ) -> SignatureInfo {
        let status = map_wintrust_status(status_code, is_catalog);
        let is_microsoft = is_verified_microsoft_signer(status, publisher.as_deref(), root_sha256);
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
    use std::fs;
    use tempfile::TempDir;

    use super::*;

    fn hresult(code: u32) -> i32 {
        i32::from_ne_bytes(code.to_ne_bytes())
    }

    #[test]
    fn maps_wintrust_codes_accurately() {
        assert_eq!(map_wintrust_status(0, false), SignatureStatus::Valid);
        assert_eq!(map_wintrust_status(0, true), SignatureStatus::CatalogSigned);
        assert_eq!(
            map_wintrust_status(hresult(0x800B_0100), false),
            SignatureStatus::Unsigned
        );
        assert_eq!(
            map_wintrust_status(hresult(0x8009_6010), false),
            SignatureStatus::Invalid
        );
        assert_eq!(
            map_wintrust_status(hresult(0x8009_6005), false),
            SignatureStatus::Invalid
        );
        assert_eq!(
            map_wintrust_status(hresult(0x800B_0106), false),
            SignatureStatus::Invalid
        );
        assert_eq!(
            map_wintrust_status(hresult(0x800B_0110), false),
            SignatureStatus::Invalid
        );
        assert_eq!(
            map_wintrust_status(hresult(0x800B_0109), false),
            SignatureStatus::UntrustedRoot
        );
        assert_eq!(
            map_wintrust_status(hresult(0x800B_010D), false),
            SignatureStatus::UntrustedRoot
        );
        assert_eq!(
            map_wintrust_status(hresult(0x800B_0101), false),
            SignatureStatus::Expired
        );
        assert_eq!(
            map_wintrust_status(hresult(0x800B_010C), false),
            SignatureStatus::Revoked
        );
        assert_eq!(
            map_wintrust_status(hresult(0x8009_2003), false),
            SignatureStatus::Error
        );
        assert_eq!(
            map_wintrust_status(hresult(0x8000_FFFF), false),
            SignatureStatus::Error
        );
    }

    #[test]
    fn verified_microsoft_signer_blocks_spoofing_and_untrusted_chains() {
        let ms_root_2011 = MICROSOFT_ROOT_CA_SHA256[0];
        let rogue_root = "0".repeat(64);

        // Legitimate Microsoft-signed binary chaining to Microsoft Root CA 2011.
        assert!(is_verified_microsoft_signer(
            SignatureStatus::Valid,
            Some("Microsoft Corporation"),
            Some(ms_root_2011)
        ));
        assert!(is_verified_microsoft_signer(
            SignatureStatus::CatalogSigned,
            Some("Microsoft Windows"),
            Some(MICROSOFT_ROOT_CA_SHA256[1])
        ));

        // Expired / self-signed / revoked / invalid cert with Microsoft CN MUST be rejected.
        for bad_status in [
            SignatureStatus::Expired,
            SignatureStatus::UntrustedRoot,
            SignatureStatus::Revoked,
            SignatureStatus::Invalid,
            SignatureStatus::Unsigned,
            SignatureStatus::Error,
        ] {
            assert!(!is_verified_microsoft_signer(
                bad_status,
                Some("Microsoft Corporation"),
                Some(ms_root_2011)
            ));
        }

        // Valid cert chaining to a non-Microsoft root CA MUST be rejected even with exact CN.
        assert!(!is_verified_microsoft_signer(
            SignatureStatus::Valid,
            Some("Microsoft Corporation"),
            Some(&rogue_root)
        ));
        assert!(!is_verified_microsoft_signer(
            SignatureStatus::Valid,
            Some("Microsoft Corporation"),
            None
        ));

        // Loose substring spoofing CN MUST be rejected even under a known root.
        assert!(!is_verified_microsoft_signer(
            SignatureStatus::Valid,
            Some("Fake Microsoft Corporation Evil Ltd"),
            Some(ms_root_2011)
        ));
    }

    #[test]
    fn sniffs_pe_mz_magic_on_renamed_extensions() {
        let dir = TempDir::new().unwrap();
        let renamed_pe = dir.path().join("implant.dat");
        fs::write(&renamed_pe, b"MZ\x90\x00\x03\x00\x00\x00").unwrap();
        assert!(has_pe_magic(&renamed_pe));

        let plain_dat = dir.path().join("config.dat");
        fs::write(&plain_dat, b"just plain text").unwrap();
        assert!(!has_pe_magic(&plain_dat));

        // On non-Windows hosts, a PE disguised as `.dat` must NOT short-circuit to NotApplicable.
        let sig_pe = verify_authenticode(&renamed_pe);
        assert_ne!(sig_pe.status, SignatureStatus::NotApplicable);

        let sig_plain = verify_authenticode(&plain_dat);
        assert_eq!(sig_plain.status, SignatureStatus::NotApplicable);
    }
}
