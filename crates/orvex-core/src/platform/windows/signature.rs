//! Authenticode verification through WinVerifyTrust.
//!
//! Checks the embedded signature first; if there is none, falls back to the
//! Windows security catalogs (how most OS binaries are signed). Revocation
//! checks are limited to the local cache so verification never phones home.

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows_sys::Win32::Security::Cryptography::{
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
};
use windows_sys::Win32::Security::WinTrust::*;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};

use crate::model::{SignatureInfo, SignatureStatus};

const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100_u32 as i32;
const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B_0003_u32 as i32;
const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B_0001_u32 as i32;
const TRUST_E_BAD_DIGEST: i32 = 0x8009_6010_u32 as i32;
const TRUST_E_EXPLICIT_DISTRUST: i32 = 0x800B_0111_u32 as i32;
const TRUST_E_SUBJECT_NOT_TRUSTED: i32 = 0x800B_0004_u32 as i32;
const CERT_E_EXPIRED: i32 = 0x800B_0101_u32 as i32;
const CERT_E_REVOKED: i32 = 0x800B_010C_u32 as i32;
const CERT_E_UNTRUSTEDROOT: i32 = 0x800B_0109_u32 as i32;
const CERT_E_CHAINING: i32 = 0x800B_010A_u32 as i32;
const CRYPT_E_SECURITY_SETTINGS: i32 = 0x8009_2026_u32 as i32;
const CRYPT_E_FILE_ERROR: i32 = 0x8009_2003_u32 as i32;

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn wide_str(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Read the leaf signer's display name out of a completed WinVerifyTrust state.
unsafe fn signer_from_state(state: HANDLE) -> Option<String> {
    unsafe {
        if state.is_null() {
            return None;
        }
        let prov = WTHelperProvDataFromStateData(state);
        if prov.is_null() {
            return None;
        }
        let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
        if sgnr.is_null() || (*sgnr).csCertChain == 0 || (*sgnr).pasCertChain.is_null() {
            return None;
        }
        let cert = (*(*sgnr).pasCertChain).pCert;
        if cert.is_null() {
            return None;
        }
        let mut buf = [0u16; 512];
        let n = CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            null(),
            buf.as_mut_ptr(),
            buf.len() as u32,
        );
        if n <= 1 {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..(n as usize - 1)]))
    }
}

/// Run WinVerifyTrust with the given union choice; returns (status, signer).
unsafe fn run_verify(
    choice: WINTRUST_DATA_UNION_CHOICE,
    union: WINTRUST_DATA_0,
) -> (i32, Option<String>) {
    unsafe {
        let mut data: WINTRUST_DATA = zeroed();
        data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = choice;
        data.Anonymous = union;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let hwnd = INVALID_HANDLE_VALUE as _;
        let status = WinVerifyTrust(hwnd, &mut action, &mut data as *mut _ as *mut c_void);
        let signer = signer_from_state(data.hWVTStateData);

        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(hwnd, &mut action, &mut data as *mut _ as *mut c_void);
        (status, signer)
    }
}

fn verify_embedded(path_w: &[u16]) -> (i32, Option<String>) {
    unsafe {
        let mut file: WINTRUST_FILE_INFO = zeroed();
        file.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
        file.pcwszFilePath = path_w.as_ptr();
        run_verify(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut file })
    }
}

/// Verify a file against the installed security catalogs.
fn verify_catalog(path_w: &[u16]) -> Option<(i32, Option<String>)> {
    unsafe {
        let mut admin: isize = 0;
        let alg = wide_str("SHA256");
        if CryptCATAdminAcquireContext2(&mut admin, null(), alg.as_ptr(), null(), 0) == 0 {
            return None;
        }
        let file = CreateFileW(
            path_w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        );
        if file == INVALID_HANDLE_VALUE {
            CryptCATAdminReleaseContext(admin, 0);
            return None;
        }

        let mut hash_len: u32 = 0;
        CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut hash_len, null_mut(), 0);
        let mut result = None;
        if hash_len > 0 && hash_len <= 256 {
            let mut hash = vec![0u8; hash_len as usize];
            if CryptCATAdminCalcHashFromFileHandle2(
                admin,
                file,
                &mut hash_len,
                hash.as_mut_ptr(),
                0,
            ) != 0
            {
                let cat =
                    CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), hash_len, 0, null_mut());
                if cat != 0 {
                    let mut info: CATALOG_INFO = zeroed();
                    info.cbStruct = size_of::<CATALOG_INFO>() as u32;
                    if CryptCATCatalogInfoFromContext(cat, &mut info, 0) != 0 {
                        let tag = wide_str(&hex::encode_upper(&hash));
                        let mut ci: WINTRUST_CATALOG_INFO = zeroed();
                        ci.cbStruct = size_of::<WINTRUST_CATALOG_INFO>() as u32;
                        ci.pcwszCatalogFilePath = info.wszCatalogFile.as_ptr();
                        ci.pcwszMemberTag = tag.as_ptr();
                        ci.pcwszMemberFilePath = path_w.as_ptr();
                        ci.hMemberFile = file;
                        ci.pbCalculatedFileHash = hash.as_mut_ptr();
                        ci.cbCalculatedFileHash = hash_len;
                        ci.hCatAdmin = admin;
                        result = Some(run_verify(
                            WTD_CHOICE_CATALOG,
                            WINTRUST_DATA_0 { pCatalog: &mut ci },
                        ));
                    }
                    CryptCATAdminReleaseCatalogContext(admin, cat, 0);
                }
            }
        }
        CloseHandle(file);
        CryptCATAdminReleaseContext(admin, 0);
        result
    }
}

pub fn verify(path: &Path) -> SignatureInfo {
    let path_w = wide(path.as_os_str());
    let (status, signer) = verify_embedded(&path_w);

    let info =
        |status: SignatureStatus, signer: Option<String>, code: i32, detail: &str| SignatureInfo {
            status,
            signer,
            code: Some(code as i64),
            detail: detail.to_string(),
        };

    match status {
        0 => info(
            SignatureStatus::Signed,
            signer,
            0,
            "Valid digital signature.",
        ),
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
            match verify_catalog(&path_w) {
                Some((0, cat_signer)) => info(
                    SignatureStatus::CatalogSigned,
                    cat_signer,
                    0,
                    "Signed through a Windows security catalog.",
                ),
                _ if status == TRUST_E_NOSIGNATURE => info(
                    SignatureStatus::Unsigned,
                    None,
                    status,
                    "The file has no digital signature.",
                ),
                _ => info(
                    SignatureStatus::NotApplicable,
                    None,
                    status,
                    "This file type does not carry a digital signature.",
                ),
            }
        }
        TRUST_E_BAD_DIGEST => info(
            SignatureStatus::Tampered,
            signer,
            status,
            "The file was modified after it was signed. The signature no longer matches its contents.",
        ),
        CERT_E_EXPIRED => info(
            SignatureStatus::Untrusted,
            signer,
            status,
            "The signing certificate has expired.",
        ),
        CERT_E_REVOKED => info(
            SignatureStatus::Untrusted,
            signer,
            status,
            "The signing certificate was revoked, often because it was stolen or misused.",
        ),
        CERT_E_UNTRUSTEDROOT | CERT_E_CHAINING => info(
            SignatureStatus::Untrusted,
            signer,
            status,
            "Signed with a certificate that does not chain to a trusted authority (possibly self-signed).",
        ),
        TRUST_E_EXPLICIT_DISTRUST | TRUST_E_SUBJECT_NOT_TRUSTED | CRYPT_E_SECURITY_SETTINGS => {
            info(
                SignatureStatus::Untrusted,
                signer,
                status,
                "The signature is explicitly distrusted on this system.",
            )
        }
        CRYPT_E_FILE_ERROR => info(
            SignatureStatus::Error,
            None,
            status,
            "The file could not be read for verification.",
        ),
        other => info(
            SignatureStatus::Untrusted,
            signer,
            other,
            &format!(
                "Signature verification failed (code 0x{:08X}).",
                other as u32
            ),
        ),
    }
}
