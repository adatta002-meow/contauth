//! Vault master key sealed with DPAPI (machine scope, because the service
//! runs as LocalSystem) and stored in a directory whose DACL grants access to
//! SYSTEM and Administrators only.

use crate::windows::{os_err, state_dir, wide};
use crate::{random_key, PlatformError, Result};
use std::path::{Path, PathBuf};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{LocalFree, ERROR_ALREADY_EXISTS, HLOCAL};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::CreateDirectoryW;
use zeroize::Zeroizing;

/// Additional DPAPI entropy binding the blob to this application.
const ENTROPY: &[u8] = b"CadenceGuard/vault-master-key/v1";

/// SDDL for the private state directory: SYSTEM + Administrators full control, inherited, protected.
pub const PRIVATE_DIR_SDDL: &str = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)";
/// SDDL for the public state directory: as above plus read for interactive users (public key).
pub const PUBLIC_DIR_SDDL: &str = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GR;;;IU)";

pub struct SecurityDescriptor(pub PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    pub fn from_sddl(sddl: &str) -> Result<Self> {
        let w = wide(sddl);
        let mut psd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: valid NUL-terminated SDDL; psd freed with LocalFree in Drop.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(w.as_ptr()), SDDL_REVISION_1, &mut psd, None)
                .map_err(|e| os_err("ConvertStringSecurityDescriptorToSecurityDescriptorW", e))?;
        }
        Ok(Self(psd))
    }

    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0 .0,
            bInheritHandle: false.into(),
        }
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0 .0)));
        }
    }
}

// SAFETY: the descriptor is immutable after creation.
unsafe impl Send for SecurityDescriptor {}
unsafe impl Sync for SecurityDescriptor {}

pub fn create_dir_with_sddl(path: &Path, sddl: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let sd = SecurityDescriptor::from_sddl(sddl)?;
    let sa = sd.attributes();
    let w = wide(&path.to_string_lossy());
    // SAFETY: valid path and security attributes.
    match unsafe { CreateDirectoryW(PCWSTR(w.as_ptr()), Some(&sa)) } {
        Ok(()) => Ok(()),
        Err(e) if e.code() == ERROR_ALREADY_EXISTS.to_hresult() => Ok(()),
        Err(e) => Err(os_err("CreateDirectoryW", e)),
    }
}

pub fn private_dir() -> PathBuf {
    state_dir().join("private")
}

fn blob_to_vec(b: &CRYPT_INTEGER_BLOB) -> Vec<u8> {
    // SAFETY: DPAPI returned cbData valid bytes at pbData.
    unsafe { std::slice::from_raw_parts(b.pbData, b.cbData as usize).to_vec() }
}

pub fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let entropy = CRYPT_INTEGER_BLOB { cbData: ENTROPY.len() as u32, pbData: ENTROPY.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: input/entropy outlive the call; output freed with LocalFree.
    unsafe {
        CryptProtectData(
            &input,
            w!("Cadence Guard vault key"),
            Some(&entropy),
            None,
            None,
            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
        .map_err(|e| os_err("CryptProtectData", e))?;
        let v = blob_to_vec(&out);
        let _ = LocalFree(Some(HLOCAL(out.pbData as *mut _)));
        Ok(v)
    }
}

pub fn dpapi_unprotect(blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let input = CRYPT_INTEGER_BLOB { cbData: blob.len() as u32, pbData: blob.as_ptr() as *mut u8 };
    let entropy = CRYPT_INTEGER_BLOB { cbData: ENTROPY.len() as u32, pbData: ENTROPY.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: as above; plaintext wiped before LocalFree.
    unsafe {
        CryptUnprotectData(&input, None, Some(&entropy), None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)
            .map_err(|e| os_err("CryptUnprotectData", e))?;
        let v = Zeroizing::new(blob_to_vec(&out));
        std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
        let _ = LocalFree(Some(HLOCAL(out.pbData as *mut _)));
        Ok(v)
    }
}

pub fn load_or_create_master_key() -> Result<Zeroizing<[u8; 32]>> {
    let dir = private_dir();
    create_dir_with_sddl(&state_dir(), PUBLIC_DIR_SDDL)?;
    create_dir_with_sddl(&dir, PRIVATE_DIR_SDDL)?;
    let path = dir.join("vault.key.dpapi");
    if path.exists() {
        let blob = std::fs::read(&path)?;
        let plain = dpapi_unprotect(&blob)?;
        if plain.len() != 32 {
            return Err(PlatformError::Os("sealed vault key has wrong length".into()));
        }
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&plain);
        return Ok(k);
    }
    let k = random_key();
    let blob = dpapi_protect(k.as_ref())?;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, &blob)?;
    std::fs::rename(&tmp, &path)?;
    Ok(k)
}
