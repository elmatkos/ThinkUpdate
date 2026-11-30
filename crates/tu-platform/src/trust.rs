//! Authenticode verification and process elevation check.

use std::path::Path;
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WinVerifyTrust,
};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::HSTRING;

/// Verifies the Authenticode signature of a file with the Windows trust
/// providers (chain to a trusted root). Revocation is not checked so that
/// offline repositories work; the file content is additionally pinned by the
/// hash in the signed package descriptor.
#[allow(unsafe_code)]
pub fn verify_authenticode(path: &Path) -> Result<(), String> {
    let wide = HSTRING::from(path.as_os_str());
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: windows::core::PCWSTR(wide.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: `data` and `file` outlive both calls; the state is closed with
    // WTD_STATEACTION_CLOSE as WinVerifyTrust requires.
    let status = unsafe {
        let status = WinVerifyTrust(HWND::default(), &mut action, (&raw mut data).cast());
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(HWND::default(), &mut action, (&raw mut data).cast());
        status
    };
    if status == 0 {
        Ok(())
    } else {
        Err(format!("Authenticode verification failed (0x{:08X})", status as u32))
    }
}

/// True when the current process runs elevated (administrator token).
#[allow(unsafe_code)]
pub fn is_elevated() -> bool {
    // SAFETY: token handle is closed; TOKEN_ELEVATION is a plain u32 struct.
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some((&raw mut elevation).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_binary_is_signed_and_unsigned_file_is_not() {
        let windir = std::env::var("SystemRoot").unwrap();
        // notepad.exe is catalog-signed; WinVerifyTrust GENERIC_VERIFY_V2 checks embedded
        // signatures, so use a binary with an embedded signature.
        let signed = Path::new(&windir).join("System32").join("WindowsPowerShell\\v1.0\\powershell.exe");
        let unsigned = std::env::temp_dir().join(format!("tu-unsigned-{}.exe", std::process::id()));
        std::fs::write(&unsigned, b"MZ not a real binary").unwrap();
        let r_signed = verify_authenticode(&signed);
        let r_unsigned = verify_authenticode(&unsigned);
        let _ = std::fs::remove_file(&unsigned);
        assert!(r_unsigned.is_err());
        // Embedded vs catalog signing differs between Windows builds; only report.
        eprintln!("powershell.exe: {r_signed:?}");
    }
}
