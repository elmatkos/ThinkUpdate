//! Live [`SystemProbe`] for the running Windows system.
//!
//! Sources: registry for OS, BIOS/EC identity and ESRT firmware; SetupAPI for
//! PnP devices and their drivers; version.dll for file versions. The FFI is
//! confined to `devices()` and `file_version()` below.

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};
use tu_detect::{Device, Firmware, OsInfo, SystemProbe};
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    DIGCF_ALLCLASSES, DIGCF_PRESENT, SETUP_DI_REGISTRY_PROPERTY, SP_DEVINFO_DATA, SPDRP_COMPATIBLEIDS,
    SPDRP_HARDWAREID, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiGetClassDevsW,
    SetupDiGetDevicePropertyW, SetupDiGetDeviceRegistryPropertyW,
};
use windows::Win32::Devices::Properties::{DEVPKEY_Device_DriverDate, DEVPKEY_Device_DriverVersion, DEVPROPTYPE};
use windows::Win32::Foundation::DEVPROPKEY;
use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW};
use windows::core::{HSTRING, PCWSTR, w};
use windows_registry::{CLASSES_ROOT, CURRENT_USER, Key, LOCAL_MACHINE, Type, USERS};

const EXTERNAL_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone)]
pub struct WindowsProbe {
    /// Full machine type model, e.g. `21V8S7KX00`.
    pub machine_type: String,
    /// Marketing name, e.g. `ThinkPad X1 Carbon Gen 14`.
    pub model: String,
    os: OsInfo,
    bios: String,
    ec: Option<String>,
    devices: Vec<Device>,
    firmware: Vec<Firmware>,
    /// Installed package versions by descriptor name (upper case), from the install history.
    installed: HashMap<String, String>,
}

impl WindowsProbe {
    /// Supplies installed package versions (descriptor name -> version) for `_Coreq`.
    pub fn set_installed_packages(&mut self, installed: HashMap<String, String>) {
        self.installed = installed;
    }

    /// Collects the system facts once; rule evaluation then works from this snapshot
    /// (registry, file and external queries stay live).
    pub fn collect() -> Result<Self, String> {
        let bios_key = LOCAL_MACHINE
            .open(r"HARDWARE\DESCRIPTION\System\BIOS")
            .map_err(|e| format!("cannot open BIOS registry key: {e}"))?;
        let get = |name: &str| bios_key.get_string(name).unwrap_or_default().trim().to_string();
        let ec = match (bios_key.get_u32("ECFirmwareMajorRelease"), bios_key.get_u32("ECFirmwareMinorRelease")) {
            (Ok(major), Ok(minor)) if major != 0xFF => Some(format!("{major}.{minor}")),
            _ => None,
        };

        let cv = LOCAL_MACHINE
            .open(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
            .map_err(|e| format!("cannot open CurrentVersion: {e}"))?;
        let build: u32 = cv
            .get_string("CurrentBuildNumber")
            .ok()
            .and_then(|b| b.trim().parse().ok())
            .ok_or("cannot read Windows build number")?;
        let arch = std::env::var("PROCESSOR_ARCHITEW6432")
            .or_else(|_| std::env::var("PROCESSOR_ARCHITECTURE"))
            .unwrap_or_default();
        let os = OsInfo {
            family: if build >= 22000 { "WIN11".into() } else { "WIN10".into() },
            edition: cv.get_string("EditionID").ok().and_then(|e| crate::edition_token(&e)),
            build,
            address_width: if arch.eq_ignore_ascii_case("x86") { 32 } else { 64 },
        };

        Ok(Self {
            machine_type: get("SystemProductName"),
            model: get("SystemVersion"),
            os,
            bios: crate::bios_id(&get("BIOSVersion")),
            ec,
            devices: devices()?,
            firmware: esrt(),
            installed: HashMap::new(),
        })
    }

    /// Lenovo catalog OS name for this system (`Win10` / `Win11`).
    pub fn catalog_os(&self) -> &'static str {
        if self.os.family == "WIN11" { "Win11" } else { "Win10" }
    }
}

impl SystemProbe for WindowsProbe {
    fn os(&self) -> &OsInfo {
        &self.os
    }
    fn bios_version(&self) -> &str {
        &self.bios
    }
    fn ec_version(&self) -> Option<&str> {
        self.ec.as_deref()
    }
    fn devices(&self) -> &[Device] {
        &self.devices
    }
    fn firmware(&self) -> &[Firmware] {
        &self.firmware
    }
    fn variable(&self, name: &str) -> Option<String> {
        let name = if name.eq_ignore_ascii_case("WINDOWS") { "SystemRoot" } else { name };
        std::env::var(name).ok()
    }
    fn registry_value(&self, key: &str, name: &str) -> Option<String> {
        let key = open_key(key)?;
        match key.get_type(name).ok()? {
            Type::U32 => key.get_u32(name).ok().map(|v| v.to_string()),
            Type::U64 => key.get_u64(name).ok().map(|v| v.to_string()),
            Type::String | Type::ExpandString => key.get_string(name).ok(),
            Type::MultiString => key.get_multi_string(name).ok().map(|v| v.join(",")),
            _ => None,
        }
    }
    fn registry_key_exists(&self, key: &str) -> bool {
        open_key(key).is_some()
    }
    fn file_exists(&self, path: &str) -> bool {
        Path::new(path).exists()
    }
    fn file_version(&self, path: &str) -> Option<String> {
        file_version(path)
    }
    fn run_external(&self, command: &str) -> Option<i64> {
        let mut child = Command::new(command).spawn().ok()?;
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait().ok()? {
                return status.code().map(i64::from);
            }
            if start.elapsed() > EXTERNAL_TIMEOUT {
                let _ = child.kill();
                return None;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    fn installed_package_version(&self, name: &str) -> Option<String> {
        // Only packages installed by ThinkUpdate are known; others evaluate false (fail closed).
        self.installed.get(&name.to_ascii_uppercase()).cloned()
    }
}

fn open_key(path: &str) -> Option<Key> {
    let (root, sub) = path.split_once('\\').unwrap_or((path, ""));
    let root: &Key = match root.to_ascii_uppercase().as_str() {
        "HKEY_LOCAL_MACHINE" | "HKLM" => LOCAL_MACHINE,
        "HKEY_CLASSES_ROOT" | "HKCR" => CLASSES_ROOT,
        "HKEY_CURRENT_USER" | "HKCU" => CURRENT_USER,
        "HKEY_USERS" | "HKU" => USERS,
        _ => return None,
    };
    root.open(sub).ok()
}

/// UEFI ESRT entries: `HKLM\HARDWARE\UEFI\ESRT\{guid}` with a `Version` DWORD.
fn esrt() -> Vec<Firmware> {
    let Ok(esrt) = LOCAL_MACHINE.open(r"HARDWARE\UEFI\ESRT") else { return Vec::new() };
    let Ok(keys) = esrt.keys() else { return Vec::new() };
    keys.filter_map(|guid| {
        let version = esrt.open(&guid).ok()?.get_u32("Version").ok()?;
        Some(Firmware { hardware_id: format!("UEFI\\RES_{guid}"), version: u64::from(version) })
    })
    .collect()
}

/// Present PnP devices with hardware/compatible IDs and driver version/date.
#[allow(unsafe_code)]
fn devices() -> Result<Vec<Device>, String> {
    // SAFETY: standard SetupAPI enumeration; the device info set is destroyed
    // before returning and all buffers are sized from the API's required size.
    unsafe {
        let set = SetupDiGetClassDevsW(None, PCWSTR::null(), None, DIGCF_PRESENT | DIGCF_ALLCLASSES)
            .map_err(|e| format!("SetupDiGetClassDevs failed: {e}"))?;
        let mut out = Vec::new();
        let mut index = 0;
        loop {
            let mut data = SP_DEVINFO_DATA { cbSize: size_of::<SP_DEVINFO_DATA>() as u32, ..Default::default() };
            if SetupDiEnumDeviceInfo(set, index, &mut data).is_err() {
                break; // ERROR_NO_MORE_ITEMS
            }
            index += 1;
            let mut ids = registry_multi_sz(set, &data, SPDRP_HARDWAREID);
            ids.extend(registry_multi_sz(set, &data, SPDRP_COMPATIBLEIDS));
            if ids.is_empty() {
                continue;
            }
            let driver_version = device_property(set, &data, &DEVPKEY_Device_DriverVersion)
                .map(|b| utf16_strings(&b).into_iter().next().unwrap_or_default())
                .filter(|s| !s.is_empty());
            let driver_date = device_property(set, &data, &DEVPKEY_Device_DriverDate)
                .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
                .map(|b| filetime_to_date(u64::from_le_bytes(b)));
            out.push(Device { ids, driver_version, driver_date });
        }
        let _ = SetupDiDestroyDeviceInfoList(set);
        Ok(out)
    }
}

#[allow(unsafe_code)]
unsafe fn registry_multi_sz(
    set: windows::Win32::Devices::DeviceAndDriverInstallation::HDEVINFO,
    data: &SP_DEVINFO_DATA,
    property: SETUP_DI_REGISTRY_PROPERTY,
) -> Vec<String> {
    let mut needed = 0u32;
    // SAFETY: first call only queries the size; second call writes at most `needed` bytes.
    unsafe {
        let _ = SetupDiGetDeviceRegistryPropertyW(set, data, property, None, None, Some(&mut needed));
        if needed == 0 {
            return Vec::new();
        }
        let mut buf = vec![0u8; needed as usize];
        if SetupDiGetDeviceRegistryPropertyW(set, data, property, None, Some(&mut buf), Some(&mut needed)).is_err() {
            return Vec::new();
        }
        utf16_strings(&buf)
    }
}

#[allow(unsafe_code)]
unsafe fn device_property(
    set: windows::Win32::Devices::DeviceAndDriverInstallation::HDEVINFO,
    data: &SP_DEVINFO_DATA,
    key: &DEVPROPKEY,
) -> Option<Vec<u8>> {
    let mut ty = DEVPROPTYPE::default();
    let mut needed = 0u32;
    // SAFETY: size query followed by a call with a buffer of exactly that size.
    unsafe {
        let _ = SetupDiGetDevicePropertyW(set, data, key, &mut ty, None, Some(&mut needed), 0);
        if needed == 0 {
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        SetupDiGetDevicePropertyW(set, data, key, &mut ty, Some(&mut buf), Some(&mut needed), 0).ok()?;
        Some(buf)
    }
}

#[allow(unsafe_code)]
fn file_version(path: &str) -> Option<String> {
    let path = HSTRING::from(path);
    // SAFETY: buffer sized by GetFileVersionInfoSizeW; VerQueryValueW returns a
    // pointer into that buffer, valid while `buf` lives, checked for length.
    unsafe {
        let size = GetFileVersionInfoSizeW(&path, None);
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        GetFileVersionInfoW(&path, None, size, buf.as_mut_ptr().cast()).ok()?;
        let mut info: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        if !VerQueryValueW(buf.as_ptr().cast(), w!("\\"), &mut info, &mut len).as_bool()
            || info.is_null()
            || (len as usize) < size_of::<VS_FIXEDFILEINFO>()
        {
            return None;
        }
        let fixed = &*(info as *const VS_FIXEDFILEINFO);
        Some(format!(
            "{}.{}.{}.{}",
            fixed.dwFileVersionMS >> 16,
            fixed.dwFileVersionMS & 0xFFFF,
            fixed.dwFileVersionLS >> 16,
            fixed.dwFileVersionLS & 0xFFFF
        ))
    }
}

/// Splits a little-endian UTF-16 (multi-)string buffer at NULs.
fn utf16_strings(bytes: &[u8]) -> Vec<String> {
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    units
        .split(|&u| u == 0)
        .filter(|s| !s.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

/// FILETIME (100 ns ticks since 1601-01-01 UTC) -> `YYYY-MM-DD`.
fn filetime_to_date(ticks: u64) -> String {
    let days_since_1601 = (ticks / 864_000_000_000) as i64;
    let z = days_since_1601 - 134_774 + 719_468; // to days since 0000-03-01
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_conversion() {
        // 2026-01-26 00:00:00 UTC
        assert_eq!(filetime_to_date(134_138_592_000_000_000), "2026-01-26");
        assert_eq!(filetime_to_date(116_444_736_000_000_000), "1970-01-01");
    }

    #[test]
    fn multi_sz_parsing() {
        let bytes: Vec<u8> = "A\0BC\0\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(utf16_strings(&bytes), ["A", "BC"]);
    }

    #[test]
    fn collects_live_system() {
        let p = WindowsProbe::collect().unwrap();
        assert!(!p.bios.is_empty());
        assert!(p.os.build >= 10240);
        assert!(p.devices.len() > 10, "only {} devices", p.devices.len());
        assert!(p.devices.iter().any(|d| d.driver_version.is_some()));
        assert_eq!(p.registry_value(r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber"), Some(p.os.build.to_string()));
        assert!(p.file_version(&format!("{}\\System32\\kernel32.dll", p.variable("WINDOWS").unwrap())).is_some());
    }
}
