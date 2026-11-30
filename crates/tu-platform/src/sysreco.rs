//! [`SystemProbe`] backed by a Lenovo inventory file (`egather\sysreco.xml`,
//! written by Thin Installer / System Update). Lets a machine be assessed
//! offline from its exported inventory.
//!
//! The inventory has no registry, file-version or package-history data; those
//! queries return "not present" (rules depending on them evaluate false).

use roxmltree::{Document, Node};
use tu_detect::{Device, Firmware, OsInfo, SystemProbe};

#[derive(Debug, Clone)]
pub struct SysrecoProbe {
    pub machine_type: String,
    os: OsInfo,
    bios: String,
    ec: Option<String>,
    devices: Vec<Device>,
    firmware: Vec<Firmware>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("XML parse error: {0}")]
    Xml(#[from] roxmltree::Error),
    #[error("inventory is missing {0}")]
    Missing(&'static str),
}

impl SysrecoProbe {
    pub fn parse(xml: &str) -> Result<Self, Error> {
        let xml = xml.trim_start_matches('\u{feff}');
        let doc = Document::parse(xml)?;
        let table = |id: &str| doc.descendants().find(|n| n.has_tag_name("TABLE") && n.attribute("ID") == Some(id));
        let rows = |id: &str| -> Vec<Node> {
            table(id).map(|t| t.children().filter(|n| n.has_tag_name("ROW")).collect()).unwrap_or_default()
        };

        let summary = rows("System Summary").into_iter().next().ok_or(Error::Missing("System Summary"))?;
        let os_row = rows("Operating System").into_iter().next().ok_or(Error::Missing("Operating System"))?;
        let build: u32 = field(os_row, "Build").and_then(|b| b.parse().ok()).ok_or(Error::Missing("OS build"))?;
        let os = OsInfo {
            family: field(os_row, "OS").unwrap_or_else(|| if build >= 22000 { "WIN11".into() } else { "WIN10".into() }),
            edition: field(os_row, "Name").and_then(|n| crate::edition_token(&n)),
            build,
            address_width: field(os_row, "CPU Address Width").and_then(|w| w.parse().ok()).unwrap_or(64),
        };

        let bios_full = field(summary, "BIOS Version").ok_or(Error::Missing("BIOS Version"))?;
        let mut ec = None;
        let mut firmware = Vec::new();
        for row in rows("Firmware Information") {
            match row.attribute("ID") {
                Some("Embedded Controller") => ec = field(row, "Version").filter(|v| !v.is_empty()),
                Some("System Firmware" | "Device Firmware") => {
                    // HardwareIDs: "UEFI\RES_{guid}&REV_<hex>,UEFI\RES_{guid}"; FirmwareVersion is hex.
                    let version = field(row, "FirmwareVersion").and_then(|v| u64::from_str_radix(&v, 16).ok());
                    let id = field(row, "HardwareIDs").and_then(|ids| ids.split(',').map(str::trim).find(|i| !i.contains("&REV_")).map(str::to_string));
                    if let (Some(hardware_id), Some(version)) = (id, version) {
                        firmware.push(Firmware { hardware_id, version });
                    }
                }
                _ => {}
            }
        }

        let devices = rows("Device Manager Hardware IDs")
            .into_iter()
            .map(|row| {
                let mut ids = split_ids(field(row, "HardwareID"));
                ids.extend(split_ids(field(row, "CompatibleIDs")));
                Device {
                    ids,
                    driver_version: field(row, "DriverVersion").filter(|v| !v.is_empty()),
                    driver_date: field(row, "DriverDate").and_then(|d| iso_date(&d)),
                }
            })
            .collect();

        Ok(Self {
            machine_type: field(summary, "System Model").unwrap_or_default(),
            os,
            bios: crate::bios_id(&bios_full),
            ec,
            devices,
            firmware,
        })
    }
}

impl SystemProbe for SysrecoProbe {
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
    fn variable(&self, _name: &str) -> Option<String> {
        None
    }
    fn registry_value(&self, _key: &str, _name: &str) -> Option<String> {
        None
    }
    fn registry_key_exists(&self, _key: &str) -> bool {
        false
    }
    fn file_exists(&self, _path: &str) -> bool {
        false
    }
    fn file_version(&self, _path: &str) -> Option<String> {
        None
    }
    fn run_external(&self, _command: &str) -> Option<i64> {
        None
    }
    fn installed_package_version(&self, _name: &str) -> Option<String> {
        None
    }
}

/// Text of the child element with attribute `ID="<id>"`.
fn field(row: Node, id: &str) -> Option<String> {
    row.children()
        .find(|n| n.is_element() && n.attribute("ID") == Some(id))
        .map(|n| n.text().unwrap_or("").trim().to_string())
}

fn split_ids(list: Option<String>) -> Vec<String> {
    list.map(|l| l.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect())
        .unwrap_or_default()
}

/// `20260126` -> `2026-01-26`.
fn iso_date(yyyymmdd: &str) -> Option<String> {
    let d = yyyymmdd.trim();
    (d.len() == 8 && d.bytes().all(|b| b.is_ascii_digit())).then(|| format!("{}-{}-{}", &d[..4], &d[4..6], &d[6..]))
}
