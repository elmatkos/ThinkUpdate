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

/// Writes an inventory in the `sysreco.xml` layout (only the tables the
/// applicability engine reads), so `SysrecoProbe::parse` reads exports made by
/// ThinkUpdate and by Lenovo's egather alike.
pub fn export(machine_type: &str, probe: &dyn SystemProbe) -> String {
    let os = probe.os();
    let edition = match os.edition.as_deref() {
        Some("PRO") => " Pro",
        Some("ENT") => " Enterprise",
        _ => "",
    };
    let mut x = String::new();
    x.push_str("<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n<GATHERED_DATA>\n");
    x.push_str(&format!("<GATHERER_VERSION>ThinkUpdate {}</GATHERER_VERSION>\n", env!("CARGO_PKG_VERSION")));
    x.push_str("<SECTION ID=\"SYSTEM SUMMARY\">\n");
    table(&mut x, "System Summary", &[("", vec![("System Model", machine_type.to_string()), ("BIOS Version", probe.bios_version().to_string())])]);
    table(
        &mut x,
        "Operating System",
        &[(
            "",
            vec![
                ("Name", format!("Microsoft Windows {}{edition}", os.family.trim_start_matches("WIN"))),
                ("Build", os.build.to_string()),
                ("OS", os.family.clone()),
                ("CPU Address Width", os.address_width.to_string()),
            ],
        )],
    );
    x.push_str("</SECTION>\n<SECTION ID=\"HARDWARE\">\n");
    let mut fw_rows = vec![("Embedded Controller", vec![("Version", probe.ec_version().unwrap_or("").to_string())])];
    for f in probe.firmware() {
        fw_rows.push(("Device Firmware", vec![("HardwareIDs", f.hardware_id.clone()), ("FirmwareVersion", format!("{:X}", f.version))]));
    }
    table(&mut x, "Firmware Information", &fw_rows);
    let dev_rows: Vec<_> = probe
        .devices()
        .iter()
        .map(|d| {
            (
                "",
                vec![
                    ("HardwareID", d.ids.join(",")),
                    ("CompatibleIDs", String::new()),
                    ("DriverDate", d.driver_date.as_deref().unwrap_or("").replace('-', "")),
                    ("DriverVersion", d.driver_version.clone().unwrap_or_default()),
                ],
            )
        })
        .collect();
    table(&mut x, "Device Manager Hardware IDs", &dev_rows);
    x.push_str("</SECTION>\n</GATHERED_DATA>\n");
    x
}

type Row<'a> = (&'a str, Vec<(&'a str, String)>);

fn table(x: &mut String, id: &str, rows: &[Row]) {
    x.push_str(&format!("<TABLE ID=\"{}\">\n", esc(id)));
    for (row_id, fields) in rows {
        x.push_str(&format!("<ROW ID=\"{}\">\n", esc(row_id)));
        for (name, value) in fields {
            x.push_str(&format!("<STR ID=\"{}\">{}</STR>\n", esc(name), esc(value)));
        }
        x.push_str("</ROW>\n");
    }
    x.push_str(&format!("<ROWS>{}</ROWS>\n</TABLE>\n", rows.len()));
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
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
