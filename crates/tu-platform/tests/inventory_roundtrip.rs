//! An inventory exported by ThinkUpdate reads back identically, and assessing
//! from the export gives the same result as from Lenovo's original file.

use std::path::PathBuf;
use tu_detect::SystemProbe;
use tu_platform::{SysrecoProbe, export_inventory};

fn snapshot(p: &dyn SystemProbe) -> String {
    format!("{:?}|{}|{:?}|{:?}|{:?}", p.os(), p.bios_version(), p.ec_version(), p.devices(), p.firmware())
}

#[test]
fn lenovo_inventory_roundtrips_through_export() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/baseline/x1c14_21V8");
    let original = SysrecoProbe::parse(&std::fs::read_to_string(dir.join("sysreco.xml")).unwrap()).unwrap();
    let exported = export_inventory(&original.machine_type, &original);
    assert!(exported.contains("<GATHERER_VERSION>ThinkUpdate"));
    let reread = SysrecoProbe::parse(&exported).unwrap();
    assert_eq!(reread.machine_type, original.machine_type);
    assert_eq!(snapshot(&reread), snapshot(&original));
    assert!(original.devices().len() > 100 && original.firmware().len() > 3);
}

#[cfg(windows)]
#[test]
fn live_system_exports_and_reads_back() {
    let live = tu_platform::WindowsProbe::collect().unwrap();
    let reread = SysrecoProbe::parse(&export_inventory(&live.machine_type, &live)).unwrap();
    assert_eq!(snapshot(&reread), snapshot(&live));
}
