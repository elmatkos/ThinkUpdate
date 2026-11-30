use super::*;
use std::collections::HashMap;
use tu_catalog::VersionSpec;

/// In-memory probe resembling the X1 Carbon Gen 14 test machine.
#[derive(Default)]
struct Fake {
    os: Option<OsInfo>,
    bios: String,
    ec: Option<String>,
    devices: Vec<Device>,
    firmware: Vec<Firmware>,
    vars: HashMap<String, String>,
    registry: HashMap<(String, String), String>,
    files: HashMap<String, String>,
    external: HashMap<String, i64>,
    packages: HashMap<String, String>,
}

impl SystemProbe for Fake {
    fn os(&self) -> &OsInfo {
        self.os.as_ref().unwrap()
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
        self.vars.get(&name.to_ascii_uppercase()).cloned()
    }
    fn registry_value(&self, key: &str, name: &str) -> Option<String> {
        self.registry.get(&(key.to_string(), name.to_string())).cloned()
    }
    fn registry_key_exists(&self, key: &str) -> bool {
        self.registry.keys().any(|(k, _)| k == key)
    }
    fn file_exists(&self, path: &str) -> bool {
        self.files.contains_key(path)
    }
    fn file_version(&self, path: &str) -> Option<String> {
        self.files.get(path).cloned()
    }
    fn run_external(&self, command: &str) -> Option<i64> {
        self.external.get(command).copied()
    }
    fn installed_package_version(&self, name: &str) -> Option<String> {
        self.packages.get(name).cloned()
    }
}

fn x1c14() -> Fake {
    Fake {
        os: Some(OsInfo { family: "WIN11".into(), edition: Some("PRO".into()), build: 26200, address_width: 64 }),
        bios: "N4OET51W".into(),
        ec: Some("1.11".into()),
        devices: vec![
            Device {
                ids: vec!["PCI\\VEN_8086&DEV_A840&SUBSYS_00C48086&REV_10".into(), "PCI\\VEN_8086&DEV_A840".into()],
                driver_version: Some("23.100.0.4".into()),
                driver_date: Some("2025-01-10".into()),
            },
            Device { ids: vec!["ACPI\\LEN0071".into(), "*LEN0071".into()], ..Default::default() },
            Device {
                ids: vec!["HDAUDIO\\FUNC_01&VEN_10EC&DEV_0257&SUBSYS_17AA2318&REV_1000".into()],
                ..Default::default()
            },
        ],
        firmware: vec![Firmware { hardware_id: "UEFI\\RES_{4226A48A-8C1E-4F66-8F54-7E5DC33DCBA9}".into(), version: 0xC05A0818 }],
        vars: HashMap::from([("WINDOWS".into(), "C:\\Windows".into())]),
        registry: HashMap::from([(
            ("HKEY_LOCAL_MACHINE\\SOFTWARE\\Intel\\ME".into(), "MEIVersion".into()),
            "2412.6.2.0".into(),
        )]),
        files: HashMap::from([("C:\\Windows\\System32\\drivers\\RTKVHD64.sys".into(), "6.0.9600.1".into())]),
        external: HashMap::from([("C:\\pkg\\getw10ver7.exe".into(), 7)]),
        packages: HashMap::new(),
    }
}

fn cond(c: Condition) -> Rule {
    Rule::Condition(c)
}

fn v(s: &str) -> Option<VersionSpec> {
    Some(VersionSpec::parse(s, false))
}

fn eval(rule: &Rule) -> bool {
    evaluate(rule, &x1c14(), &Context { package_path: Some("C:\\pkg") })
}

#[test]
fn pnp_ids_match_literally_and_on_segment_boundaries() {
    assert!(eval(&cond(Condition::PnpId("PCI\\VEN_8086&DEV_A840".into()))));
    assert!(eval(&cond(Condition::PnpId("pci\\ven_8086&dev_a840&subsys_00c48086".into()))));
    assert!(eval(&cond(Condition::PnpId("*LEN0071".into()))));
    assert!(eval(&cond(Condition::PnpId("VEN_10EC&DEV_0257".into()))));
    // Not a segment boundary: DEV_A84 is a prefix of DEV_A840.
    assert!(!eval(&cond(Condition::PnpId("PCI\\VEN_8086&DEV_A84".into()))));
    assert!(!eval(&cond(Condition::PnpId("*LEN".into()))));
}

#[test]
fn driver_version_decides() {
    let ids = vec!["PCI\\VEN_8086&DEV_A840".to_string()];
    assert!(eval(&cond(Condition::Driver { hardware_ids: ids.clone(), version: v("23.100.0.4^"), date: None })));
    assert!(!eval(&cond(Condition::Driver { hardware_ids: ids, version: v("23.100.0.5^"), date: None })));
    assert!(!eval(&cond(Condition::Driver {
        hardware_ids: vec!["PCI\\VEN_1234&DEV_0000".into()],
        version: v("0.1^"),
        date: None
    })));
}

#[test]
fn os_bios_build_width() {
    assert!(eval(&cond(Condition::Os(vec!["WIN11".into()]))));
    assert!(!eval(&cond(Condition::Os(vec!["WIN10".into(), "WIN10-PRO.*".into()]))));
    assert!(eval(&cond(Condition::Os(vec!["WIN11-PRO.*".into()]))));
    assert!(!eval(&cond(Condition::Os(vec!["WIN11-ENT".into()]))));
    assert!(eval(&cond(Condition::Bios(vec!["N4OET*".into()]))));
    assert!(eval(&cond(Condition::Bios(vec!["*".into()]))));
    assert!(eval(&cond(Condition::Bios(vec!["N4OET".into()]))));
    assert!(!eval(&cond(Condition::Bios(vec!["N2IET*".into()]))));
    assert!(eval(&cond(Condition::WindowsBuildVersion(VersionSpec::parse("22000^", false)))));
    assert!(!eval(&cond(Condition::WindowsBuildVersion(VersionSpec::parse("19045", false)))));
    assert!(eval(&cond(Condition::CpuAddressWidth(64))));
}

#[test]
fn firmware_registry_files_external_ec() {
    assert!(eval(&cond(Condition::Firmware {
        hardware_ids: vec!["UEFI\\RES_{4226a48a-8c1e-4f66-8f54-7e5dc33dcba9}".into()],
        version: Some(VersionSpec::parse("C05A0818^", true)),
    })));
    assert!(!eval(&cond(Condition::Firmware {
        hardware_ids: vec!["UEFI\\RES_{4226a48a-8c1e-4f66-8f54-7e5dc33dcba9}".into()],
        version: Some(VersionSpec::parse("C05A0819^", true)),
    })));
    assert!(eval(&cond(Condition::RegistryKeyValue {
        value_type: Some("REG_SZ".into()),
        key: "HKEY_LOCAL_MACHINE\\SOFTWARE\\Intel\\ME".into(),
        value_name: "MEIVersion".into(),
        version: v("11.7.0.1040^"),
        value: None,
    })));
    assert!(eval(&cond(Condition::RegistryKey("HKEY_LOCAL_MACHINE\\SOFTWARE\\Intel\\ME".into()))));
    assert!(eval(&cond(Condition::FileExists("%WINDOWS%\\System32\\drivers\\RTKVHD64.sys".into()))));
    assert!(!eval(&cond(Condition::FileExists("%UNKNOWNVAR%\\x.sys".into()))));
    assert!(eval(&cond(Condition::FileVersion {
        file: "%WINDOWS%\\System32\\drivers\\RTKVHD64.sys".into(),
        version: VersionSpec::parse("6.0.1.8248^", false),
    })));
    assert!(eval(&cond(Condition::ExternalDetection {
        command: "%PACKAGEPATH%\\getw10ver7.exe".into(),
        success_codes: vec![7]
    })));
    assert!(!eval(&cond(Condition::ExternalDetection {
        command: "%PACKAGEPATH%\\getw10ver7.exe".into(),
        success_codes: vec![0]
    })));
    assert!(!eval(&cond(Condition::EmbeddedControllerVersion(VersionSpec::parse("1.36^", false)))));
    assert!(!eval(&cond(Condition::Coreq { name: "PMD_WIN10X64".into(), version: v("0.1^") })));
    assert!(!eval(&cond(Condition::Unknown("_Future".into()))));
}

#[test]
fn logic_and_trace() {
    let rule = Rule::And(vec![
        cond(Condition::Os(vec!["WIN11".into()])),
        Rule::Not(Box::new(cond(Condition::Bios(vec!["N2IET*".into()])))),
        Rule::Or(vec![cond(Condition::PnpId("NOPE".into())), cond(Condition::CpuAddressWidth(64))]),
    ]);
    assert!(eval(&rule));

    let mut pkg = tu_catalog::parse_package_unverified(include_bytes!(
        "../../../testdata/corpus/descriptors/k11miea15us17_p620_2_.xml"
    ))
    .unwrap();
    // Dependencies require a P620 BIOS (S07KT*) and the fingerprint mouse.
    let a = assess(&pkg, &x1c14(), &Context::default());
    assert_eq!(a.status, Status::NotApplicable);
    assert!(a.trace.iter().any(|l| l.contains("_Bios")), "{:?}", a.trace);

    pkg.dependencies = Some(cond(Condition::Os(vec!["WIN11".into()])));
    assert_eq!(assess(&pkg, &x1c14(), &Context::default()).status, Status::Applicable);
}
