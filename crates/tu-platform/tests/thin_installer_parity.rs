//! Parity with Lenovo Thin Installer 1.04.02.00024 on the X1 Carbon Gen 14 test
//! machine (MTM 21V8, Win11 26200): the inventory Thin Installer gathered
//! (sysreco.xml) plus the registry values the descriptors reference
//! (registry_facts.csv, captured from the same machine) are fed to our engine;
//! every package status must match Thin Installer's applicability trace
//! (expected_status.csv).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use tu_detect::{Context, Device, Firmware, OsInfo, Status, SystemProbe, assess};
use tu_platform::SysrecoProbe;

fn baseline() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/baseline/x1c14_21V8")
}

/// Inventory probe plus captured registry facts.
struct Baseline {
    inventory: SysrecoProbe,
    values: HashMap<(String, String), String>,
    keys: HashSet<String>,
}

impl Baseline {
    fn load() -> Self {
        let dir = baseline();
        let inventory = SysrecoProbe::parse(&std::fs::read_to_string(dir.join("sysreco.xml")).unwrap()).unwrap();
        let mut values = HashMap::new();
        let mut keys = HashSet::new();
        for line in std::fs::read_to_string(dir.join("registry_facts.csv")).unwrap().lines().skip(1) {
            let f: Vec<&str> = line.split(',').collect();
            let (kind, key, name, value, present) = (f[0], f[1], f[2], f[3], f[4] == "True");
            if !present {
                continue;
            }
            keys.insert(key.to_ascii_uppercase());
            if kind == "value" {
                values.insert((key.to_ascii_uppercase(), name.to_ascii_uppercase()), value.to_string());
            }
        }
        Self { inventory, values, keys }
    }
}

impl SystemProbe for Baseline {
    fn os(&self) -> &OsInfo {
        self.inventory.os()
    }
    fn bios_version(&self) -> &str {
        self.inventory.bios_version()
    }
    fn ec_version(&self) -> Option<&str> {
        self.inventory.ec_version()
    }
    fn devices(&self) -> &[Device] {
        self.inventory.devices()
    }
    fn firmware(&self) -> &[Firmware] {
        self.inventory.firmware()
    }
    fn variable(&self, name: &str) -> Option<String> {
        self.inventory.variable(name)
    }
    fn registry_value(&self, key: &str, name: &str) -> Option<String> {
        self.values.get(&(key.to_ascii_uppercase(), name.to_ascii_uppercase())).cloned()
    }
    fn registry_key_exists(&self, key: &str) -> bool {
        self.keys.contains(&key.to_ascii_uppercase())
    }
    fn file_exists(&self, path: &str) -> bool {
        self.inventory.file_exists(path)
    }
    fn file_version(&self, path: &str) -> Option<String> {
        self.inventory.file_version(path)
    }
    fn run_external(&self, command: &str) -> Option<i64> {
        self.inventory.run_external(command)
    }
    fn installed_package_version(&self, name: &str) -> Option<String> {
        self.inventory.installed_package_version(name)
    }
}

#[test]
fn matches_thin_installer_on_x1c14() {
    let dir = baseline();
    let probe = Baseline::load();
    assert_eq!(probe.inventory.machine_type, "21V8S7KX00");

    let expected: BTreeMap<String, String> = std::fs::read_to_string(dir.join("expected_status.csv"))
        .unwrap()
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(','))
        .map(|(id, s)| (id.to_string(), s.to_string()))
        .collect();

    let mut mismatches = Vec::new();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for entry in std::fs::read_dir(dir.join("descriptors")).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        let (pkg, _) = tu_catalog::parse_package(&bytes).unwrap();
        let a = assess(&pkg, &probe, &Context::default());
        let ours = match a.status {
            Status::NotApplicable => "NotApplicable",
            Status::Applicable => "Applicable",
            Status::Installed => "Installed",
        };
        *counts.entry(ours).or_default() += 1;
        let theirs = expected.get(&pkg.id).map(String::as_str).unwrap_or("<missing>");
        if ours != theirs {
            mismatches.push(format!("{}: ours={ours} thin_installer={theirs}\n  {}", pkg.id, a.trace.join("\n  ")));
        }
    }
    assert_eq!(counts.values().sum::<usize>(), expected.len());
    assert!(mismatches.is_empty(), "{} differ:\n{}", mismatches.len(), mismatches.join("\n\n"));
    assert_eq!(counts, BTreeMap::from([("Applicable", 21), ("Installed", 9), ("NotApplicable", 12)]));
}
