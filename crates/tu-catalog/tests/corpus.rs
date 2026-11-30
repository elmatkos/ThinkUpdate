//! Parses the whole testdata corpus: every catalog, every descriptor (verified),
//! and checks that every rule node is understood.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use tu_catalog::{Condition, DetectVersion, FileHash, HashCheck, InstallKind, Rule};

fn corpus() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/corpus")
}

fn xml_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("missing {}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "xml"))
        .collect();
    files.sort();
    files
}

fn file_name(url_or_path: &str) -> &str {
    url_or_path.rsplit(['/', '\\']).next().unwrap()
}

fn count_conditions(rule: &Rule, counts: &mut BTreeMap<String, usize>) {
    match rule {
        Rule::And(kids) | Rule::Or(kids) => kids.iter().for_each(|k| count_conditions(k, counts)),
        Rule::Not(inner) => count_conditions(inner, counts),
        Rule::Condition(c) => {
            let key = match c {
                Condition::Unknown(name) => format!("UNKNOWN {name}"),
                other => format!("{other:?}").split([' ', '(', '{']).next().unwrap().to_string(),
            };
            *counts.entry(key).or_default() += 1;
        }
    }
}

#[test]
fn every_catalog_parses_and_descriptor_hashes_are_checked() {
    let descriptors = corpus().join("descriptors");
    let mut checks: HashMap<String, HashCheck> = HashMap::new();
    let catalogs = xml_files(&corpus().join("catalogs"));
    assert_eq!(catalogs.len(), 94);
    let mut empty = 0;
    for path in catalogs {
        let entries = tu_catalog::parse_catalog(&std::fs::read(&path).unwrap())
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        if entries.is_empty() {
            empty += 1;
        }
        for entry in entries {
            let name = file_name(&entry.location).to_string();
            let bytes = std::fs::read(descriptors.join(&name)).unwrap();
            checks.insert(name, tu_catalog::check_descriptor_hash(&bytes, &entry));
        }
    }
    // `<packages count="0" />` is valid: no content for that MTM/OS (10MQ_Win11, 30C1_Win11).
    assert_eq!(empty, 2);
    let mut mismatched: Vec<_> =
        checks.iter().filter(|(_, c)| **c == HashCheck::Mismatch).map(|(n, _)| n.as_str()).collect();
    mismatched.sort();
    // Known stale catalog checksums (docs/phase0-findings.md section 1).
    assert_eq!(mismatched, ["n2yiv24w_2_.xml", "n48rg02w_2_.xml"]);
    assert!(!checks.values().any(|c| *c == HashCheck::NotProvided));
}

#[test]
fn every_descriptor_verifies_and_parses_without_unknown_rules() {
    let files = xml_files(&corpus().join("descriptors"));
    assert_eq!(files.len(), 1474);
    let mut counts = BTreeMap::new();
    let mut inf_installs = 0;
    let mut sha1_files = 0;
    let mut detect_version_pnp = 0;
    for path in &files {
        let (pkg, _signer) = tu_catalog::parse_package(&std::fs::read(path).unwrap())
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(!pkg.id.is_empty() && !pkg.version.is_empty());
        assert!(!pkg.files.installer.is_empty(), "{}: no installer file", pkg.id);
        for f in pkg.files.installer.iter().chain(&pkg.files.readme).chain(&pkg.files.external) {
            if let FileHash::Sha1(_) = f.hash {
                sha1_files += 1;
            }
        }
        match &pkg.install.kind {
            InstallKind::Cmd { command_line, .. } => assert!(!command_line.is_empty(), "{}", pkg.id),
            InstallKind::Inf { inf_file, .. } => {
                inf_installs += 1;
                assert!(!inf_file.is_empty(), "{}", pkg.id);
            }
        }
        let rules = pkg
            .detect_install
            .iter()
            .chain(&pkg.dependencies)
            .chain(pkg.severity_override.as_ref().map(|(_, r)| r));
        match &pkg.detect_version {
            Some(DetectVersion::Inf { pnp_ids }) => detect_version_pnp += pnp_ids.len(),
            Some(DetectVersion::Unknown(kind)) => panic!("{}: unknown DetectVersion {kind}", pkg.id),
            _ => {}
        }
        for rule in rules {
            count_conditions(rule, &mut counts);
        }
    }
    let unknown: Vec<_> = counts.keys().filter(|k| k.starts_with("UNKNOWN")).collect();
    assert!(unknown.is_empty(), "unknown rule nodes: {unknown:?}");
    assert_eq!(inf_installs, 2);
    assert_eq!(sha1_files, 15);
    // Totals from tools/analyze-corpus.ps1 (DetectVersion File/Registry children excluded there too).
    assert_eq!(counts["PnpId"] + detect_version_pnp, 70036);
    assert_eq!(counts["Driver"], 2773);
    assert_eq!(counts["Os"], 2037);
    assert_eq!(counts["Bios"], 1413);
}
