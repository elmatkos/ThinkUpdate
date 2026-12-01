use super::*;
use std::collections::HashMap;

fn testdata() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata")
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tu-retriever-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Serves a corpus catalog and its descriptors, but no package files.
struct CatalogOnly(HashMap<String, Vec<u8>>);

impl CatalogOnly {
    fn new(catalog: &str) -> Self {
        let mut files = HashMap::new();
        let cat = std::fs::read(testdata().join("corpus/catalogs").join(catalog)).unwrap();
        for e in tu_catalog::parse_catalog(&cat).unwrap() {
            let name = e.location.rsplit('/').next().unwrap().to_string();
            files.insert(name.clone(), std::fs::read(testdata().join("corpus/descriptors").join(&name)).unwrap());
        }
        files.insert(catalog.to_string(), cat);
        Self(files)
    }
}

impl Http for CatalogOnly {
    fn get(&self, url: &str) -> Result<Vec<u8>, String> {
        self.0.get(url.rsplit('/').next().unwrap()).cloned().ok_or_else(|| format!("404 {url}"))
    }
}

#[test]
fn sample_database_set_remove_save_with_backup() {
    let root = temp_dir("db");
    std::fs::copy(testdata().join("urrepo/database.xml"), root.join(DATABASE_FILE)).unwrap();
    let mut repo = Repository::open(&root).unwrap();
    assert_eq!(repo.packages().len(), 185);
    assert!(repo.systems().iter().any(|(m, o)| m == "20NX" && *o == TargetOs::Win11));
    assert!(!repo.systems().iter().any(|(m, _)| m == "20F5"), "Windows 7 only systems are not refreshed");
    assert!(!repo.systems().iter().any(|(_, o)| o.database_name() == "Windows 7"));

    let ids = vec!["nz1wl01w".to_string()];
    assert_eq!(repo.set(&ids, Some("Archived"), Some("Critical")).unwrap(), 1);
    assert!(repo.set(&ids, Some("Bogus"), None).is_err());
    assert!(repo.set(&["missing".to_string()], Some("Test"), None).is_err());
    std::fs::create_dir_all(root.join("hvsw09ww")).unwrap();
    assert_eq!(repo.remove(&["hvsw09ww".to_string()]).unwrap(), 1);
    assert!(!root.join("hvsw09ww").exists());
    repo.save().unwrap();

    assert!(root.join("database.xml.bak").is_file());
    assert!(root.join(SCHEMA_FILE).is_file());
    assert!(!root.join("database.xml.tmp").exists());
    let reopened = Repository::open(&root).unwrap();
    assert_eq!(reopened.packages().len(), 184);
    let p = reopened.packages().iter().find(|p| p.id == "nz1wl01w").unwrap();
    assert_eq!((p.status.as_str(), p.previous_status.as_str(), p.severity.as_str()), ("Archived", "Active", "Critical"));
}

#[test]
fn failed_download_leaves_nothing_behind() {
    let root = temp_dir("fail");
    let mut repo = Repository::open(&root).unwrap();
    let http = CatalogOnly::new("30E0_Win11.xml");
    let only = |p: &Package| p.id == "k11miea15us17_p620";
    let report = repo.add_system("30E0", TargetOs::Win11, "https://example.invalid/catalog", &only, "Active", &http, &mut |_| {}).unwrap();
    assert_eq!(report.filtered, 35);
    assert_eq!(report.problems.len(), 1, "{:?}", report.problems);
    assert!(report.added.is_empty());
    assert!(repo.packages().is_empty());
    let leftovers: Vec<_> = std::fs::read_dir(&root).unwrap().flatten().map(|e| e.file_name()).collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn list_catalog_verifies_descriptors_and_writes_nothing() {
    let http = CatalogOnly::new("30E0_Win11.xml");
    let l = list_catalog("30e0", TargetOs::Win11, "https://example.invalid/catalog", &http).unwrap();
    assert_eq!(l.packages.len(), 36, "{:?}", l.problems);
    assert!(l.problems.is_empty(), "{:?}", l.problems);
    assert!(l.packages.iter().any(|p| p.id == "k11miea15us17_p620"));
    assert!(list_catalog("0000", TargetOs::Win11, "https://example.invalid/catalog", &http).is_err());
}

/// Downloads one small real package (about 1 MB) from Lenovo and checks the
/// resulting repository layout. `cargo test -p tu-retriever -- --ignored`
#[test]
#[ignore = "downloads from download.lenovo.com"]
fn adds_a_real_package_from_lenovo() {
    let root = temp_dir("online");
    let mut repo = Repository::open(&root).unwrap();
    let http = tu_repo::UreqHttp::new();
    let only = |p: &Package| p.id == "nzeg501w";
    let report = repo
        .add_system("21V8", TargetOs::Win11, tu_repo::LENOVO_CATALOG_URL, &only, "Active", &http, &mut |l| eprintln!("{l}"))
        .unwrap();
    assert_eq!(report.added, ["nzeg501w"], "{:?}", report.problems);
    repo.save().unwrap();

    // Second run: nothing new; another system links the same package.
    let again = repo.add_system("21V8", TargetOs::Win11, tu_repo::LENOVO_CATALOG_URL, &only, "Active", &http, &mut |_| {}).unwrap();
    assert_eq!((again.added.len(), again.unchanged), (0, 1));

    let db = Repository::open(&root).unwrap();
    let p = &db.packages()[0];
    assert_eq!(p.local_path, r"\nzeg501w\nzeg501w_2_.xml");
    assert!(root.join("nzeg501w").join("nzeg501w_2_.xml").is_file());
    // Our scanner accepts the repository built here.
    let target = tu_repo::Target { mtm4: "21V8".into(), os: TargetOs::Win11 };
    let src = [tu_repo::Source::Folder { path: root.clone(), statuses: vec!["Active".into()], allow_local: false, trusted_signers: vec![] }];
    let loaded = tu_repo::load_all(&src, &target, &http);
    assert!(loaded.problems.is_empty(), "{:?}", loaded.problems);
    assert_eq!(loaded.candidates.len(), 1);
}

#[test]
fn obsolete_packages_are_those_missing_from_current_catalogs() {
    let root = temp_dir("prune");
    let entry = |id: &str, file: &str, kind: &str, systems: &[(&str, &str)]| DbPackage {
        id: id.into(),
        file_name: file.into(),
        kind: kind.into(),
        status: "Active".into(),
        local_path: format!(r"\{id}\{file}"),
        systems: systems.iter().map(|(m, o)| (m.to_string(), o.to_string())).collect(),
        ..Default::default()
    };
    let db = vec![
        entry("current", "k11miea15us17_p620_2_.xml", "Quest", &[("30E0", "Windows 11")]),
        entry("old", "k11miea14us17_p620_2_.xml", "Quest", &[("30E0", "Windows 11")]),
        entry("custom", "custom_2_.xml", "Local", &[("30E0", "Windows 11")]),
        entry("win7", "w7_2_.xml", "Quest", &[("20F5", "Windows 7")]),
        // 9999 has no catalog in the fake: not judged.
        entry("unknown", "x_2_.xml", "Quest", &[("30E0", "Windows 11"), ("9999", "Windows 11")]),
    ];
    std::fs::write(root.join(DATABASE_FILE), database::write(&db)).unwrap();
    let repo = Repository::open(&root).unwrap();
    let report = repo.find_obsolete("https://example.invalid/catalog", &CatalogOnly::new("30E0_Win11.xml"));
    assert_eq!(report.obsolete, ["old"]);
    assert_eq!(report.checked_systems, 1);
    assert_eq!(report.failed_systems.len(), 1);
}

#[test]
fn lenovo_packages_are_never_re_signed() {
    let root = temp_dir("sign");
    std::fs::copy(testdata().join("urrepo/database.xml"), root.join(DATABASE_FILE)).unwrap();
    let repo = Repository::open(&root).unwrap();
    let err = repo.sign(&["nz1wl01w".to_string()], b"cert", &|_| panic!("must not sign")).unwrap_err();
    assert!(err.contains("only custom"), "{err}");
}

#[test]
fn custom_package_round_trip() {
    let root = temp_dir("custom");
    let src = temp_dir("custom-src");
    std::fs::write(src.join("setup.cmd"), b"@echo off\r\nexit /b 0\r\n").unwrap();
    std::fs::write(src.join("data & more.txt"), b"x").unwrap();
    let spec = CustomPackage {
        id: "mytool1".into(),
        title: "My <tool> & co".into(),
        version: "2.1.0".into(),
        vendor: "Me".into(),
        release_date: "2026-12-01".into(),
        files: vec![src.join("setup.cmd"), src.join("data & more.txt")],
        install_command: r"%PACKAGEPATH%\setup.cmd /quiet".into(),
        detection: Detection::RegistryVersion {
            key: r"HKLM\SOFTWARE\Me\MyTool".into(),
            value_name: "Version".into(),
            min_version: "2.1.0".into(),
        },
        systems: vec![("21V8".into(), TargetOs::Win11), ("30E0".into(), TargetOs::Win10)],
        ..Default::default()
    };
    let mut bad = spec.clone();
    bad.id = "a b".into();
    bad.files.clear();
    assert_eq!(bad.validate().len(), 2);

    let mut repo = Repository::open(&root).unwrap();
    repo.add_custom(&spec, "Test").unwrap();
    repo.save().unwrap();
    // Editing keeps the status chosen in the repository.
    let mut v2 = spec.clone();
    v2.version = "2.2.0".into();
    v2.files = vec![root.join("mytool1").join("setup.cmd"), src.join("data & more.txt")];
    repo.add_custom(&v2, "Active").unwrap();
    repo.save().unwrap();

    let repo = Repository::open(&root).unwrap();
    let db = &repo.packages()[0];
    assert_eq!((db.kind.as_str(), db.status.as_str(), db.version.as_str()), ("Local", "Test", "2.2.0"));
    let bytes = std::fs::read(repo.descriptor_path(db)).unwrap();
    let pkg = tu_catalog::parse_package_unverified(&bytes).unwrap();
    assert_eq!(pkg.title, "My <tool> & co");
    assert_eq!(pkg.files.installer.len(), 2);
    let back = CustomPackage::from_package(&pkg, &root.join("mytool1"), &db.systems).unwrap();
    assert_eq!(back.detection, v2.detection);
    assert_eq!(back.systems, v2.systems);
    assert_eq!(back.install_command, v2.install_command);

    // Clients see it only with the opt-in (it is unsigned), then it verifies by hash.
    let target = tu_repo::Target { mtm4: "30E0".into(), os: TargetOs::Win10 };
    let src = |allow| {
        [tu_repo::Source::Folder { path: root.clone(), statuses: vec!["Test".into()], allow_local: allow, trusted_signers: vec![] }]
    };
    assert!(tu_repo::load_all(&src(false), &target, &CatalogOnly(HashMap::new())).candidates.is_empty());
    let loaded = tu_repo::load_all(&src(true), &target, &CatalogOnly(HashMap::new()));
    assert_eq!(loaded.candidates.len(), 1, "{:?}", loaded.problems);

    // A Lenovo package is never replaced by a custom one.
    let ur = temp_dir("custom-ur");
    std::fs::copy(testdata().join("urrepo/database.xml"), ur.join(DATABASE_FILE)).unwrap();
    let mut ur = Repository::open(&ur).unwrap();
    let mut clash = spec.clone();
    clash.id = "nz1wl01w".into();
    assert!(ur.add_custom(&clash, "Active").unwrap_err().contains("Lenovo package"));
}
