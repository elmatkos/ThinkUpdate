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
