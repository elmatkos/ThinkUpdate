use super::*;
use std::collections::HashMap;

fn testdata() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata")
}

fn corpus_descriptor(name: &str) -> Vec<u8> {
    std::fs::read(testdata().join("corpus/descriptors").join(name)).unwrap()
}

/// Serves corpus files by URL file name.
struct FakeHttp(HashMap<String, Vec<u8>>);

impl FakeHttp {
    fn corpus(catalog: &str) -> Self {
        let mut files = HashMap::new();
        let cat = std::fs::read(testdata().join("corpus/catalogs").join(catalog)).unwrap();
        for entry in tu_catalog::parse_catalog(&cat).unwrap() {
            let name = entry.location.rsplit('/').next().unwrap().to_string();
            files.insert(name.clone(), corpus_descriptor(&name));
        }
        files.insert(catalog.to_string(), cat);
        Self(files)
    }
}

impl Http for FakeHttp {
    fn get(&self, url: &str) -> Result<Vec<u8>, String> {
        self.0.get(url.rsplit('/').next().unwrap()).cloned().ok_or_else(|| format!("404 {url}"))
    }
}

/// Fresh empty directory under the system temp dir.
fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tu-repo-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn put_package(root: &Path, id: &str, file: &str, bytes: &[u8]) {
    let dir = root.join(id);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(file), bytes).unwrap();
}

fn target(mtm4: &str, os: TargetOs) -> Target {
    Target { mtm4: mtm4.into(), os }
}

#[test]
fn lenovo_catalog_loads_and_reports_stale_checksum() {
    let http = FakeHttp::corpus("20KH_Win11.xml");
    let src = [Source::Lenovo { catalog_url: "https://example.invalid/catalog".into() }];
    let loaded = load_all(&src, &target("20KH", TargetOs::Win11), &http);
    assert!(loaded.problems.is_empty(), "{:?}", loaded.problems);
    assert_eq!(loaded.candidates.len(), 36);
    assert!(loaded.warnings.iter().any(|w| w.contains("n2yiv24w_2_.xml")));
    assert!(matches!(&loaded.candidates[0].origin, Origin::Remote { base_url } if base_url.ends_with('/')));
}

#[test]
fn missing_catalog_is_a_problem_and_next_source_is_used() {
    let root = temp_dir("fallback");
    put_package(&root, "k11miea15us17_p620", "k11miea15us17_p620_2_.xml", &corpus_descriptor("k11miea15us17_p620_2_.xml"));
    let sources = [
        Source::Lenovo { catalog_url: "https://example.invalid/catalog/".into() },
        Source::Folder { path: root.clone(), statuses: vec!["Active".into()], allow_local: false, trusted_signers: vec![] },
    ];
    let loaded = load_all(&sources, &target("9999", TargetOs::Win11), &FakeHttp(HashMap::new()));
    assert_eq!(loaded.problems.len(), 1);
    assert!(loaded.problems[0].location.starts_with("lenovo "));
    assert_eq!(loaded.candidates.len(), 1);
}

#[test]
fn folder_without_database_searches_all_subfolders() {
    let root = temp_dir("nodb");
    put_package(&root, "k11miea15us17_p620", "k11miea15us17_p620_2_.xml", &corpus_descriptor("k11miea15us17_p620_2_.xml"));
    put_package(&root, "n2yiv24w", "n2yiv24w_2_.xml", &corpus_descriptor("n2yiv24w_2_.xml"));
    // Unrelated XML next to a package is ignored, a tampered descriptor is reported.
    std::fs::write(root.join("n2yiv24w").join("notes.xml"), "<notes/>").unwrap();
    let tampered = String::from_utf8(corpus_descriptor("n48rg02w_2_.xml")).unwrap().replacen("</Title>", "</Title><X/>", 1);
    put_package(&root, "n48rg02w", "n48rg02w_2_.xml", tampered.as_bytes());

    let src = [Source::Folder { path: root.clone(), statuses: vec!["Active".into()], allow_local: false, trusted_signers: vec![] }];
    let loaded = load_all(&src, &target("21V8", TargetOs::Win11), &FakeHttp(HashMap::new()));
    assert_eq!(loaded.candidates.len(), 2);
    assert_eq!(loaded.problems.len(), 1, "{:?}", loaded.problems);
    assert!(loaded.problems[0].message.contains("signature"));
    assert!(matches!(&loaded.candidates[0].origin, Origin::Folder { dir } if dir.ends_with("k11miea15us17_p620")));
}

#[test]
fn database_filters_by_system_and_status_and_overrides_severity() {
    let root = temp_dir("db");
    put_package(&root, "a", "k11miea15us17_p620_2_.xml", &corpus_descriptor("k11miea15us17_p620_2_.xml"));
    put_package(&root, "b", "n2yiv24w_2_.xml", &corpus_descriptor("n2yiv24w_2_.xml"));
    put_package(&root, "c", "n48rg02w_2_.xml", &corpus_descriptor("n48rg02w_2_.xml"));
    let entry = |id: &str, path: &str, status: &str, severity: &str, mtm: &str| {
        format!(
            r#"<Package id="{id}" name="x" description="x"><FileName>f</FileName><Version>1</Version><ReleaseDate>d</ReleaseDate><Size>1</Size><URL>u</URL><Mode></Mode><Type>Quest</Type><Status>{status}</Status><PreviousStatus>None</PreviousStatus><LocalPath>{path}</LocalPath><Severity>{severity}</Severity><DisplayLicense>NotDisplay</DisplayLicense><SystemCompatibility><System mtm="{mtm}" os="Windows 11" /></SystemCompatibility></Package>"#
        )
    };
    let db = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><Database version="301">{}{}{}</Database>"#,
        entry("a", r"\a\k11miea15us17_p620_2_.xml", "Active", "Critical", "21V8"),
        entry("b", r"\b\n2yiv24w_2_.xml", "Test", "Default", "21V8"),
        entry("c", r"\c\n48rg02w_2_.xml", "Active", "Default", "20KH"),
    );
    std::fs::write(root.join("database.xml"), db).unwrap();

    let active = [Source::Folder { path: root.clone(), statuses: vec!["Active".into()], allow_local: false, trusted_signers: vec![] }];
    let loaded = load_all(&active, &target("21V8", TargetOs::Win11), &FakeHttp(HashMap::new()));
    assert!(loaded.problems.is_empty(), "{:?}", loaded.problems);
    assert_eq!(loaded.candidates.len(), 1);
    assert_eq!(loaded.candidates[0].package.severity, Severity::Critical);

    let with_test = [Source::Folder { path: root, statuses: vec!["Active".into(), "Test".into()], allow_local: false, trusted_signers: vec![] }];
    assert_eq!(load_all(&with_test, &target("21V8", TargetOs::Win11), &FakeHttp(HashMap::new())).candidates.len(), 2);
}

#[test]
fn parses_real_update_retriever_database() {
    let xml = std::fs::read_to_string(testdata().join("urrepo/database.xml")).unwrap();
    let db = database::parse(&xml).unwrap();
    assert_eq!(db.len(), 185);
    assert_eq!(db.iter().filter(|p| p.status == "Active").count(), 167);
    assert_eq!(db.iter().filter(|p| p.status == "Test").count(), 18);
    assert!(db.iter().all(|p| p.local_path.starts_with('\\') && !p.systems.is_empty()));
}

#[test]
fn first_source_wins_for_duplicate_ids() {
    let a = temp_dir("dup-a");
    let b = temp_dir("dup-b");
    for root in [&a, &b] {
        put_package(root, "k11miea15us17_p620", "k11miea15us17_p620_2_.xml", &corpus_descriptor("k11miea15us17_p620_2_.xml"));
    }
    let sources = [
        Source::Folder { path: a.clone(), statuses: vec!["Active".into()], allow_local: false, trusted_signers: vec![] },
        Source::Folder { path: b, statuses: vec!["Active".into()], allow_local: false, trusted_signers: vec![] },
    ];
    let loaded = load_all(&sources, &target("30E0", TargetOs::Win11), &FakeHttp(HashMap::new()));
    assert_eq!(loaded.candidates.len(), 1);
    assert!(matches!(&loaded.candidates[0].origin, Origin::Folder { dir } if dir.starts_with(&a)));
}

#[test]
fn update_retriever_database_round_trips() {
    let xml = std::fs::read_to_string(testdata().join("urrepo/database.xml")).unwrap();
    let original = database::parse(&xml).unwrap();
    let written = database::write(&original);
    assert_eq!(database::parse(&written).unwrap(), original);
    assert!(written.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Database version=\"301\">"));
    let first = &original[0];
    assert_eq!((first.id.as_str(), first.kind.as_str(), first.size), ("hvsw09ww", "Quest", 530301984));
    assert_eq!(first.previous_status, "Active");
}

#[test]
fn release_date_format() {
    assert_eq!(database::release_date("2022-03-02"), "02-Mar-22");
    assert_eq!(database::release_date("2016-04-20"), "20-Apr-16");
    assert_eq!(database::release_date("garbage"), "garbage");
}

/// Signs with the throwaway test key from tu-xmlsig/tests/data.
fn test_sign(xml: &[u8]) -> Vec<u8> {
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::signature::SignatureEncoding;
    use rsa::signature::hazmat::PrehashSigner;
    let key = include_bytes!("../../tu-xmlsig/tests/data/test-signer.key.der");
    let key = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(rsa::PrivateKey::from_pkcs8_der(key).unwrap());
    tu_catalog::sign_package(xml, TEST_CERT, |d| key.sign_prehash(d).map(|s| s.to_vec()).map_err(|e| e.to_string())).unwrap()
}

const TEST_CERT: &[u8] = include_bytes!("../../tu-xmlsig/tests/data/test-signer.der");

#[test]
fn custom_packages_need_a_trusted_signature_or_explicit_opt_in() {
    let root = temp_dir("custom");
    let plain = corpus_descriptor("k11miea15us17_p620_2_.xml");
    let unsigned = String::from_utf8(plain.clone()).unwrap();
    let start = unsigned.find("<Signature").unwrap();
    let end = unsigned.find("</Signature>").unwrap() + "</Signature>".len();
    let unsigned = format!("{}{}", &unsigned[..start], &unsigned[end..]);
    let with_id = |id: &str| unsigned.replacen(r#"id="k11miea15us17_p620""#, &format!(r#"id="{id}""#), 1).into_bytes();
    let signed = test_sign(&with_id("signed"));
    let tampered = String::from_utf8(test_sign(&with_id("tampered"))).unwrap().replacen("</Title>", "</Title><X/>", 1).into_bytes();
    let unsigned = with_id("unsigned");
    put_package(&root, "lenovo", "l_2_.xml", &plain);
    put_package(&root, "unsigned", "u_2_.xml", &unsigned);
    put_package(&root, "signed", "s_2_.xml", &signed);
    put_package(&root, "tampered", "t_2_.xml", &tampered);
    let entry = |id: &str, file: &str| DbPackage {
        id: id.into(),
        file_name: file.into(),
        kind: "Local".into(),
        status: "Active".into(),
        local_path: format!(r"\{id}\{file}"),
        systems: vec![("21V8".into(), "Windows 11".into())],
        ..Default::default()
    };
    let db = [entry("lenovo", "l_2_.xml"), entry("unsigned", "u_2_.xml"), entry("signed", "s_2_.xml"), entry("tampered", "t_2_.xml")];
    std::fs::write(root.join("database.xml"), database::write(&db)).unwrap();

    let load = |allow_local: bool, trusted: Vec<String>| {
        let src = [Source::Folder { path: root.clone(), statuses: vec!["Active".into()], allow_local, trusted_signers: trusted }];
        load_all(&src, &target("21V8", TargetOs::Win11), &FakeHttp(HashMap::new()))
    };
    let kinds = |l: &Loaded| -> Vec<&'static str> {
        l.candidates
            .iter()
            .map(|c| match c.trust {
                Trust::Lenovo(_) => "lenovo",
                Trust::Custom(_) => "custom",
                Trust::Local => "local",
            })
            .collect()
    };

    // Nothing trusted: Lenovo-signed works, the rest is reported.
    let none = load(false, vec![]);
    assert_eq!(kinds(&none), ["lenovo"]);
    assert_eq!(none.problems.len(), 3, "{:?}", none.problems);

    let tp = tu_catalog::cert_thumbprint(TEST_CERT);
    let trusted = load(false, vec![tp.clone()]);
    assert_eq!(kinds(&trusted), ["lenovo", "custom"], "{:?}", trusted.problems);
    assert!(matches!(&trusted.candidates[1].trust, Trust::Custom(s) if s.thumbprint == tp));
    assert!(!trusted.candidates[1].trust.requires_authenticode());

    // Opt-in accepts unsigned ones, never a broken signature.
    let all = load(true, vec![tp]);
    assert_eq!(kinds(&all), ["lenovo", "local", "custom"]);
    assert_eq!(all.problems.len(), 1);
    assert!(all.problems[0].location.contains("t_2_"), "{:?}", all.problems);
}
