use super::*;
use std::collections::HashMap;
use tu_catalog::{Install, Signer};

fn corpus_package() -> tu_catalog::Package {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/corpus/descriptors/k11miea15us17_p620_2_.xml");
    tu_catalog::parse_package_unverified(&std::fs::read(path).unwrap()).unwrap()
}

fn signer() -> Signer {
    Signer { subject: "CN=Lenovo".into(), issuer: "test".into(), algorithm: tu_catalog::SignatureAlgorithm::RsaSha256, thumbprint: String::new() }
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tu-install-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).iter().map(|b| format!("{b:02X}")).collect()
}

struct NoHttp;
impl Http for NoHttp {
    fn get(&self, url: &str) -> Result<Vec<u8>, String> {
        Err(format!("no network in tests: {url}"))
    }
}

struct MapHttp(HashMap<String, Vec<u8>>);
impl Http for MapHttp {
    fn get(&self, url: &str) -> Result<Vec<u8>, String> {
        self.0.get(url).cloned().ok_or_else(|| format!("404 {url}"))
    }
}

/// A package whose single "installer" is a data file in `repo` and whose
/// install command is `command` (no extract step).
fn folder_candidate(repo: &Path, content: &[u8], command: &str, rc: Vec<i64>) -> Candidate {
    std::fs::write(repo.join("payload.dat"), content).unwrap();
    let mut pkg = corpus_package();
    pkg.files.installer =
        vec![FileEntry { name: "payload.dat".into(), hash: FileHash::Sha256(sha256_hex(content)), size: content.len() as u64 }];
    pkg.extract_command = None;
    pkg.install = Install {
        kind: InstallKind::Cmd { command_line: command.into(), user_context: false },
        success_codes: rc,
        cancel_codes: vec![-10],
    };
    Candidate { package: pkg, trust: tu_repo::Trust::Lenovo(signer()), origin: Origin::Folder { dir: repo.to_path_buf() } }
}

fn opts(work: &Path) -> Options {
    Options { work_dir: work.to_path_buf(), keep_files: false }
}

#[test]
fn exit_code_classification() {
    assert_eq!(classify(0, &[], &[]), Outcome::Installed { exit_code: 0 });
    assert_eq!(classify(3010, &[0, 3010], &[]), Outcome::Installed { exit_code: 3010 });
    assert_eq!(classify(-1, &[0], &[-1, -10]), Outcome::Cancelled { exit_code: -1 });
    // Unsigned form in the descriptor, signed exit code from Windows.
    assert_eq!(classify(-1073741819, &[3221225477], &[]), Outcome::Installed { exit_code: -1073741819 });
    assert!(matches!(classify(5, &[0], &[]), Outcome::Failed { stage: Stage::Install, .. }));
}

#[test]
fn package_path_expansion() {
    let p = Path::new(r"C:\work\pkg\x");
    assert_eq!(expand_package_path(r"%PACKAGEPATH%\setup.exe /s", p), r"C:\work\pkg\x\setup.exe /s");
    assert_eq!(expand_package_path(r"a /DIR=%packagepath% /b=%WINDIR%", p), r"a /DIR=C:\work\pkg\x /b=%WINDIR%");
}

#[cfg(windows)]
#[test]
fn installs_from_folder_and_maps_reboot_exit_code() {
    let repo = temp_dir("repo-ok");
    let work = temp_dir("work-ok");
    let c = folder_candidate(&repo, b"payload", "if exist %PACKAGEPATH%\\payload.dat (exit /b 3010) else (exit /b 7)", vec![0, 3010]);
    let mut lines = Vec::new();
    let outcome = install(&c, &NoHttp, &opts(&work), &mut |l| lines.push(l.to_string()));
    assert_eq!(outcome, Outcome::Installed { exit_code: 3010 }, "{lines:?}");
    assert!(!work.join(&c.package.id).exists(), "work folder is removed after success");
}

#[cfg(windows)]
#[test]
fn tampered_file_never_runs() {
    let repo = temp_dir("repo-bad");
    let work = temp_dir("work-bad");
    let marker = work.join("ran.txt");
    let mut c = folder_candidate(&repo, b"payload", &format!("echo x > {}", marker.display()), vec![0]);
    std::fs::write(repo.join("payload.dat"), b"PAYLOAD").unwrap(); // same size, different content
    let outcome = install(&c, &NoHttp, &opts(&work), &mut |_| {});
    assert!(matches!(outcome, Outcome::Failed { stage: Stage::Verify, .. }), "{outcome:?}");
    assert!(!marker.exists());

    std::fs::write(repo.join("payload.dat"), b"payload-longer").unwrap();
    c.origin = Origin::Folder { dir: repo.clone() };
    assert!(matches!(install(&c, &NoHttp, &opts(&work), &mut |_| {}), Outcome::Failed { stage: Stage::Fetch, .. }));
    assert!(!marker.exists());
}

#[cfg(windows)]
#[test]
fn unsigned_executable_is_rejected() {
    let repo = temp_dir("repo-exe");
    let work = temp_dir("work-exe");
    let content = b"MZ not signed";
    let mut c = folder_candidate(&repo, content, "exit /b 0", vec![0]);
    std::fs::write(repo.join("setup.exe"), content).unwrap();
    c.package.files.installer[0].name = "setup.exe".into();
    let outcome = install(&c, &NoHttp, &opts(&work), &mut |_| {});
    assert!(matches!(&outcome, Outcome::Failed { stage: Stage::Verify, message } if message.contains("Authenticode")), "{outcome:?}");

    // A custom (Local) package may ship an unsigned installer; the hash is still checked.
    c.trust = tu_repo::Trust::Local;
    assert_eq!(install(&c, &NoHttp, &opts(&work), &mut |_| {}), Outcome::Installed { exit_code: 0 });
    std::fs::write(repo.join("setup.exe"), b"MZ not signeD").unwrap();
    assert!(matches!(install(&c, &NoHttp, &opts(&work), &mut |_| {}), Outcome::Failed { stage: Stage::Verify, .. }));
}

#[cfg(windows)]
#[test]
fn downloads_remote_files_and_reports_failures() {
    let work = temp_dir("work-remote");
    let content = b"remote payload".to_vec();
    let repo = temp_dir("repo-remote");
    let mut c = folder_candidate(&repo, &content, "exit /b 0", vec![0]);
    c.origin = Origin::Remote { base_url: "https://example.invalid/pkg/".into() };
    let http = MapHttp(HashMap::from([("https://example.invalid/pkg/payload.dat".to_string(), content)]));
    assert_eq!(install(&c, &http, &opts(&work), &mut |_| {}), Outcome::Installed { exit_code: 0 });
    assert!(matches!(install(&c, &NoHttp, &opts(&work), &mut |_| {}), Outcome::Failed { stage: Stage::Fetch, .. }));

    let mut cancel = folder_candidate(&repo, b"x", "exit /b -10", vec![0]);
    cancel.origin = Origin::Folder { dir: repo };
    assert_eq!(install(&cancel, &NoHttp, &opts(&work), &mut |_| {}), Outcome::Cancelled { exit_code: -10 });
}

#[test]
fn user_context_and_spaces_are_refused() {
    let mut c = folder_candidate(&temp_dir("repo-ctx"), b"x", "exit /b 0", vec![0]);
    c.package.install.kind = InstallKind::Cmd { command_line: "x".into(), user_context: true };
    assert!(matches!(install(&c, &NoHttp, &opts(&temp_dir("w")), &mut |_| {}), Outcome::Skipped { .. }));
    c.package.install.kind = InstallKind::Cmd { command_line: "x".into(), user_context: false };
    let spaced = Options { work_dir: PathBuf::from(r"C:\Program Files\x"), keep_files: false };
    assert!(matches!(install(&c, &NoHttp, &spaced, &mut |_| {}), Outcome::Failed { stage: Stage::Fetch, .. }));
}

#[cfg(windows)]
#[test]
fn extract_and_install_share_the_package_folder() {
    // Mirrors n4ogi07w: extract into %PACKAGEPATH%, then run the original
    // installer and an extracted file from the same folder.
    let repo = temp_dir("repo-extract");
    let work = temp_dir("work-extract");
    let mut c = folder_candidate(
        &repo,
        b"payload",
        r"if exist %PACKAGEPATH%\payload.dat if exist %PACKAGEPATH%\extracted.txt (exit /b 0) else (exit /b 9)",
        vec![0],
    );
    c.package.extract_command = Some(r"echo x> %PACKAGEPATH%\extracted.txt".into());
    let mut lines = Vec::new();
    assert_eq!(install(&c, &NoHttp, &opts(&work), &mut |l| lines.push(l.to_string())), Outcome::Installed { exit_code: 0 }, "{lines:?}");
}
