//! Manual check against a real Update Retriever repository:
//! `TU_REPO=E:\Repo cargo test --release -p tu-platform --test authenticode_repo -- --ignored`

#[cfg(windows)]
#[test]
#[ignore = "needs a local repository with real installers (TU_REPO)"]
fn installers_in_repository_verify() {
    let root = std::path::PathBuf::from(std::env::var("TU_REPO").expect("set TU_REPO"));
    let (mut ok, mut failed) = (0, Vec::new());
    for dir in std::fs::read_dir(&root).unwrap().flatten().filter(|e| e.path().is_dir()) {
        for f in std::fs::read_dir(dir.path()).unwrap().flatten() {
            let p = f.path();
            let ext = p.extension().map(|e| e.to_ascii_lowercase());
            if ext.as_deref() == Some("exe".as_ref()) || ext.as_deref() == Some("msi".as_ref()) {
                match tu_platform::verify_authenticode(&p) {
                    Ok(()) => ok += 1,
                    Err(e) => failed.push(format!("{}: {e}", p.display())),
                }
            }
        }
    }
    eprintln!("verified {ok}, failed {}", failed.len());
    assert!(ok > 0);
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
