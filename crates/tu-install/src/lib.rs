//! Installation of one verified package: fetch -> verify -> extract -> install.
//!
//! Nothing from a package runs before every installer file matches the size
//! and hash recorded in the signed descriptor and, for `.exe`/`.msi`, carries a
//! valid Authenticode signature.

pub mod history;

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use tu_catalog::{FileEntry, FileHash, InstallKind};
use tu_repo::{Candidate, Http, Origin};

/// Installers that do not finish within this time are killed and reported as failed.
const INSTALL_TIMEOUT: Duration = Duration::from_secs(60 * 60);

#[derive(Debug, Clone)]
pub struct Options {
    /// Per-package working folders are created below this directory.
    /// Must not contain spaces: Lenovo command lines use `%PACKAGEPATH%` unquoted.
    pub work_dir: PathBuf,
    /// Keep the working folder after a successful install (diagnostics).
    pub keep_files: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Fetch,
    Verify,
    Extract,
    Install,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Installed { exit_code: i64 },
    Cancelled { exit_code: i64 },
    Failed { stage: Stage, message: String },
    Skipped { reason: String },
}

/// Installs `candidate`, reporting progress through `log`.
pub fn install(candidate: &Candidate, http: &dyn Http, opts: &Options, log: &mut dyn FnMut(&str)) -> Outcome {
    let pkg = &candidate.package;
    if let InstallKind::Cmd { user_context: true, .. } = pkg.install.kind {
        return Outcome::Skipped { reason: "installer must run in the user's session (not supported yet)".into() };
    }
    let work = opts.work_dir.join(&pkg.id);
    if work.to_string_lossy().contains(' ') {
        return Outcome::Failed { stage: Stage::Fetch, message: format!("work folder contains a space: {}", work.display()) };
    }
    let _ = std::fs::remove_dir_all(&work);
    if let Err(e) = std::fs::create_dir_all(&work) {
        return Outcome::Failed { stage: Stage::Fetch, message: format!("{}: {e}", work.display()) };
    }

    for file in &pkg.files.installer {
        let dest = work.join(&file.name);
        log(&format!("fetch {}", file.name));
        if let Err(message) = fetch(candidate, file, &dest, http) {
            return Outcome::Failed { stage: Stage::Fetch, message };
        }
        if let Err(message) = verify(file, &dest, candidate.trust.requires_authenticode()) {
            return Outcome::Failed { stage: Stage::Verify, message };
        }
    }

    // `%PACKAGEPATH%` is the single package folder: files are fetched there, the
    // extract command unpacks into it and the install command runs from it
    // (install lines reference both extracted files and the original installer).
    let package_path = work.clone();
    if let Some(cmd) = &pkg.extract_command {
        let line = expand_package_path(cmd, &package_path);
        log(&format!("extract: {line}"));
        match run_cmd(&line, &package_path, INSTALL_TIMEOUT) {
            Ok(0) => {}
            Ok(code) => return Outcome::Failed { stage: Stage::Extract, message: format!("extract exited with {code}") },
            Err(message) => return Outcome::Failed { stage: Stage::Extract, message },
        }
    }

    let result = match &pkg.install.kind {
        InstallKind::Cmd { command_line, .. } => {
            let line = expand_package_path(command_line, &package_path);
            log(&format!("install: {line}"));
            run_cmd(&line, &package_path, INSTALL_TIMEOUT)
        }
        InstallKind::Inf { inf_file, .. } => {
            let inf = package_path.join(inf_file);
            log(&format!("install: pnputil /add-driver {} /install", inf.display()));
            run_program(&system32("pnputil.exe"), &["/add-driver", &inf.to_string_lossy(), "/install"], &package_path)
        }
    };
    let outcome = match result {
        Ok(code) => classify(code, &pkg.install.success_codes, &pkg.install.cancel_codes),
        Err(message) => Outcome::Failed { stage: Stage::Install, message },
    };
    if matches!(outcome, Outcome::Installed { .. }) && !opts.keep_files {
        let _ = std::fs::remove_dir_all(&work);
    }
    outcome
}

/// Maps an installer exit code using the descriptor's `rc` / `rccancel` lists.
/// `code` is the signed 32-bit process exit code; descriptors list codes either
/// signed (`-1`) or unsigned (`3221225477`), so both forms are compared.
pub fn classify(code: i64, success: &[i64], cancel: &[i64]) -> Outcome {
    let unsigned = i64::from(code as i32 as u32);
    let listed = |list: &[i64]| list.iter().any(|&c| c == code || c == unsigned);
    let success_ok = if success.is_empty() { code == 0 } else { listed(success) };
    if success_ok {
        Outcome::Installed { exit_code: code }
    } else if listed(cancel) {
        Outcome::Cancelled { exit_code: code }
    } else {
        Outcome::Failed { stage: Stage::Install, message: format!("installer exited with {code}") }
    }
}

fn fetch(candidate: &Candidate, file: &FileEntry, dest: &Path, http: &dyn Http) -> Result<(), String> {
    match &candidate.origin {
        Origin::Remote { base_url } => http.download(&format!("{base_url}{}", file.name), dest, file.size).map(|_| ()),
        Origin::Folder { dir } => {
            let src = dir.join(&file.name);
            let len = std::fs::metadata(&src).map_err(|e| format!("{}: {e}", src.display()))?.len();
            if len != file.size {
                return Err(format!("{}: size {len}, descriptor says {}", src.display(), file.size));
            }
            std::fs::copy(&src, dest).map(|_| ()).map_err(|e| format!("{}: {e}", src.display()))
        }
    }
}

/// Size + hash from the descriptor, then (for Lenovo packages) Authenticode for
/// executables. Custom packages may ship unsigned installers; their hash is
/// still enforced.
pub fn verify(file: &FileEntry, path: &Path, require_authenticode: bool) -> Result<(), String> {
    let len = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    if len != file.size {
        return Err(format!("{}: size {len}, expected {}", file.name, file.size));
    }
    let (actual, expected) = match &file.hash {
        FileHash::Sha256(h) => (hash_file::<sha2::Sha256>(path)?, h),
        FileHash::Sha1(h) => (hash_file::<sha1::Sha1>(path)?, h),
    };
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(format!("{}: hash mismatch", file.name));
    }
    let ext = path.extension().map(|e| e.to_ascii_lowercase());
    if require_authenticode && matches!(ext.as_deref().and_then(|e| e.to_str()), Some("exe" | "msi")) {
        authenticode(path).map_err(|e| format!("{}: {e}", file.name))?;
    }
    Ok(())
}

#[cfg(windows)]
fn authenticode(path: &Path) -> Result<(), String> {
    tu_platform::verify_authenticode(path)
}

#[cfg(not(windows))]
fn authenticode(_path: &Path) -> Result<(), String> {
    Err("Authenticode verification requires Windows".into())
}

fn hash_file<D: sha2::Digest>(path: &Path) -> Result<String, String> {
    let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = D::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().iter().map(|b| format!("{b:02X}")).collect())
}

/// Replaces `%PACKAGEPATH%` (case-insensitive); other `%VAR%`s are left to cmd.exe.
pub fn expand_package_path(line: &str, package_path: &Path) -> String {
    let needle = "%PACKAGEPATH%";
    let value = package_path.to_string_lossy();
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(pos) = rest.to_ascii_uppercase().find(needle) {
        out.push_str(&rest[..pos]);
        out.push_str(&value);
        rest = &rest[pos + needle.len()..];
    }
    out.push_str(rest);
    out
}

fn system32(exe: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    PathBuf::from(root).join("System32").join(exe)
}

/// Runs a descriptor command line through cmd.exe exactly as written
/// (`cmd /S /C "<line>"`), like Lenovo's tools do.
fn run_cmd(line: &str, cwd: &Path, timeout: Duration) -> Result<i64, String> {
    let mut cmd = Command::new(system32("cmd.exe"));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.raw_arg(format!("/S /C \"{line}\""));
    }
    #[cfg(not(windows))]
    cmd.arg("-c").arg(line);
    cmd.current_dir(cwd);
    wait(cmd, timeout)
}

fn run_program(exe: &Path, args: &[&str], cwd: &Path) -> Result<i64, String> {
    let mut cmd = Command::new(exe);
    cmd.args(args).current_dir(cwd);
    wait(cmd, INSTALL_TIMEOUT)
}

fn wait(mut cmd: Command, timeout: Duration) -> Result<i64, String> {
    let mut child = cmd.spawn().map_err(|e| format!("cannot start: {e}"))?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return status.code().map(i64::from).ok_or_else(|| "terminated without exit code".into());
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            return Err(format!("timed out after {} minutes", timeout.as_secs() / 60));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(test)]
mod tests;
