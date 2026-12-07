//! Update selection and the install run (Thin Installer `-action INSTALL`).

use crate::{Config, HISTORY_FILE};
use std::path::{Path, PathBuf};
use std::process::Command;
use tu_catalog::{Package, Severity};
use tu_detect::{Context, Status, SystemProbe, assess};
use tu_install::{Options, Outcome, history, install};
use tu_repo::{Candidate, Http};

/// Thin Installer INSTALL exit code: updates installed, restart required.
pub const EXIT_REBOOT_REQUIRED: i32 = 3010;
/// Delay before the restart, like Lenovo's tools (users can save their work).
pub const REBOOT_DELAY_SECONDS: u32 = 300;

/// Severity filter: C = critical, R = critical + recommended, A = all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Search {
    C,
    R,
    A,
}

impl Search {
    pub fn accepts(self, s: Severity) -> bool {
        match self {
            Search::C => s == Severity::Critical,
            Search::R => matches!(s, Severity::Critical | Severity::Recommended),
            Search::A => true,
        }
    }
}

/// Thin Installer style filters.
#[derive(Debug, Clone)]
pub struct Filter {
    pub search: Search,
    /// 1 application, 2 driver, 3 BIOS, 4 firmware.
    pub package_types: Vec<u8>,
    /// Reboot types allowed besides 0: 1, 3, 4, 5.
    pub include_reboot: Vec<u8>,
    /// Only these package ids (empty = all).
    pub packages: Vec<String>,
}

impl Filter {
    pub fn validate(&self) -> Result<(), String> {
        match self.include_reboot.iter().find(|r| ![1, 3, 4, 5].contains(*r)) {
            Some(bad) => Err(format!("reboot types besides 0 are 1, 3, 4, 5 (got {bad})")),
            None => Ok(()),
        }
    }
}

/// Applicable packages that pass the filters, in installation order: no reboot,
/// tool-initiated reboot (3), delayed forced reboot (5), then at most one
/// package that restarts/shuts down the machine itself (1/4), which must be last.
pub fn select<'a>(candidates: &'a [Candidate], probe: &dyn SystemProbe, filter: &Filter) -> Vec<(&'a Candidate, Severity)> {
    let reboot_ok = |r: u8| r == 0 || filter.include_reboot.contains(&r);
    let wanted =
        |p: &Package| filter.packages.is_empty() || filter.packages.iter().any(|id| id.eq_ignore_ascii_case(&p.id));
    let mut plan: Vec<_> = candidates
        .iter()
        .filter_map(|c| {
            let a = assess(&c.package, probe, &Context::default());
            let p = &c.package;
            (a.status == Status::Applicable
                && filter.search.accepts(a.severity)
                && filter.package_types.contains(&p.package_type.0)
                && reboot_ok(p.reboot.0)
                && wanted(p))
            .then_some((c, a.severity))
        })
        .collect();
    let rank = |r: u8| match r {
        0 => 0,
        3 => 1,
        5 => 2,
        _ => 3,
    };
    plan.sort_by_key(|(c, _)| (rank(c.package.reboot.0), c.package.id.clone()));
    if let Some(first_forcing) = plan.iter().position(|(c, _)| matches!(c.package.reboot.0, 1 | 4)) {
        plan.truncate(first_forcing + 1);
    }
    plan
}

/// Result of [`run`].
#[derive(Debug, Default)]
pub struct Summary {
    pub installed: usize,
    pub failed: usize,
    pub reboot_needed: bool,
    pub log_path: Option<PathBuf>,
}

impl Summary {
    /// Thin Installer compatible exit code: 1 failure, 3010 restart, else 0.
    pub fn exit_code(&self) -> i32 {
        if self.failed > 0 {
            1
        } else if self.reboot_needed {
            EXIT_REBOOT_REQUIRED
        } else {
            0
        }
    }
}

/// Installs `plan` in order. Every line goes to `on_line` and to
/// `data_dir\logs\updates\install_<UTC>.log`; each outcome is appended to the history.
/// Does not restart the machine (see [`schedule_restart`]).
pub fn run(
    plan: &[&Candidate],
    probe: &dyn SystemProbe,
    machine: &str,
    config: &Config,
    keep_files: bool,
    http: &dyn Http,
    on_line: &mut dyn FnMut(&str),
) -> Result<Summary, String> {
    let data_dir = config.data_dir();
    let opts = Options { work_dir: config.work_dir(), keep_files };
    let history_path = data_dir.join(HISTORY_FILE);
    let mut log = Log::create(&crate::oplog::Category::Updates.dir(&data_dir), on_line)?;
    log.line(&format!("ThinkUpdate {} install, {}", env!("CARGO_PKG_VERSION"), history::utc_now()));
    log.line(&format!("Machine {machine}, BIOS {}, {} build {}", probe.bios_version(), probe.os().family, probe.os().build));
    for c in plan {
        log.line(&format!("planned {} {}", c.package.id, c.package.version));
    }

    let mut summary = Summary { log_path: log.path.clone(), ..Default::default() };
    for c in plan {
        let p = &c.package;
        log.line(&format!("\n[{}] {}", p.id, p.title));
        let outcome = if p.package_type.0 == 3
            && let Err(e) = suspend_bitlocker(&mut log)
        {
            Outcome::Failed { stage: tu_install::Stage::Install, message: format!("BitLocker could not be suspended: {e}") }
        } else {
            install(c, http, &opts, &mut |line| log.line(&format!("  {line}")))
        };
        match &outcome {
            Outcome::Installed { exit_code } => {
                log.line(&format!("  OK (exit {exit_code})"));
                summary.installed += 1;
                summary.reboot_needed |= matches!(p.reboot.0, 3 | 5) || *exit_code == 3010;
            }
            Outcome::Cancelled { exit_code } => log.line(&format!("  CANCELLED (exit {exit_code})")),
            Outcome::Skipped { reason } => log.line(&format!("  SKIPPED  {reason}")),
            Outcome::Failed { stage, message } => {
                log.line(&format!("  FAILED at {stage:?}: {message}"));
                summary.failed += 1;
            }
        }
        if let Err(e) = history::append(&history_path, &history::Record::new(c, &outcome)) {
            log.line(&format!("  warning: history not written: {e}"));
        }
        if matches!(outcome, Outcome::Installed { .. }) && matches!(p.reboot.0, 1 | 4) {
            log.line("  The package restarts or shuts down the machine by itself.");
            break;
        }
    }
    log.line("");
    if summary.failed > 0 {
        log.line(&format!("{} package(s) failed.", summary.failed));
    }
    if summary.reboot_needed {
        log.line("A restart is required to complete the installation.");
    }
    log.line(&format!("exit code {}", summary.exit_code()));
    Ok(summary)
}

/// Writes every line to the callback and to the log file.
struct Log<'a> {
    file: Option<std::fs::File>,
    path: Option<PathBuf>,
    on_line: &'a mut dyn FnMut(&str),
}

impl<'a> Log<'a> {
    fn create(dir: &Path, on_line: &'a mut dyn FnMut(&str)) -> Result<Self, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let stamp: String = history::utc_now().chars().filter(char::is_ascii_digit).collect();
        let path = dir.join(format!("install_{stamp}.log"));
        let file = std::fs::File::create(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self { file: Some(file), path: Some(path), on_line })
    }

    fn line(&mut self, text: &str) {
        use std::io::Write;
        (self.on_line)(text);
        if let Some(f) = &mut self.file
            && writeln!(f, "{text}").is_err()
        {
            (self.on_line)("warning: log file write failed; continuing without it");
            self.file = None;
        }
    }
}

fn system32(exe: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    PathBuf::from(root).join("System32").join(exe)
}

/// Suspends BitLocker on the system drive for one restart before a BIOS update,
/// otherwise the changed measurements trigger BitLocker recovery at boot.
fn suspend_bitlocker(log: &mut Log) -> Result<(), String> {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let ps = system32("WindowsPowerShell\\v1.0\\powershell.exe");
    let script = format!(
        "$v = Get-BitLockerVolume -MountPoint '{drive}' -ErrorAction SilentlyContinue; \
         if ($v -and \"$($v.ProtectionStatus)\" -eq 'On') {{ Suspend-BitLocker -MountPoint '{drive}' -RebootCount 1 -ErrorAction Stop | Out-Null; 'suspended' }} else {{ 'not protected' }}"
    );
    let out = Command::new(ps)
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    log.line(&format!("  BitLocker on {drive}: {}", String::from_utf8_lossy(&out.stdout).trim()));
    Ok(())
}

/// Restarts Windows after [`REBOOT_DELAY_SECONDS`] (cancel with `shutdown /a`).
pub fn schedule_restart() -> Result<(), String> {
    let status = Command::new(system32("shutdown.exe"))
        .args(["/r", "/t", &REBOOT_DELAY_SECONDS.to_string(), "/c", "ThinkUpdate: restart to complete updates", "/d", "p:2:17"])
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() { Ok(()) } else { Err(format!("shutdown.exe exited with {status}")) }
}
