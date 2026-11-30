//! `thinkupdate install`: Thin Installer `-action INSTALL` equivalent.

use crate::{HISTORY_FILE, SourceArgs, load, severity_name, target_of};
use std::path::PathBuf;
use std::process::Command;
use tu_catalog::{Package, Severity};
use tu_detect::{Context, Status, SystemProbe, assess};
use tu_install::{Options, Outcome, history, install};
use tu_repo::{Candidate, UreqHttp};

/// Thin Installer INSTALL exit code: updates installed, restart required.
const EXIT_REBOOT_REQUIRED: i32 = 3010;
/// Delay before the restart, like Lenovo's tools (users can save their work).
const REBOOT_DELAY_SECONDS: u32 = 300;

#[derive(clap::Args)]
pub struct InstallArgs {
    #[command(flatten)]
    sources: SourceArgs,
    /// Severity: C = critical, R = critical + recommended, A = all.
    #[arg(long, value_enum, ignore_case = true, default_value_t = Search::R)]
    search: Search,
    /// Package types to install: 1 application, 2 driver, 3 BIOS, 4 firmware.
    #[arg(long, value_delimiter = ',', default_values_t = [1u8, 2, 3, 4])]
    package_types: Vec<u8>,
    /// Reboot types to install in addition to 0 (no reboot): 1, 3, 4, 5.
    /// 1 and 4 restart/shut down by themselves; 5 is BIOS/firmware.
    #[arg(long, value_delimiter = ',')]
    include_reboot: Vec<u8>,
    /// Do not restart; exit with 3010 when a restart is required.
    #[arg(long)]
    noreboot: bool,
    /// Only these package ids (still subject to applicability).
    #[arg(long = "package", value_delimiter = ',', value_name = "ID")]
    packages: Vec<String>,
    /// Show what would be installed without changing anything.
    #[arg(long)]
    dry_run: bool,
    /// Keep downloaded and extracted files after a successful install.
    #[arg(long)]
    keep_files: bool,
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum Search {
    C,
    R,
    A,
}

impl Search {
    pub(crate) fn accepts(self, s: Severity) -> bool {
        match self {
            Search::C => s == Severity::Critical,
            Search::R => matches!(s, Severity::Critical | Severity::Recommended),
            Search::A => true,
        }
    }
}

pub fn run(args: &InstallArgs) -> Result<i32, String> {
    if let Some(bad) = args.include_reboot.iter().find(|r| ![1, 3, 4, 5].contains(*r)) {
        return Err(format!("--include-reboot accepts 1, 3, 4, 5 (got {bad})"));
    }
    if !args.dry_run && !elevated() {
        return Err("install requires an elevated (administrator) prompt".into());
    }
    let (config, sources, label) = args.sources.resolve()?;
    let (probe, machine) = crate::live_probe(&config)?;
    let target = target_of(probe.as_ref(), &machine)?;
    let loaded = load(&sources, &target, &label)?;

    let plan = select(&loaded.candidates, probe.as_ref(), args);
    if plan.is_empty() {
        println!("\nNothing to install.");
        return Ok(0);
    }
    println!("\nPlan:");
    for (c, sev) in &plan {
        let p = &c.package;
        println!("  {:<22} {:<16} reboot {}  {:<11} {}", p.id, p.version, p.reboot.0, severity_name(*sev), p.title);
    }
    if args.dry_run {
        return Ok(0);
    }

    let data_dir = config.data_dir();
    let opts = Options { work_dir: config.work_dir(), keep_files: args.keep_files };
    let history_path = data_dir.join(HISTORY_FILE);
    let mut log = Log::create(&data_dir.join("logs"))?;
    log.line(&format!("ThinkUpdate {} install, {}", env!("CARGO_PKG_VERSION"), history::utc_now()));
    log.line(&format!("Machine {machine}, BIOS {}, {} build {}", probe.bios_version(), probe.os().family, probe.os().build));
    for (c, _) in &plan {
        log.line(&format!("planned {} {}", c.package.id, c.package.version));
    }

    let http = UreqHttp::new();
    let (mut failed, mut reboot_needed) = (0, false);
    for (c, _) in &plan {
        let p = &c.package;
        log.line(&format!("
[{}] {}", p.id, p.title));
        let outcome = if p.package_type.0 == 3
            && let Err(e) = suspend_bitlocker(&mut log)
        {
            Outcome::Failed { stage: tu_install::Stage::Install, message: format!("BitLocker could not be suspended: {e}") }
        } else {
            install(c, &http, &opts, &mut |line| log.line(&format!("  {line}")))
        };
        match &outcome {
            Outcome::Installed { exit_code } => {
                log.line(&format!("  OK (exit {exit_code})"));
                reboot_needed |= matches!(p.reboot.0, 3 | 5) || *exit_code == 3010;
            }
            Outcome::Cancelled { exit_code } => log.line(&format!("  CANCELLED (exit {exit_code})")),
            Outcome::Skipped { reason } => log.line(&format!("  SKIPPED  {reason}")),
            Outcome::Failed { stage, message } => {
                log.line(&format!("  FAILED at {stage:?}: {message}"));
                failed += 1;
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
    if failed > 0 {
        log.line(&format!("{failed} package(s) failed."));
    }
    if reboot_needed {
        if args.noreboot {
            log.line("A restart is required to complete the installation.");
        } else {
            schedule_restart()?;
            log.line(&format!("Restarting in {} minutes (cancel with: shutdown /a).", REBOOT_DELAY_SECONDS / 60));
        }
    }
    let code = if failed > 0 {
        1
    } else if reboot_needed {
        EXIT_REBOOT_REQUIRED
    } else {
        0
    };
    log.line(&format!("exit code {code}"));
    if let Some(path) = &log.path {
        println!("Log: {}", path.display());
    }
    Ok(code)
}

/// Writes every line to the console and to `logs\install_<UTC time>.log`.
struct Log {
    file: Option<std::fs::File>,
    path: Option<PathBuf>,
}

impl Log {
    fn create(dir: &std::path::Path) -> Result<Self, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let stamp: String = history::utc_now().chars().filter(char::is_ascii_digit).collect();
        let path = dir.join(format!("install_{stamp}.log"));
        let file = std::fs::File::create(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self { file: Some(file), path: Some(path) })
    }

    fn line(&mut self, text: &str) {
        use std::io::Write;
        println!("{text}");
        if let Some(f) = &mut self.file
            && writeln!(f, "{text}").is_err()
        {
            eprintln!("warning: log file write failed; continuing without it");
            self.file = None;
        }
    }
}

/// Applicable packages that pass the filters, in installation order: no reboot,
/// tool-initiated reboot (3), delayed forced reboot (5), then at most one
/// package that restarts/shuts down the machine itself (1/4), which must be last.
fn select<'a>(candidates: &'a [Candidate], probe: &dyn SystemProbe, args: &InstallArgs) -> Vec<(&'a Candidate, Severity)> {
    let reboot_ok = |r: u8| r == 0 || args.include_reboot.contains(&r);
    let wanted = |p: &Package| args.packages.is_empty() || args.packages.iter().any(|id| id.eq_ignore_ascii_case(&p.id));
    let mut plan: Vec<_> = candidates
        .iter()
        .filter_map(|c| {
            let a = assess(&c.package, probe, &Context::default());
            let p = &c.package;
            (a.status == Status::Applicable
                && args.search.accepts(a.severity)
                && args.package_types.contains(&p.package_type.0)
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

#[cfg(windows)]
pub(crate) fn elevated() -> bool {
    tu_platform::is_elevated()
}

#[cfg(not(windows))]
pub(crate) fn elevated() -> bool {
    false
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

fn schedule_restart() -> Result<(), String> {
    let status = Command::new(system32("shutdown.exe"))
        .args(["/r", "/t", &REBOOT_DELAY_SECONDS.to_string(), "/c", "ThinkUpdate: restart to complete updates", "/d", "p:2:17"])
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() { Ok(()) } else { Err(format!("shutdown.exe exited with {status}")) }
}
