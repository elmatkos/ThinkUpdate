//! ThinkUpdate command-line interface.

mod bios;
mod config;
mod install;
mod repo;

use clap::{Parser, Subcommand};
use config::{Config, Repository};
use std::path::PathBuf;
use std::process::ExitCode;
use tu_catalog::Severity;
use tu_detect::{Context, Status, SystemProbe, assess};
use tu_repo::{Target, TargetOs, UreqHttp, load_all};

/// Exit codes compatible with Lenovo Thin Installer's SCAN action; errors exit with 1.
const TI_SCAN_NONE: i32 = 10000;
const TI_SCAN_FOUND: i32 = 10001;

#[derive(Parser)]
#[command(name = "thinkupdate", version, about = "Updates for Lenovo Think devices")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Find updates applicable to this machine (no changes are made).
    Scan(ScanArgs),
    /// Download, verify and install applicable updates (requires administrator).
    Install(install::InstallArgs),
    /// Save this machine's inventory (machine type, BIOS, OS, devices, drivers,
    /// firmware) for `scan --inventory` on another computer.
    Inventory(InventoryArgs),
    /// BIOS settings: status, list, get, set, export, import.
    Bios(bios::BiosArgs),
    /// Build and maintain an update repository (Update Retriever replacement).
    Repo(repo::RepoArgs),
    /// Show the install history (data_dir\history.jsonl).
    History(HistoryArgs),
}

#[derive(clap::Args)]
struct HistoryArgs {
    /// Configuration file (for data_dir).
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
}

/// Install history file name inside the data folder.
pub(crate) const HISTORY_FILE: &str = "history.jsonl";

#[derive(clap::Args)]
struct InventoryArgs {
    /// Output file (same format as Lenovo's egather sysreco.xml).
    #[arg(long, value_name = "FILE")]
    export: PathBuf,
}

/// Where to look for updates (shared by all commands).
#[derive(clap::Args)]
struct SourceArgs {
    /// Configuration file (default: thinkupdate.toml next to the executable).
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
    /// Repository to search instead of the configured ones: a folder or `lenovo`. Repeatable.
    #[arg(long = "repository", value_name = "FOLDER|lenovo")]
    repositories: Vec<String>,
}

impl SourceArgs {
    /// Configuration, effective sources and a label describing the config origin.
    fn resolve(&self) -> Result<(Config, Vec<tu_repo::Source>, String), String> {
        let (config, path) = Config::load(self.config.as_deref())?;
        let sources = if self.repositories.is_empty() {
            config.sources()
        } else {
            self.repositories.iter().map(|r| Repository::from_arg(r).to_source()).collect()
        };
        let label = path.map_or("(defaults)".into(), |p| p.display().to_string());
        Ok((config, sources, label))
    }
}

#[derive(clap::Args)]
struct ScanArgs {
    /// List what the repositories offer for this machine type (e.g. 21C9) instead
    /// of assessing a machine.
    #[arg(value_name = "MTM", conflicts_with_all = ["inventory", "all", "trace"])]
    mtm: Option<String>,
    /// Operating system for the MTM listing.
    #[arg(long, value_enum, default_value_t = OsArg::Win11, requires = "mtm")]
    os: OsArg,
    #[command(flatten)]
    sources: SourceArgs,
    /// Assess another machine from its inventory file instead of this one: written by
    /// `thinkupdate inventory --export`, or Lenovo's egather sysreco.xml.
    #[arg(long, value_name = "SYSRECO_XML")]
    inventory: Option<PathBuf>,
    /// Also list packages that do not apply to this machine.
    #[arg(long)]
    all: bool,
    /// Print the rule evaluation trace of one package.
    #[arg(long, value_name = "PACKAGE_ID")]
    trace: Option<String>,
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum OsArg {
    Win10,
    Win11,
}

impl From<OsArg> for TargetOs {
    fn from(os: OsArg) -> Self {
        match os {
            OsArg::Win10 => TargetOs::Win10,
            OsArg::Win11 => TargetOs::Win11,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Scan(args) => scan(&args),
        Command::Install(args) => install::run(&args),
        Command::Inventory(args) => export_inventory(&args),
        Command::History(args) => show_history(&args),
        Command::Repo(args) => repo::run(&args),
        Command::Bios(args) => bios::run(&args),
    };
    match result {
        // `ExitCode` is limited to u8; Thin Installer codes need the full 32-bit exit.
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn scan(args: &ScanArgs) -> Result<i32, String> {
    let (config, sources, config_label) = args.sources.resolve()?;

    if let Some(mtm) = &args.mtm {
        return list_offer(mtm, args.os, &sources, &config_label);
    }

    let (probe, machine): (Box<dyn SystemProbe>, String) = match &args.inventory {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            let p = tu_platform::SysrecoProbe::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
            let machine = p.machine_type.clone();
            (Box::new(p), machine)
        }
        None => live_probe(&config)?,
    };
    let target = target_of(probe.as_ref(), &machine)?;
    let loaded = load(&sources, &target, &config_label)?;

    let mut rows: Vec<_> = loaded
        .candidates
        .iter()
        .map(|c| (c, assess(&c.package, probe.as_ref(), &Context::default())))
        .collect();
    rows.sort_by_key(|(c, a)| (status_rank(a.status), severity_rank(a.severity), c.package.id.clone()));

    println!();
    println!("{:<14} {:<12} {:<7} {:<5} {:<22} {:<16} TITLE", "STATUS", "SEVERITY", "REBOOT", "TYPE", "ID", "VERSION");
    for (c, a) in &rows {
        if a.status == Status::NotApplicable && !args.all {
            continue;
        }
        let p = &c.package;
        println!(
            "{:<14} {:<12} {:<7} {:<5} {:<22} {:<16} {}",
            format!("{:?}", a.status),
            severity_name(a.severity),
            p.reboot.0,
            package_type_name(p.package_type.0),
            p.id,
            p.version,
            p.title
        );
    }

    let count = |s| rows.iter().filter(|(_, a)| a.status == s).count();
    let applicable = count(Status::Applicable);
    println!();
    println!(
        "{} packages: {applicable} applicable, {} installed, {} not applicable",
        rows.len(),
        count(Status::Installed),
        count(Status::NotApplicable)
    );

    if let Some(id) = &args.trace {
        match rows.iter().find(|(c, _)| c.package.id.eq_ignore_ascii_case(id)) {
            Some((c, a)) => {
                println!("\nTrace {} ({:?}):", c.package.id, a.status);
                for line in &a.trace {
                    println!("  {line}");
                }
            }
            None => eprintln!("warning: package {id} not found in the repositories"),
        }
    }

    Ok(if applicable > 0 { TI_SCAN_FOUND } else { TI_SCAN_NONE })
}

fn show_history(args: &HistoryArgs) -> Result<i32, String> {
    let (config, _) = Config::load(args.config.as_deref())?;
    let path = config.data_dir().join(HISTORY_FILE);
    let (records, bad) = tu_install::history::read(&path)?;
    println!("History: {}", path.display());
    println!("{:<20} {:<10} {:<6} {:<22} {:<16} TITLE", "TIME (UTC)", "RESULT", "EXIT", "ID", "VERSION");
    for r in &records {
        println!(
            "{:<20} {:<10} {:<6} {:<22} {:<16} {}{}",
            r.time_utc,
            r.result,
            r.exit_code.map_or("-".into(), |c| c.to_string()),
            r.package_id,
            r.version,
            r.title,
            r.detail.as_deref().map(|d| format!("  [{d}]")).unwrap_or_default()
        );
    }
    if bad > 0 {
        eprintln!("warning: {bad} unreadable line(s)");
    }
    Ok(0)
}

#[cfg(windows)]
fn export_inventory(args: &InventoryArgs) -> Result<i32, String> {
    let probe = tu_platform::WindowsProbe::collect()?;
    let xml = tu_platform::export_inventory(&probe.machine_type, &probe);
    std::fs::write(&args.export, xml).map_err(|e| format!("{}: {e}", args.export.display()))?;
    println!(
        "Inventory of {} ({} devices, {} firmware entries) written to {}",
        probe.machine_type,
        probe.devices().len(),
        probe.firmware().len(),
        args.export.display()
    );
    Ok(0)
}

#[cfg(not(windows))]
fn export_inventory(_args: &InventoryArgs) -> Result<i32, String> {
    Err("inventory export requires Windows".into())
}

/// Prints the machine header and returns the repository target for it.
pub(crate) fn target_of(probe: &dyn SystemProbe, machine: &str) -> Result<Target, String> {
    if machine.len() < 4 || !machine.is_ascii() {
        return Err(format!("cannot determine the machine type (got {machine:?})"));
    }
    println!("Machine:    {machine}  BIOS {}  EC {}", probe.bios_version(), probe.ec_version().unwrap_or("-"));
    println!("OS:         {} build {}", probe.os().family, probe.os().build);
    Ok(Target { mtm4: machine[..4].to_ascii_uppercase(), os: TargetOs::from_build(probe.os().build) })
}

/// Loads candidates from all sources, reporting warnings and problems on stderr.
pub(crate) fn load(sources: &[tu_repo::Source], target: &Target, config_label: &str) -> Result<tu_repo::Loaded, String> {
    println!("Config:     {config_label}");
    for s in sources {
        println!("Repository: {}", s.describe());
    }
    let loaded = load_all(sources, target, &UreqHttp::new());
    for w in &loaded.warnings {
        eprintln!("warning: {w}");
    }
    for p in &loaded.problems {
        eprintln!("problem: {}: {}", p.location, p.message);
    }
    if loaded.candidates.is_empty() && !loaded.problems.is_empty() {
        return Err("no repository could be used".into());
    }
    Ok(loaded)
}

/// `scan <MTM>`: what the repositories offer for a machine type, no assessment.
fn list_offer(mtm: &str, os: OsArg, sources: &[tu_repo::Source], config_label: &str) -> Result<i32, String> {
    let mtm4: String = mtm.trim().chars().take(4).collect::<String>().to_ascii_uppercase();
    if mtm4.len() != 4 || !mtm4.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(format!("invalid machine type {mtm:?} (expected e.g. 21C9 or 21C9S00000)"));
    }
    let os = TargetOs::from(os);
    println!("Machine type: {mtm4}  OS: {os:?}");
    let loaded = load(sources, &Target { mtm4, os }, config_label)?;

    let mut pkgs: Vec<_> = loaded.candidates.iter().map(|c| &c.package).collect();
    pkgs.sort_by_key(|p| (severity_rank(p.severity), p.package_type.0, p.id.clone()));
    println!();
    println!("{:<12} {:<7} {:<5} {:<22} {:<16} {:<11} TITLE", "SEVERITY", "REBOOT", "TYPE", "ID", "VERSION", "RELEASED");
    for p in &pkgs {
        println!(
            "{:<12} {:<7} {:<5} {:<22} {:<16} {:<11} {}",
            severity_name(p.severity),
            p.reboot.0,
            package_type_name(p.package_type.0),
            p.id,
            p.version,
            p.release_date.as_deref().unwrap_or("-"),
            p.title
        );
    }
    println!();
    println!("{} packages offered", pkgs.len());
    Ok(if pkgs.is_empty() { TI_SCAN_NONE } else { TI_SCAN_FOUND })
}

#[cfg(windows)]
pub(crate) fn live_probe(config: &Config) -> Result<(Box<dyn SystemProbe>, String), String> {
    let mut p = tu_platform::WindowsProbe::collect()?;
    let (records, bad) = tu_install::history::read(&config.data_dir().join(HISTORY_FILE))?;
    if bad > 0 {
        eprintln!("warning: {bad} unreadable line(s) in the install history");
    }
    p.set_installed_packages(tu_install::history::installed_versions(&records));
    let machine = p.machine_type.clone();
    Ok((Box::new(p), machine))
}

#[cfg(not(windows))]
pub(crate) fn live_probe(_config: &Config) -> Result<(Box<dyn SystemProbe>, String), String> {
    Err("scanning the live system requires Windows; use --inventory".into())
}

fn status_rank(s: Status) -> u8 {
    match s {
        Status::Applicable => 0,
        Status::Installed => 1,
        Status::NotApplicable => 2,
    }
}

fn severity_rank(s: Severity) -> u8 {
    match s {
        Severity::Critical => 0,
        Severity::Recommended => 1,
        Severity::Optional => 2,
        Severity::Other(_) => 3,
    }
}

pub(crate) fn severity_name(s: Severity) -> String {
    match s {
        Severity::Critical => "Critical".into(),
        Severity::Recommended => "Recommended".into(),
        Severity::Optional => "Optional".into(),
        Severity::Other(n) => format!("({n})"),
    }
}

fn package_type_name(t: u8) -> &'static str {
    match t {
        1 => "App",
        2 => "Drv",
        3 => "BIOS",
        4 => "FW",
        _ => "-",
    }
}
