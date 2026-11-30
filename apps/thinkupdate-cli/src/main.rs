//! ThinkUpdate command-line interface.

mod config;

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
}

#[derive(clap::Args)]
struct ScanArgs {
    /// Configuration file (default: thinkupdate.toml next to the executable).
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
    /// Repository to search instead of the configured ones: a folder or `lenovo`. Repeatable.
    #[arg(long = "repository", value_name = "FOLDER|lenovo")]
    repositories: Vec<String>,
    /// Assess the machine described by a Lenovo inventory file (egather sysreco.xml) instead of this one.
    #[arg(long, value_name = "SYSRECO_XML")]
    inventory: Option<PathBuf>,
    /// Also list packages that do not apply to this machine.
    #[arg(long)]
    all: bool,
    /// Print the rule evaluation trace of one package.
    #[arg(long, value_name = "PACKAGE_ID")]
    trace: Option<String>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Scan(args) => scan(&args),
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
    let (config, config_path) = Config::load(args.config.as_deref())?;
    let sources = if args.repositories.is_empty() {
        config.sources()
    } else {
        args.repositories.iter().map(|r| Repository::from_arg(r).to_source()).collect()
    };

    let (probe, machine): (Box<dyn SystemProbe>, String) = match &args.inventory {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            let p = tu_platform::SysrecoProbe::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
            let machine = p.machine_type.clone();
            (Box::new(p), machine)
        }
        None => live_probe()?,
    };
    if machine.len() < 4 {
        return Err(format!("cannot determine the machine type (got {machine:?})"));
    }
    let target = Target { mtm4: machine[..4].to_ascii_uppercase(), os: TargetOs::from_build(probe.os().build) };

    println!("Machine:    {machine}  BIOS {}  EC {}", probe.bios_version(), probe.ec_version().unwrap_or("-"));
    println!("OS:         {} build {}", probe.os().family, probe.os().build);
    println!("Config:     {}", config_path.map_or("(defaults)".into(), |p| p.display().to_string()));
    for s in &sources {
        println!("Repository: {}", s.describe());
    }

    let loaded = load_all(&sources, &target, &UreqHttp::new());
    for w in &loaded.warnings {
        eprintln!("warning: {w}");
    }
    for p in &loaded.problems {
        eprintln!("problem: {}: {}", p.location, p.message);
    }
    if loaded.candidates.is_empty() && !loaded.problems.is_empty() {
        return Err("no repository could be used".into());
    }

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

#[cfg(windows)]
fn live_probe() -> Result<(Box<dyn SystemProbe>, String), String> {
    let p = tu_platform::WindowsProbe::collect()?;
    let machine = p.machine_type.clone();
    Ok((Box::new(p), machine))
}

#[cfg(not(windows))]
fn live_probe() -> Result<(Box<dyn SystemProbe>, String), String> {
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

fn severity_name(s: Severity) -> String {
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
