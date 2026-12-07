//! Application layer shared by the CLI and the GUI: configuration, live system
//! probe, update selection and the install run (log, history, BitLocker).

pub mod bios;
pub mod config;
pub mod install;
pub mod oplog;

pub use config::Config;

use tu_catalog::Severity;
use tu_detect::{Status, SystemProbe};
use tu_repo::{Target, TargetOs};

/// Install history file name inside the data folder.
pub const HISTORY_FILE: &str = "history.jsonl";

/// This machine, probed.
pub struct LiveProbe {
    pub probe: Box<dyn SystemProbe + Send>,
    /// Machine type (MTM), e.g. `21V8CTO1WW`.
    pub machine: String,
    pub warnings: Vec<String>,
}

/// Probe of this machine with the packages ThinkUpdate installed (from the
/// history) for `_Coreq`-style rules.
#[cfg(windows)]
pub fn live_probe(config: &Config) -> Result<LiveProbe, String> {
    let mut p = tu_platform::WindowsProbe::collect()?;
    let (records, bad) = tu_install::history::read(&config.data_dir().join(HISTORY_FILE))?;
    let warnings = if bad > 0 { vec![format!("{bad} unreadable line(s) in the install history")] } else { vec![] };
    p.set_installed_packages(tu_install::history::installed_versions(&records));
    let machine = p.machine_type.clone();
    Ok(LiveProbe { probe: Box::new(p), machine, warnings })
}

#[cfg(not(windows))]
pub fn live_probe(_config: &Config) -> Result<LiveProbe, String> {
    Err("scanning the live system requires Windows; use an inventory file".into())
}

/// Repository target (MTM4 + OS) of a probed machine.
pub fn target_of(probe: &dyn SystemProbe, machine: &str) -> Result<Target, String> {
    if machine.len() < 4 || !machine.is_ascii() {
        return Err(format!("cannot determine the machine type (got {machine:?})"));
    }
    Ok(Target { mtm4: machine[..4].to_ascii_uppercase(), os: TargetOs::from_build(probe.os().build) })
}

/// First four characters of a machine type, validated (`21C9S00000` -> `21C9`).
pub fn parse_mtm4(mtm: &str) -> Result<String, String> {
    let m4: String = mtm.trim().chars().take(4).collect::<String>().to_ascii_uppercase();
    if m4.len() != 4 || !m4.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(format!("invalid machine type {mtm:?} (expected e.g. 21C9 or 21C9S00000)"));
    }
    Ok(m4)
}

pub fn status_rank(s: Status) -> u8 {
    match s {
        Status::Applicable => 0,
        Status::Installed => 1,
        Status::NotApplicable => 2,
    }
}

pub fn severity_rank(s: Severity) -> u8 {
    match s {
        Severity::Critical => 0,
        Severity::Recommended => 1,
        Severity::Optional => 2,
        Severity::Other(_) => 3,
    }
}

pub fn severity_name(s: Severity) -> String {
    match s {
        Severity::Critical => "Critical".into(),
        Severity::Recommended => "Recommended".into(),
        Severity::Optional => "Optional".into(),
        Severity::Other(n) => format!("({n})"),
    }
}

pub fn package_type_name(t: u8) -> &'static str {
    match t {
        1 => "App",
        2 => "Drv",
        3 => "BIOS",
        4 => "FW",
        _ => "-",
    }
}

#[cfg(windows)]
pub fn elevated() -> bool {
    tu_platform::is_elevated()
}

#[cfg(not(windows))]
pub fn elevated() -> bool {
    false
}
