//! `thinkupdate install`: Thin Installer `-action INSTALL` equivalent.

use crate::{SourceArgs, load, print_machine};
use tu_app::install::{self as app, Filter, REBOOT_DELAY_SECONDS};
use tu_app::severity_name;
use tu_catalog::Severity;
use tu_repo::UreqHttp;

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

impl From<Search> for app::Search {
    fn from(s: Search) -> Self {
        match s {
            Search::C => app::Search::C,
            Search::R => app::Search::R,
            Search::A => app::Search::A,
        }
    }
}

impl Search {
    pub(crate) fn accepts(self, s: Severity) -> bool {
        app::Search::from(self).accepts(s)
    }
}

pub fn run(args: &InstallArgs) -> Result<i32, String> {
    let filter = Filter {
        search: args.search.into(),
        package_types: args.package_types.clone(),
        include_reboot: args.include_reboot.clone(),
        packages: args.packages.clone(),
    };
    filter.validate()?;
    if !args.dry_run && !tu_app::elevated() {
        return Err("install requires an elevated (administrator) prompt".into());
    }
    let (config, sources, label) = args.sources.resolve()?;
    let (probe, machine) = crate::live_probe(&config)?;
    let target = print_machine(probe.as_ref(), &machine)?;
    let loaded = load(&sources, &target, &label)?;

    let plan = app::select(&loaded.candidates, probe.as_ref(), &filter);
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

    let plan: Vec<_> = plan.into_iter().map(|(c, _)| c).collect();
    let summary =
        app::run(&plan, probe.as_ref(), &machine, &config, args.keep_files, &UreqHttp::new(), &mut |l| println!("{l}"))?;
    if summary.reboot_needed && !args.noreboot {
        app::schedule_restart()?;
        println!("Restarting in {} minutes (cancel with: shutdown /a).", REBOOT_DELAY_SECONDS / 60);
    }
    if let Some(path) = &summary.log_path {
        println!("Log: {}", path.display());
    }
    Ok(summary.exit_code())
}
