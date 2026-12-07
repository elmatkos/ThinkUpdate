//! `thinkupdate bios`: BIOS settings (Think BIOS Config Tool equivalent).

use std::path::PathBuf;
use tu_bios::{Bios, Setting};
use zeroize::Zeroizing;

#[derive(clap::Args)]
pub struct BiosArgs {
    #[command(subcommand)]
    command: BiosCommand,
}

#[derive(clap::Subcommand)]
enum BiosCommand {
    /// Password state and BIOS interface capabilities.
    Status,
    /// List all settings with their current values.
    List,
    /// Show one setting and its allowed values.
    Get { name: String },
    /// Change settings: Name=Value ... (applied and saved together).
    Set {
        #[arg(required = true, value_name = "NAME=VALUE")]
        changes: Vec<String>,
        #[command(flatten)]
        password: PasswordArgs,
    },
    /// Save all current settings to a file (Think BIOS Config Tool format).
    Export { file: PathBuf },
    /// Apply settings from a file (Think BIOS Config Tool format, unencrypted).
    Import {
        file: PathBuf,
        #[command(flatten)]
        password: PasswordArgs,
    },
}

#[derive(clap::Args)]
struct PasswordArgs {
    /// Ask for the supervisor password (input is hidden).
    #[arg(long, conflicts_with = "password_file")]
    password_prompt: bool,
    /// Read the supervisor password from the first line of a file.
    #[arg(long, value_name = "FILE")]
    password_file: Option<PathBuf>,
}

impl PasswordArgs {
    fn read(&self) -> Result<Option<Zeroizing<String>>, String> {
        if self.password_prompt {
            let pw = rpassword::prompt_password("Supervisor password: ").map_err(|e| e.to_string())?;
            return Ok(Some(Zeroizing::new(pw)));
        }
        if let Some(path) = &self.password_file {
            let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?);
            let first = text.lines().next().unwrap_or("").trim_end_matches(['\r', '\n']);
            return Ok(Some(Zeroizing::new(first.to_string())));
        }
        Ok(None)
    }
}

pub fn run(args: &BiosArgs) -> Result<i32, String> {
    let bios = open()?;
    match &args.command {
        BiosCommand::Status => {
            let state = bios.password_state().map_err(|e| e.to_string())?;
            println!("Passwords set:        {}", state.describe());
            println!("Certificate support:  {}", yes_no(bios.supports_certificates().map_err(|e| e.to_string())?));
            println!("Settings:             {}", bios.settings().map_err(|e| e.to_string())?.len());
            Ok(0)
        }
        BiosCommand::List => {
            for s in bios.settings().map_err(|e| e.to_string())? {
                println!("{:<40} {}{}", s.name, s.value, if s.read_only { "  (read-only)" } else { "" });
            }
            Ok(0)
        }
        BiosCommand::Get { name } => {
            let settings = bios.settings().map_err(|e| e.to_string())?;
            let s = settings
                .iter()
                .find(|s| s.name.eq_ignore_ascii_case(name))
                .ok_or_else(|| format!("setting {name} does not exist on this machine"))?;
            println!("{} = {}", s.name, s.value);
            let choices = bios.selections(&s.name).map_err(|e| e.to_string())?;
            if !choices.is_empty() {
                println!("allowed: {}", choices.join(", "));
            }
            Ok(0)
        }
        BiosCommand::Set { changes, password } => {
            let parsed = changes
                .iter()
                .map(|c| {
                    c.split_once('=')
                        .map(|(n, v)| Setting { name: n.trim().into(), value: v.trim().into() })
                        .ok_or_else(|| format!("expected NAME=VALUE, got {c:?}"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            apply(&bios, &parsed, password)
        }
        BiosCommand::Export { file } => {
            let settings = bios.settings().map_err(|e| e.to_string())?;
            std::fs::write(file, tu_bios::write_ini(&settings)).map_err(|e| format!("{}: {e}", file.display()))?;
            let read_only = settings.iter().filter(|s| s.read_only).count();
            println!("{} settings written to {} ({read_only} read-only skipped)", settings.len() - read_only, file.display());
            Ok(0)
        }
        BiosCommand::Import { file, password } => {
            let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
            let settings = tu_bios::parse_ini(&text).map_err(|e| format!("{}: {e}", file.display()))?;
            apply(&bios, &settings, password)
        }
    }
}

fn apply<B: tu_bios::Backend>(bios: &Bios<B>, changes: &[Setting], password: &PasswordArgs) -> Result<i32, String> {
    if !tu_app::elevated() {
        return Err("changing BIOS settings requires an elevated (administrator) prompt".into());
    }
    let pw = password.read()?;
    let data_dir = tu_app::Config::load(None)?.0.data_dir();
    let changed = tu_app::bios::apply(bios.backend(), changes, pw.as_ref(), &data_dir)?;
    if changed.is_empty() {
        println!("All settings already have the requested values.");
        return Ok(0);
    }
    for s in &changed {
        println!("set {} = {}", s.name, s.value);
    }
    println!("Saved. The changes take effect after a restart.");
    Ok(3010)
}

#[cfg(windows)]
fn open() -> Result<Bios<tu_bios::WmiBackend>, String> {
    Ok(Bios::new(tu_bios::WmiBackend::connect()?))
}

#[cfg(not(windows))]
fn open() -> Result<Bios<NoBackend>, String> {
    Err("BIOS settings require Windows".into())
}

#[cfg(not(windows))]
struct NoBackend;

#[cfg(not(windows))]
impl tu_bios::Backend for NoBackend {
    fn current_settings(&self) -> Result<Vec<String>, String> {
        unreachable!()
    }
    fn call(&self, _: &str, _: &str, _: &str, _: &str, _: &str) -> Result<String, String> {
        unreachable!()
    }
    fn password_state(&self) -> Result<u32, String> {
        unreachable!()
    }
    fn classes(&self) -> Result<Vec<String>, String> {
        unreachable!()
    }
}

fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}
