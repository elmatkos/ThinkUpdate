//! Lenovo BIOS settings over the WMI BIOS interface (`root\WMI`, classes
//! `Lenovo_BiosSetting`, `Lenovo_SetBiosSetting`, `Lenovo_SaveBiosSettings`, ...).
//!
//! Changes are applied as one transaction: every value is checked against the
//! allowed selections first, then set, the supervisor password (if any) is
//! supplied through `Lenovo_WmiOpcodeInterface`, and the changes are saved.
//! Any failure discards the pending changes.

#[cfg(windows)]
mod wmi_backend;

#[cfg(windows)]
pub use wmi_backend::WmiBackend;

use zeroize::Zeroizing;

/// Low-level access to the Lenovo WMI classes (one string in, one string out).
pub trait Backend {
    /// `CurrentSetting` values of all `Lenovo_BiosSetting` instances.
    fn current_settings(&self) -> Result<Vec<String>, String>;
    /// Calls `class.method(input) -> output` on the class's single instance.
    fn call(&self, class: &str, method: &str, input_name: &str, output_name: &str, input: &str) -> Result<String, String>;
    /// `Lenovo_BiosPasswordSettings.PasswordState`.
    fn password_state(&self) -> Result<u32, String>;
    /// Names of all `Lenovo_*` classes in `root\WMI`.
    fn classes(&self) -> Result<Vec<String>, String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    pub name: String,
    pub value: String,
}

/// A setting as read from the BIOS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentSetting {
    pub name: String,
    pub value: String,
    /// `[Status:ShowOnly]`: visible but not changeable.
    pub read_only: bool,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("WMI: {0}")]
    Wmi(String),
    #[error("setting {0} does not exist on this machine")]
    UnknownSetting(String),
    #[error("{name}: {value:?} is not allowed (choices: {choices})")]
    InvalidValue { name: String, value: String, choices: String },
    #[error("{step} returned {result:?}")]
    Rejected { step: String, result: String },
    #[error("setting {0} is read-only on this machine")]
    ReadOnly(String),
    #[error("a supervisor password is set; supply it to change settings")]
    PasswordRequired,
    #[error("this machine has no Lenovo WMI BIOS interface")]
    NotSupported,
}

/// `PasswordState` bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordState(pub u32);

impl PasswordState {
    pub fn power_on(self) -> bool {
        self.0 & 1 != 0
    }
    pub fn supervisor(self) -> bool {
        self.0 & 2 != 0
    }
    pub fn system_management(self) -> bool {
        self.0 & 64 != 0
    }
    pub fn certificate(self) -> bool {
        self.0 & 128 != 0
    }
    pub fn describe(self) -> String {
        let mut parts = Vec::new();
        for (bit, name) in [(1, "power-on"), (2, "supervisor"), (4, "HDD1"), (8, "HDD2"), (64, "system-management"), (128, "BIOS certificate")] {
            if self.0 & bit != 0 {
                parts.push(name);
            }
        }
        if parts.is_empty() { "none".into() } else { parts.join(", ") }
    }
}

pub struct Bios<B: Backend> {
    backend: B,
    /// `Lenovo_*` class names, read once.
    classes: std::cell::OnceCell<Vec<String>>,
}

impl<B: Backend> Bios<B> {
    pub fn new(backend: B) -> Self {
        Self { backend, classes: std::cell::OnceCell::new() }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// All settings, sorted by name. Model-specific suffixes are removed from
    /// the value: `;[Optional:...]` (ThinkPad option lists) and `[Status:...]`
    /// (desktops; `ShowOnly` marks the setting read-only). Values themselves may
    /// contain brackets, e.g. `[01/01/2019]`.
    pub fn settings(&self) -> Result<Vec<CurrentSetting>, Error> {
        let raw = self.backend.current_settings().map_err(Error::Wmi)?;
        if raw.is_empty() {
            return Err(Error::NotSupported);
        }
        let mut out: Vec<CurrentSetting> = raw.iter().filter_map(|line| parse_current(line)).collect();
        out.sort_by_key(|s| s.name.to_ascii_lowercase());
        Ok(out)
    }

    /// Allowed values of a setting (empty when the BIOS does not list them;
    /// ThinkCentre/ThinkStation have no `Lenovo_GetBiosSelections` class).
    pub fn selections(&self, name: &str) -> Result<Vec<String>, Error> {
        let has_class = self.classes.get_or_init(|| self.backend.classes().unwrap_or_default()).iter().any(|c| c == "Lenovo_GetBiosSelections");
        if !has_class {
            return Ok(Vec::new());
        }
        let out = self
            .backend
            .call("Lenovo_GetBiosSelections", "GetBiosSelections", "Item", "Selections", name)
            .map_err(Error::Wmi)?;
        Ok(out.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect())
    }

    pub fn password_state(&self) -> Result<PasswordState, Error> {
        self.backend.password_state().map(PasswordState).map_err(Error::Wmi)
    }

    /// True when the BIOS supports certificate-based authentication.
    pub fn supports_certificates(&self) -> Result<bool, Error> {
        let classes = match self.classes.get() {
            Some(c) => c,
            None => {
                let c = self.backend.classes().map_err(Error::Wmi)?;
                self.classes.get_or_init(|| c)
            }
        };
        Ok(classes.iter().any(|c| c == "Lenovo_SetBiosCertificate"))
    }

    /// Validates and applies `changes`, then saves. Settings that already have
    /// the requested value are skipped. Returns the settings actually changed.
    pub fn apply(&self, changes: &[Setting], password: Option<&Zeroizing<String>>) -> Result<Vec<Setting>, Error> {
        let current = self.settings()?;
        let mut pending = Vec::new();
        for c in changes {
            let Some(cur) = current.iter().find(|s| s.name.eq_ignore_ascii_case(&c.name)) else {
                return Err(Error::UnknownSetting(c.name.clone()));
            };
            if cur.read_only && cur.value != c.value {
                return Err(Error::ReadOnly(cur.name.clone()));
            }
            let choices = self.selections(&cur.name)?;
            if !value_allowed(&cur.value, &c.value, &choices) {
                return Err(Error::InvalidValue { name: cur.name.clone(), value: c.value.clone(), choices: choices.join(", ") });
            }
            if cur.value != c.value {
                pending.push(Setting { name: cur.name.clone(), value: c.value.clone() });
            }
        }
        if pending.is_empty() {
            return Ok(pending);
        }
        if self.password_state()?.supervisor() && password.is_none() {
            return Err(Error::PasswordRequired);
        }

        let result = self.set_and_save(&pending, password);
        if result.is_err() {
            // Leave no half-applied changes behind.
            let _ = self.backend.call("Lenovo_DiscardBiosSettings", "DiscardBiosSettings", "parameter", "return", "");
        }
        result.map(|()| pending)
    }

    fn set_and_save(&self, pending: &[Setting], password: Option<&Zeroizing<String>>) -> Result<(), Error> {
        for s in pending {
            let r = self
                .backend
                .call("Lenovo_SetBiosSetting", "SetBiosSetting", "parameter", "return", &format!("{},{}", s.name, s.value))
                .map_err(Error::Wmi)?;
            check(&format!("SetBiosSetting {}", s.name), &r)?;
        }
        if let Some(pw) = password {
            let opcode = Zeroizing::new(format!("WmiOpcodePasswordAdmin:{};", pw.as_str()));
            let r = self
                .backend
                .call("Lenovo_WmiOpcodeInterface", "WmiOpcodeInterface", "Parameter", "Return", &opcode)
                .map_err(Error::Wmi)?;
            check("WmiOpcodeInterface (password)", &r)?;
        }
        let r = self.backend.call("Lenovo_SaveBiosSettings", "SaveBiosSettings", "parameter", "return", "").map_err(Error::Wmi)?;
        check("SaveBiosSettings", &r)
    }
}

/// A value is allowed when the BIOS lists no choices, when it is one of them, or,
/// for list settings such as `BootOrder` (`USBCD:NVMe0:PXEBOOT`), when every
/// element is a choice and none repeats.
fn value_allowed(current: &str, new: &str, choices: &[String]) -> bool {
    if choices.is_empty() || choices.iter().any(|c| c == new) {
        return true;
    }
    if !current.contains(':') {
        return false;
    }
    let items: Vec<&str> = new.split(':').collect();
    let unique = items.iter().collect::<std::collections::HashSet<_>>().len() == items.len();
    unique && items.iter().all(|i| choices.iter().any(|c| c == i))
}

fn parse_current(line: &str) -> Option<CurrentSetting> {
    let (name, rest) = line.split_once(',')?;
    let mut value = rest.split(';').next().unwrap_or("");
    let mut read_only = false;
    if let Some(pos) = value.find("[Status:") {
        read_only = value[pos..].contains("ShowOnly");
        value = &value[..pos];
    }
    Some(CurrentSetting { name: name.trim().to_string(), value: value.trim().to_string(), read_only })
}

fn check(step: &str, result: &str) -> Result<(), Error> {
    if result.trim().eq_ignore_ascii_case("Success") {
        Ok(())
    } else {
        Err(Error::Rejected { step: step.to_string(), result: result.trim().to_string() })
    }
}

/// Settings file in Think BIOS Config Tool format: one `Name,Value` per line.
/// Encrypted TBCT files (password header) are rejected rather than misread.
pub fn parse_ini(text: &str) -> Result<Vec<Setting>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once(',') else {
            return Err(format!("line {}: expected Name,Value", n + 1));
        };
        if value.contains(',') {
            return Err(format!("line {}: encrypted or unsupported TBCT entry", n + 1));
        }
        out.push(Setting { name: name.trim().to_string(), value: value.trim().to_string() });
    }
    Ok(out)
}

/// Writes changeable settings (read-only ones cannot be imported anyway).
pub fn write_ini(settings: &[CurrentSetting]) -> String {
    settings.iter().filter(|s| !s.read_only).map(|s| format!("{},{}\r\n", s.name, s.value)).collect()
}

#[cfg(test)]
mod tests;
