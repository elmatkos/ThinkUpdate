//! Applicability engine: evaluates descriptor rule trees against a [`SystemProbe`].
//!
//! Semantics are derived from the descriptor corpus (docs/phase0-findings.md);
//! assumptions are marked `ASSUMPTION` and validated against Lenovo Thin Installer.
//! Anything that cannot be determined evaluates to `false` (fail closed).

mod probe;
pub mod version;

pub use probe::{Device, Firmware, OsInfo, SystemProbe};

use tu_catalog::{Condition, Package, Rule, Severity, VersionSpec};

/// Result of assessing one package on this system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// `DetectInstall` and `Dependencies` false: the package does not target this system.
    NotApplicable,
    /// `DetectInstall` false, `Dependencies` true: an update is needed.
    Applicable,
    /// `DetectInstall` true (evaluated first, as Thin Installer does).
    Installed,
}

#[derive(Debug, Clone)]
pub struct Assessment {
    pub status: Status,
    /// Severity after `SeverityOverride`.
    pub severity: Severity,
    /// Evaluation trace in the style of Lenovo's applicability trace.
    pub trace: Vec<String>,
}

/// Per-package evaluation context.
#[derive(Debug, Clone, Default)]
pub struct Context<'a> {
    /// Value of `%PACKAGEPATH%` (folder with the package's extracted files).
    pub package_path: Option<&'a str>,
}

pub fn assess(pkg: &Package, probe: &dyn SystemProbe, ctx: &Context) -> Assessment {
    let mut eval = Evaluator { probe, ctx, trace: Vec::new() };

    // Same order as Lenovo Thin Installer (verified on X1C14): an installed
    // package is reported as Installed even if Dependencies no longer match.
    eval.trace.push("DetectInstall".into());
    let installed = pkg.detect_install.as_ref().is_some_and(|r| eval.rule(r, 1));
    let status = if installed {
        Status::Installed
    } else {
        eval.trace.push("Dependencies".into());
        let targets = pkg.dependencies.as_ref().is_some_and(|r| eval.rule(r, 1));
        if targets { Status::Applicable } else { Status::NotApplicable }
    };

    let mut severity = pkg.severity;
    if let Some((override_severity, rule)) = &pkg.severity_override {
        eval.trace.push("SeverityOverride".into());
        if eval.rule(rule, 1) {
            severity = *override_severity;
        }
    }
    Assessment { status, severity, trace: eval.trace }
}

/// Evaluates a single rule tree (exposed for diagnostics and tests).
pub fn evaluate(rule: &Rule, probe: &dyn SystemProbe, ctx: &Context) -> bool {
    Evaluator { probe, ctx, trace: Vec::new() }.rule(rule, 0)
}

struct Evaluator<'p, 'c> {
    probe: &'p dyn SystemProbe,
    ctx: &'c Context<'c>,
    trace: Vec<String>,
}

impl Evaluator<'_, '_> {
    fn rule(&mut self, rule: &Rule, depth: usize) -> bool {
        let line = self.trace.len();
        self.trace.push(String::new());
        let (label, value) = match rule {
            // Children are evaluated eagerly so the trace is complete.
            Rule::And(kids) => ("And".to_string(), kids.iter().map(|k| self.rule(k, depth + 1)).fold(true, |a, b| a & b)),
            Rule::Or(kids) => ("Or".to_string(), kids.iter().map(|k| self.rule(k, depth + 1)).fold(false, |a, b| a | b)),
            Rule::Not(inner) => ("Not".to_string(), !self.rule(inner, depth + 1)),
            Rule::Condition(c) => self.condition(c),
        };
        let title = if value { "True" } else { "False" };
        self.trace[line] = format!("{}-{label}({title})", "  ".repeat(depth));
        value
    }

    fn condition(&self, c: &Condition) -> (String, bool) {
        let p = self.probe;
        match c {
            Condition::PnpId(id) => (format!("_PnPID {id}"), p.devices().iter().any(|d| device_matches(d, id))),
            Condition::Driver { hardware_ids, version, date } => {
                // ASSUMPTION: Date is informational; Version decides (always present in the corpus).
                let ok = p
                    .devices()
                    .iter()
                    .filter(|d| hardware_ids.iter().any(|id| device_matches(d, id)))
                    .any(|d| match version {
                        Some(spec) => d.driver_version.as_deref().is_some_and(|v| version::satisfies(spec, v)),
                        None => date.is_none() || d.driver_date.is_some(),
                    });
                let found: Vec<&str> = p
                    .devices()
                    .iter()
                    .filter(|d| hardware_ids.iter().any(|id| device_matches(d, id)))
                    .map(|d| d.driver_version.as_deref().unwrap_or("no driver"))
                    .collect();
                (format!("_Driver found {found:?}, needs {} for {hardware_ids:?}", wanted(version)), ok)
            }
            Condition::Os(values) => (format!("_OS {values:?}"), values.iter().any(|v| os_matches(p.os(), v))),
            Condition::Bios(levels) => {
                let bios = p.bios_version();
                (format!("_Bios {levels:?} vs {bios}"), levels.iter().any(|l| bios_matches(bios, l)))
            }
            Condition::WindowsBuildVersion(spec) => {
                let build = p.os().build.to_string();
                (format!("_WindowsBuildVersion found {build}, needs {spec}"), version::satisfies(spec, &build))
            }
            Condition::CpuAddressWidth(w) => (format!("_CPUAddressWidth {w}"), p.os().address_width == *w),
            Condition::ExternalDetection { command, success_codes } => {
                let ok = match self.expand(command) {
                    Some(cmd) => p.run_external(&cmd).is_some_and(|rc| success_codes.contains(&rc)),
                    None => false,
                };
                (format!("_ExternalDetection {command} rc={success_codes:?}"), ok)
            }
            Condition::Firmware { hardware_ids, version } => {
                let ok = p
                    .firmware()
                    .iter()
                    .filter(|f| hardware_ids.iter().any(|id| id.eq_ignore_ascii_case(&f.hardware_id)))
                    .any(|f| version.as_ref().is_none_or(|spec| version::satisfies(spec, &f.version.to_string())));
                let found: Vec<String> = p
                    .firmware()
                    .iter()
                    .filter(|f| hardware_ids.iter().any(|id| id.eq_ignore_ascii_case(&f.hardware_id)))
                    .map(|f| f.version.to_string())
                    .collect();
                (format!("_Firmware found {found:?}, needs {} for {hardware_ids:?}", wanted(version)), ok)
            }
            Condition::RegistryKeyValue { key, value_name, version, value, .. } => {
                let installed = p.registry_value(key, value_name);
                let ok = match (installed.as_deref(), version, value) {
                    (None, _, _) => false,
                    (Some(v), Some(spec), _) => version::satisfies(spec, v),
                    (Some(v), None, Some(expected)) => v.eq_ignore_ascii_case(expected),
                    (Some(_), None, None) => true,
                };
                let needs = match (version, value) {
                    (Some(spec), _) => spec.to_string(),
                    (None, Some(v)) => format!("= {v}"),
                    (None, None) => "any".into(),
                };
                let found = installed.as_deref().unwrap_or("nothing");
                (format!("_RegistryKeyValue found {found:?}, needs {needs} at {key}\\{value_name}"), ok)
            }
            Condition::RegistryKey(key) => (format!("_RegistryKey {key}"), p.registry_key_exists(key)),
            Condition::FileExists(path) => {
                (format!("_FileExists {path}"), self.expand(path).is_some_and(|f| p.file_exists(&f)))
            }
            Condition::FileVersion { file, version } => {
                let found = self.expand(file).and_then(|f| p.file_version(&f));
                let ok = found.as_ref().is_some_and(|v| version::satisfies(version, v));
                (format!("_FileVersion found {}, needs {version} for {file}", found.as_deref().unwrap_or("nothing")), ok)
            }
            Condition::EmbeddedControllerVersion(spec) => (
                format!("_EmbeddedControllerVersion found {}, needs {spec}", p.ec_version().unwrap_or("nothing")),
                p.ec_version().is_some_and(|v| version::satisfies(spec, v)),
            ),
            Condition::Coreq { name, version } => {
                let found = p.installed_package_version(name);
                let ok = found.as_ref().is_some_and(|v| version.as_ref().is_none_or(|spec| version::satisfies(spec, v)));
                (format!("_Coreq found {}, needs {} {name}", found.as_deref().unwrap_or("nothing"), wanted(version)), ok)
            }
            Condition::Unknown(name) => (format!("unknown rule {name}"), false),
        }
    }

    /// Expands `%VAR%` placeholders; `None` if a variable is unknown.
    fn expand(&self, text: &str) -> Option<String> {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(start) = rest.find('%') {
            out.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            let end = after.find('%')?;
            let name = &after[..end];
            let value = if name.eq_ignore_ascii_case("PACKAGEPATH") {
                self.ctx.package_path.map(str::to_string)
            } else {
                self.probe.variable(name)
            }?;
            out.push_str(&value);
            rest = &after[end + 1..];
        }
        out.push_str(rest);
        Some(out)
    }
}

/// Version requirement of a rule, for the trace.
fn wanted(spec: &Option<VersionSpec>) -> String {
    spec.as_ref().map_or("any version".into(), ToString::to_string)
}

/// PnP ID match: literal (`*LEN0071` is an ACPI ID, not a wildcard), case-insensitive,
/// aligned to ID segments so `VEN_10EC&DEV_0257` matches `HDAUDIO\FUNC_01&VEN_10EC&DEV_0257&...`.
/// ASSUMPTION: segment-aligned substring match; validated against Thin Installer.
fn device_matches(device: &Device, pattern: &str) -> bool {
    let pattern = pattern.trim().to_ascii_uppercase();
    if pattern.is_empty() {
        return false;
    }
    device.ids.iter().any(|id| {
        let id = id.to_ascii_uppercase();
        id.match_indices(&pattern).any(|(pos, _)| {
            let before = id[..pos].chars().last();
            let after = id[pos + pattern.len()..].chars().next();
            matches!(before, None | Some('\\' | '&')) && matches!(after, None | Some('\\' | '&'))
        })
    })
}

/// `_OS` value match: `WIN10`, `WIN10-PRO`, `WIN10-PRO.*` (any build of that OS).
/// ASSUMPTION: edition-specific values also match on family when the edition is
/// unknown; every corpus package lists the plain family alongside editions.
fn os_matches(os: &OsInfo, value: &str) -> bool {
    let value = value.trim().trim_end_matches(".*");
    let (family, edition) = match value.split_once('-') {
        Some((f, e)) => (f, Some(e)),
        None => (value, None),
    };
    if !family.eq_ignore_ascii_case(&os.family) {
        return false;
    }
    match (edition, &os.edition) {
        (None, _) | (Some(_), None) => true,
        (Some(e), Some(mine)) => e.eq_ignore_ascii_case(mine),
    }
}

/// `_Bios/Level`: `*` = any, `N4OET*` = prefix; a value without `*` is treated as a prefix too.
/// ASSUMPTION for the no-wildcard case (2 corpus values, e.g. `R0WET`).
fn bios_matches(bios: &str, level: &str) -> bool {
    let level = level.trim();
    let prefix = level.strip_suffix('*').unwrap_or(level);
    if prefix.contains('*') {
        return false; // wildcard elsewhere than at the end: not used by Lenovo, never matches
    }
    bios.get(..prefix.len()).is_some_and(|b| b.eq_ignore_ascii_case(prefix))
}

#[cfg(test)]
mod tests;
