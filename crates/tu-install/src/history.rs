//! Install history: one JSON object per line (`history.jsonl`), appended after
//! every install attempt. Read back for reporting and for `_Coreq` rules.

use crate::Outcome;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use tu_repo::{Candidate, Origin};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// `YYYY-MM-DDTHH:MM:SSZ`
    pub time_utc: String,
    pub package_id: String,
    /// Descriptor `name` attribute (what `_Coreq` refers to).
    pub name: String,
    pub version: String,
    pub title: String,
    /// `Installed`, `Cancelled`, `Failed`, `Skipped`.
    pub result: String,
    pub exit_code: Option<i64>,
    pub detail: Option<String>,
    pub source: String,
}

impl Record {
    pub fn new(candidate: &Candidate, outcome: &Outcome) -> Self {
        let p = &candidate.package;
        let (result, exit_code, detail) = match outcome {
            Outcome::Installed { exit_code } => ("Installed", Some(*exit_code), None),
            Outcome::Cancelled { exit_code } => ("Cancelled", Some(*exit_code), None),
            Outcome::Failed { stage, message } => ("Failed", None, Some(format!("{stage:?}: {message}"))),
            Outcome::Skipped { reason } => ("Skipped", None, Some(reason.clone())),
        };
        let source = match &candidate.origin {
            Origin::Remote { base_url } => base_url.clone(),
            Origin::Folder { dir } => dir.display().to_string(),
        };
        Self {
            time_utc: utc_now(),
            package_id: p.id.clone(),
            name: p.name.clone(),
            version: p.version.clone(),
            title: p.title.clone(),
            result: result.into(),
            exit_code,
            detail,
            source,
        }
    }
}

pub fn append(path: &Path, record: &Record) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let line = serde_json::to_string(record).map_err(|e| e.to_string())?;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    writeln!(file, "{line}").map_err(|e| format!("{}: {e}", path.display()))
}

/// Reads all records; a missing file is an empty history. Malformed lines are
/// counted, not fatal (a crash mid-write must not lock the history).
pub fn read(path: &Path) -> Result<(Vec<Record>, usize), String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), 0)),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let mut bad = 0;
    let records = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).map_err(|_| bad += 1).ok())
        .collect();
    Ok((records, bad))
}

/// Latest successfully installed version per descriptor name (upper-cased key).
pub fn installed_versions(records: &[Record]) -> HashMap<String, String> {
    records
        .iter()
        .filter(|r| r.result == "Installed")
        .map(|r| (r.name.to_ascii_uppercase(), r.version.clone()))
        .collect()
}

/// Current UTC time as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn utc_now() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    format_utc(secs)
}

pub fn format_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Days since 1970-01-01 -> (year, month, day), proleptic Gregorian.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(name: &str, version: &str, result: &str) -> Record {
        Record {
            time_utc: utc_now(),
            package_id: name.to_lowercase(),
            name: name.into(),
            version: version.into(),
            title: "t".into(),
            result: result.into(),
            exit_code: Some(0),
            detail: None,
            source: "s".into(),
        }
    }

    #[test]
    fn utc_formatting() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(1_798_675_200), "2026-12-31T00:00:00Z");
        assert_eq!(format_utc(951_782_400 + 3661), "2000-02-29T01:01:01Z");
    }

    #[test]
    fn append_read_and_latest_installed_version() {
        let path = std::env::temp_dir().join(format!("tu-history-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        assert_eq!(read(&path).unwrap(), (Vec::new(), 0));
        append(&path, &rec("PMD_WIN10X64", "1.0", "Installed")).unwrap();
        append(&path, &rec("PMD_WIN10X64", "2.0", "Installed")).unwrap();
        append(&path, &rec("PMD_WIN10X64", "3.0", "Failed")).unwrap();
        std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(b"{broken\n").unwrap();
        let (records, bad) = read(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!((records.len(), bad), (3, 1));
        assert_eq!(installed_versions(&records).get("PMD_WIN10X64").map(String::as_str), Some("2.0"));
    }
}
