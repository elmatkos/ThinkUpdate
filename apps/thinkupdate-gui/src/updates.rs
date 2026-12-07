//! Updates tab: scan this machine, select and install updates.

use crate::{App, Msg, Reporter};
use eframe::egui;
use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;
use tu_app::install::{Filter, Search};
use tu_app::oplog::{self, Category, OpLog};
use tu_detect::{Context, Status, assess};
use tu_repo::{UreqHttp, load_all};

pub struct Row {
    pub id: String,
    pub title: String,
    pub version: String,
    pub severity: String,
    pub reboot: u8,
    pub kind: &'static str,
    pub released: String,
    pub status: Status,
    pub trace: Vec<String>,
}

pub struct ScanData {
    pub header: String,
    pub rows: Vec<Row>,
}

pub struct InstallResult {
    pub installed: usize,
    pub failed: usize,
    pub reboot_needed: bool,
    pub log_path: Option<PathBuf>,
}

#[derive(Default)]
pub struct UpdatesTab {
    data: Option<ScanData>,
    selected: BTreeSet<String>,
    /// Inverted so that applicable updates are shown by default.
    hide_applicable: bool,
    show_installed: bool,
    show_not_applicable: bool,
    detail: Option<String>,
    reboot_pending: bool,
    /// Scan again once the worker is free (after an install).
    rescan: bool,
}

impl UpdatesTab {
    pub fn on_scan(&mut self, r: Result<ScanData, String>) -> String {
        match r {
            Ok(d) => {
                // Preselect applicable updates that need no restart.
                self.selected =
                    d.rows.iter().filter(|r| r.status == Status::Applicable && r.reboot == 0).map(|r| r.id.clone()).collect();
                let n = d.rows.iter().filter(|r| r.status == Status::Applicable).count();
                self.data = Some(d);
                format!("Scan finished: {n} applicable update(s).")
            }
            Err(e) => format!("Scan failed: {e}"),
        }
    }

    pub fn on_install(&mut self, r: Result<InstallResult, String>) -> String {
        match r {
            Ok(r) => {
                self.reboot_pending = r.reboot_needed;
                self.selected.clear();
                self.data = None;
                self.rescan = true;
                let log = r.log_path.map(|p| format!(" Log: {}", p.display())).unwrap_or_default();
                format!(
                    "{} installed, {} failed{}.{log}",
                    r.installed,
                    r.failed,
                    if r.reboot_needed { ", restart required" } else { "" }
                )
            }
            Err(e) => {
                self.selected.clear();
                self.data = None;
                self.rescan = true;
                format!("Install failed: {e}")
            }
        }
    }
}

fn scan(config: Option<PathBuf>, r: &Reporter) -> Result<ScanData, String> {
    let (config, path) = tu_app::Config::load(config.as_deref())?;
    r.line(format!("Config: {}", path.map_or("(defaults)".into(), |p| p.display().to_string())));
    r.line("Reading the system inventory...");
    let live = tu_app::live_probe(&config)?;
    for w in &live.warnings {
        r.line(format!("warning: {w}"));
    }
    let probe = live.probe.as_ref();
    let target = tu_app::target_of(probe, &live.machine)?;
    let header = format!(
        "{}   BIOS {}   EC {}   {} build {}",
        live.machine,
        probe.bios_version(),
        probe.ec_version().unwrap_or("-"),
        probe.os().family,
        probe.os().build
    );
    let sources = config.sources();
    for s in &sources {
        r.line(format!("Repository: {}", s.describe()));
    }
    let mut log = OpLog::create(&config.data_dir(), Category::Updates, "scan");
    log.line(&header);
    for s in &sources {
        log.line(&format!("repository: {}", s.describe()));
    }
    let loaded = load_all(&sources, &target, &UreqHttp::new());
    for w in &loaded.warnings {
        r.line(format!("warning: {w}"));
        log.line(&format!("warning: {w}"));
    }
    for p in &loaded.problems {
        r.line(format!("problem: {}: {}", p.location, p.message));
        log.line(&format!("problem: {}: {}", p.location, p.message));
    }
    log.line("");
    if loaded.candidates.is_empty() && !loaded.problems.is_empty() {
        return Err("no repository could be used".into());
    }
    let mut rows: Vec<Row> = loaded
        .candidates
        .iter()
        .map(|c| {
            let a = assess(&c.package, probe, &Context::default());
            let p = &c.package;
            let source = match &c.origin {
                tu_repo::Origin::Remote { base_url } => base_url.clone(),
                tu_repo::Origin::Folder { dir } => dir.display().to_string(),
            };
            oplog::assessment(&mut log, &p.id, &p.version, &p.title, &source, &a);
            Row {
                id: p.id.clone(),
                title: p.title.clone(),
                version: p.version.clone(),
                severity: tu_app::severity_name(a.severity),
                reboot: p.reboot.0,
                kind: tu_app::package_type_name(p.package_type.0),
                released: p.release_date.clone().unwrap_or_default(),
                status: a.status,
                trace: a.trace.iter().map(|t| t.to_string()).collect(),
            }
        })
        .collect();
    rows.sort_by_key(|r| (tu_app::status_rank(r.status), r.severity.clone(), r.id.clone()));
    let count = |s: Status| rows.iter().filter(|r| r.status == s).count();
    let summary = format!(
        "{} packages evaluated: {} applicable, {} installed, {} not applicable.",
        rows.len(),
        count(Status::Applicable),
        count(Status::Installed),
        count(Status::NotApplicable)
    );
    log.line(&summary);
    r.line(summary);
    if let Some(p) = log.path() {
        r.line(format!("Scan log: {}", p.display()));
    }
    Ok(ScanData { header, rows })
}

/// First argument that starts the GUI executable as a hidden install worker.
pub const WORKER_ARG: &str = "--install-worker";
const RESULT: &str = "@@RESULT\t";
const FAILED: &str = "@@FAILED\t";

/// Install worker process: `--install-worker <progress file> <config or ""> <ids...>`.
/// Installing runs outside the GUI process, so a GUI crash (for example while a
/// graphics driver resets the display) does not stop the install, its log or history.
pub fn install_worker(args: &[String]) -> i32 {
    let [progress, config, ids @ ..] = args else { return 2 };
    let Ok(mut out) = std::fs::OpenOptions::new().create(true).append(true).open(progress) else { return 2 };
    let mut line = |l: &str| {
        let _ = writeln!(out, "{l}");
    };
    let config = (!config.is_empty()).then(|| PathBuf::from(config));
    match install(config, ids.to_vec(), &mut line) {
        Ok(r) => {
            let log = r.log_path.map(|p| p.display().to_string()).unwrap_or_default();
            line(&format!("{RESULT}{}\t{}\t{}\t{log}", r.installed, r.failed, r.reboot_needed));
            0
        }
        Err(e) => {
            line(&format!("{FAILED}{e}"));
            1
        }
    }
}

/// Runs the install worker process and relays its progress lines.
fn install_in_process(config: Option<PathBuf>, ids: Vec<String>, r: &Reporter) -> Result<InstallResult, String> {
    let progress = std::env::temp_dir().join(format!("thinkupdate-install-{}.txt", std::process::id()));
    std::fs::write(&progress, "").map_err(|e| format!("{}: {e}", progress.display()))?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let config = config.map(|p| p.display().to_string()).unwrap_or_default();
    let mut child = std::process::Command::new(exe)
        .arg(WORKER_ARG)
        .arg(&progress)
        .arg(config)
        .args(&ids)
        .spawn()
        .map_err(|e| format!("cannot start the install worker: {e}"))?;
    let mut pos = 0;
    let mut result = None;
    loop {
        let done = child.try_wait().map_err(|e| e.to_string())?.is_some();
        if let Ok(text) = std::fs::read_to_string(&progress)
            && let Some(end) = text.get(pos..).and_then(|t| t.rfind('\n')).map(|i| pos + i + 1)
        {
            for l in text[pos..end].lines() {
                if let Some(v) = l.strip_prefix(RESULT) {
                    result = Some(parse_result(v));
                } else if let Some(e) = l.strip_prefix(FAILED) {
                    result = Some(Err(e.to_string()));
                } else {
                    r.line(l);
                }
            }
            pos = end;
        }
        if done {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    let _ = std::fs::remove_file(&progress);
    result.unwrap_or_else(|| Err("the install worker ended without a result; see the install log".into()))
}

fn parse_result(v: &str) -> Result<InstallResult, String> {
    let f: Vec<&str> = v.splitn(4, '\t').collect();
    let [installed, failed, reboot, log] = f[..] else { return Err(format!("bad worker result: {v}")) };
    Ok(InstallResult {
        installed: installed.parse().unwrap_or(0),
        failed: failed.parse().unwrap_or(0),
        reboot_needed: reboot == "true",
        log_path: (!log.is_empty()).then(|| PathBuf::from(log)),
    })
}

fn install(config: Option<PathBuf>, ids: Vec<String>, on_line: &mut dyn FnMut(&str)) -> Result<InstallResult, String> {
    let (config, _) = tu_app::Config::load(config.as_deref())?;
    on_line("Reading the system inventory...");
    let live = tu_app::live_probe(&config)?;
    let probe = live.probe.as_ref();
    let target = tu_app::target_of(probe, &live.machine)?;
    let http = UreqHttp::new();
    let loaded = load_all(&config.sources(), &target, &http);
    // The user picked the packages: every reboot type is allowed.
    let filter =
        Filter { search: Search::A, package_types: vec![0, 1, 2, 3, 4], include_reboot: vec![1, 3, 4, 5], packages: ids };
    let plan: Vec<_> = tu_app::install::select(&loaded.candidates, probe, &filter).into_iter().map(|(c, _)| c).collect();
    if plan.is_empty() {
        return Err("none of the selected packages is applicable any more".into());
    }
    let s = tu_app::install::run(&plan, probe, &live.machine, &config, false, &http, on_line)?;
    Ok(InstallResult { installed: s.installed, failed: s.failed, reboot_needed: s.reboot_needed, log_path: s.log_path })
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let busy = app.worker.busy.is_some();
    let elevated = tu_app::elevated();
    ui.horizontal(|ui| {
        if app.updates.rescan && !busy {
            app.updates.rescan = false;
            let config = app.config_path();
            app.worker.spawn(ui.ctx(), "Scanning", move |r| Msg::Scan(scan(config, r)));
        }
        if ui.add_enabled(!busy, crate::primary("Scan", !busy)).clicked() {
            let config = app.config_path();
            app.worker.spawn(ui.ctx(), "Scanning", move |r| Msg::Scan(scan(config, r)));
        }
        let tab = &mut app.updates;
        let n = tab.selected.len();
        let can_install = !busy && n > 0 && elevated;
        let button = ui.add_enabled(can_install, crate::primary(format!("Install selected ({n})"), can_install));
        if !elevated {
            button.on_disabled_hover_text("Run ThinkUpdate as administrator to install updates.");
            if ui.button("Restart as administrator").clicked() {
                restart_elevated();
            }
        } else if button.clicked() {
            let ids: Vec<String> = tab.selected.iter().cloned().collect();
            let config = app.config_path();
            app.worker.spawn(ui.ctx(), "Installing", move |r| Msg::Installed(install_in_process(config, ids, r)));
        }
        let tab = &mut app.updates;
        let mut show_applicable = !tab.hide_applicable;
        if ui.checkbox(&mut show_applicable, "Show applicable").changed() {
            tab.hide_applicable = !show_applicable;
        }
        ui.checkbox(&mut tab.show_installed, "Show installed");
        ui.checkbox(&mut tab.show_not_applicable, "Show not applicable");
        if tab.reboot_pending && ui.button("Restart in 5 minutes").clicked() {
            app.status = match tu_app::install::schedule_restart() {
                Ok(()) => "Restart scheduled (cancel with: shutdown /a).".into(),
                Err(e) => format!("Restart failed: {e}"),
            };
            app.updates.reboot_pending = false;
        }
    });
    ui.separator();

    let tab = &mut app.updates;
    let Some(data) = &tab.data else {
        ui.label("Press Scan to find updates for this machine.");
        return;
    };
    ui.strong(&data.header);
    // Only applicable updates can be selected; hidden ones are left alone.
    let selectable: Vec<&String> = if tab.hide_applicable {
        Vec::new()
    } else {
        data.rows.iter().filter(|r| r.status == Status::Applicable).map(|r| &r.id).collect()
    };
    ui.horizontal(|ui| {
        if ui.add_enabled(!selectable.is_empty(), egui::Button::new("Select all")).clicked() {
            tab.selected.extend(selectable.iter().map(|id| (*id).clone()));
        }
        if ui.add_enabled(!selectable.is_empty(), egui::Button::new("Reverse selection")).clicked() {
            for id in &selectable {
                if !tab.selected.remove(*id) {
                    tab.selected.insert((*id).clone());
                }
            }
        }
    });
    ui.add_space(4.0);

    let detail_width = if tab.detail.is_some() { 380.0 } else { 0.0 };
    if let Some(id) = tab.detail.clone()
        && let Some(row) = data.rows.iter().find(|r| r.id == id)
    {
        egui::Panel::right("update_detail").resizable(true).default_size(detail_width).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading(&row.id);
                if ui.small_button("x").clicked() {
                    tab.detail = None;
                }
            });
            ui.label(&row.title);
            ui.label(format!("{:?}, {} {}, reboot type {}", row.status, row.severity, row.kind, row.reboot));
            ui.label(oplog::reason(row.status));
            ui.separator();
            egui::ScrollArea::both().show(ui, |ui| {
                for line in &row.trace {
                    ui.monospace(line);
                }
            });
        });
    }

    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        egui::Grid::new("updates").striped(true).num_columns(8).spacing([10.0, 4.0]).show(ui, |ui| {
            for h in ["", "Status", "Severity", "Reboot", "Type", "ID", "Version", "Title"] {
                ui.strong(h);
            }
            ui.end_row();
            for row in data.rows.iter().filter(|r| match r.status {
                Status::Applicable => !tab.hide_applicable,
                Status::Installed => tab.show_installed,
                Status::NotApplicable => tab.show_not_applicable,
            }) {
                let mut checked = tab.selected.contains(&row.id);
                let enabled = row.status == Status::Applicable;
                if ui.add_enabled(enabled, egui::Checkbox::without_text(&mut checked)).changed() {
                    if checked {
                        tab.selected.insert(row.id.clone());
                    } else {
                        tab.selected.remove(&row.id);
                    }
                }
                ui.label(format!("{:?}", row.status));
                ui.label(&row.severity);
                ui.label(row.reboot.to_string());
                ui.label(row.kind);
                if ui.link(&row.id).clicked() {
                    tab.detail = Some(row.id.clone());
                }
                ui.label(&row.version);
                ui.label(&row.title).on_hover_text(format!("Released {}", row.released));
                ui.end_row();
            }
        });
    });
}

/// Starts this executable elevated (UAC prompt) and exits.
pub fn restart_elevated() {
    let Ok(exe) = std::env::current_exe() else { return };
    let ps = std::env::var_os("SystemRoot")
        .map(|r| PathBuf::from(r).join("System32\\WindowsPowerShell\\v1.0\\powershell.exe"))
        .unwrap_or_else(|| "powershell.exe".into());
    let cmd = format!("Start-Process -FilePath '{}' -Verb RunAs", exe.display().to_string().replace('\'', "''"));
    // Start-Process fails when the UAC prompt is declined; then keep running.
    let started = std::process::Command::new(ps)
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &cmd])
        .status()
        .is_ok_and(|s| s.success());
    if started {
        std::process::exit(0);
    }
}
