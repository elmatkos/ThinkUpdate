//! Updates tab: scan this machine, select and install updates.

use crate::{App, Msg, Reporter};
use eframe::egui;
use std::collections::BTreeSet;
use std::path::PathBuf;
use tu_app::install::{Filter, Search};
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
    show_all: bool,
    detail: Option<String>,
    reboot_pending: bool,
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
                self.data = None;
                let log = r.log_path.map(|p| format!(" Log: {}", p.display())).unwrap_or_default();
                format!(
                    "{} installed, {} failed{}.{log}",
                    r.installed,
                    r.failed,
                    if r.reboot_needed { ", restart required" } else { "" }
                )
            }
            Err(e) => format!("Install failed: {e}"),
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
    let loaded = load_all(&sources, &target, &UreqHttp::new());
    for w in &loaded.warnings {
        r.line(format!("warning: {w}"));
    }
    for p in &loaded.problems {
        r.line(format!("problem: {}: {}", p.location, p.message));
    }
    if loaded.candidates.is_empty() && !loaded.problems.is_empty() {
        return Err("no repository could be used".into());
    }
    let mut rows: Vec<Row> = loaded
        .candidates
        .iter()
        .map(|c| {
            let a = assess(&c.package, probe, &Context::default());
            let p = &c.package;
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
    r.line(format!("{} packages evaluated.", rows.len()));
    Ok(ScanData { header, rows })
}

fn install(config: Option<PathBuf>, ids: Vec<String>, r: &Reporter) -> Result<InstallResult, String> {
    let (config, _) = tu_app::Config::load(config.as_deref())?;
    r.line("Reading the system inventory...");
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
    let s = tu_app::install::run(&plan, probe, &live.machine, &config, false, &http, &mut |l| r.line(l))?;
    Ok(InstallResult { installed: s.installed, failed: s.failed, reboot_needed: s.reboot_needed, log_path: s.log_path })
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let busy = app.worker.busy.is_some();
    let elevated = tu_app::elevated();
    ui.horizontal(|ui| {
        if ui.add_enabled(!busy, egui::Button::new("Scan")).clicked() {
            let config = app.config_path();
            app.worker.spawn(ui.ctx(), "Scanning", move |r| Msg::Scan(scan(config, r)));
        }
        let tab = &mut app.updates;
        let n = tab.selected.len();
        let can_install = !busy && n > 0 && elevated;
        let button = ui.add_enabled(can_install, egui::Button::new(format!("Install selected ({n})")));
        if !elevated {
            button.on_disabled_hover_text("Run ThinkUpdate as administrator to install updates.");
            if ui.button("Restart as administrator").clicked() {
                restart_elevated();
            }
        } else if button.clicked() {
            let ids: Vec<String> = tab.selected.iter().cloned().collect();
            let config = app.config_path();
            app.worker.spawn(ui.ctx(), "Installing", move |r| Msg::Installed(install(config, ids, r)));
        }
        let tab = &mut app.updates;
        ui.checkbox(&mut tab.show_all, "Show not applicable");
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
            for row in data.rows.iter().filter(|r| tab.show_all || r.status != Status::NotApplicable) {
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
