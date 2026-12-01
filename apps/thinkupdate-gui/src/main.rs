//! ThinkUpdate GUI: updates, repository management with a custom package
//! wizard, BIOS settings and install history.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bios;
mod history;
mod repo;
mod settings;
mod updates;
mod wizard;

use eframe::egui;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some(updates::WORKER_ARG) {
        std::process::exit(updates::install_worker(&args[2..]));
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!("ThinkUpdate v{VERSION}"))
            .with_inner_size([1200.0, 780.0])
            .with_min_inner_size([800.0, 500.0]),
        ..Default::default()
    };
    eframe::run_native("ThinkUpdate", options, Box::new(|cc| Ok(Box::new(App::new(&cc.egui_ctx)))))
}

/// Result of a background job, applied to the UI state on the UI thread.
pub enum Msg {
    Log(String),
    Done(String),
    Failed(String),
    Scan(Result<updates::ScanData, String>),
    Installed(Result<updates::InstallResult, String>),
    RepoChanged(Result<String, String>),
    Bios(Result<bios::BiosData, String>),
    History(Result<Vec<tu_install::history::Record>, String>),
}

/// Sends progress lines and the final result from a worker thread.
#[derive(Clone)]
pub struct Reporter {
    tx: Sender<Msg>,
    ctx: egui::Context,
}

impl Reporter {
    pub fn line(&self, text: impl Into<String>) {
        let _ = self.tx.send(Msg::Log(text.into()));
        self.ctx.request_repaint();
    }
}

/// Runs one background job at a time.
pub struct Worker {
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    /// Label of the running job.
    pub busy: Option<String>,
}

impl Worker {
    fn new() -> Self {
        let (tx, rx) = channel();
        Self { tx, rx, busy: None }
    }

    /// Starts `job` on a thread unless another job is running.
    pub fn spawn(&mut self, ctx: &egui::Context, label: &str, job: impl FnOnce(&Reporter) -> Msg + Send + 'static) {
        if self.busy.is_some() {
            return;
        }
        self.busy = Some(label.to_string());
        let r = Reporter { tx: self.tx.clone(), ctx: ctx.clone() };
        std::thread::spawn(move || {
            let msg = job(&r);
            let _ = r.tx.send(msg);
            r.ctx.request_repaint();
        });
    }
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Tab {
    Updates,
    Repository,
    Bios,
    History,
    Settings,
}

pub struct App {
    tab: Tab,
    pub worker: Worker,
    pub log: Vec<String>,
    pub status: String,
    pub settings: settings::Settings,
    updates: updates::UpdatesTab,
    repo: repo::RepoTab,
    bios: bios::BiosTab,
    history: history::HistoryTab,
    about: bool,
}

impl App {
    fn new(ctx: &egui::Context) -> Self {
        let settings = settings::Settings::load();
        settings.apply_theme(ctx);
        let repo = repo::RepoTab::new(&settings.repo_path);
        Self {
            tab: Tab::Updates,
            worker: Worker::new(),
            log: Vec::new(),
            status: if tu_app::elevated() {
                "Running as administrator.".into()
            } else {
                "Not elevated: installing updates and changing BIOS settings need administrator rights.".into()
            },
            settings,
            updates: updates::UpdatesTab::default(),
            repo,
            bios: bios::BiosTab::default(),
            history: history::HistoryTab::default(),
            about: false,
        }
    }

    /// Configuration file chosen in Settings (else `thinkupdate.toml` next to the exe).
    pub fn config_path(&self) -> Option<PathBuf> {
        self.settings.config_path.clone()
    }

    fn handle(&mut self, msg: Msg) {
        match msg {
            Msg::Log(line) => self.log.push(line),
            Msg::Done(s) => {
                self.worker.busy = None;
                self.log.push(s.clone());
                self.status = s;
            }
            Msg::Failed(e) => {
                self.worker.busy = None;
                self.log.push(format!("error: {e}"));
                self.status = format!("Error: {e}");
            }
            Msg::Scan(r) => {
                self.worker.busy = None;
                self.status = self.updates.on_scan(r);
            }
            Msg::Installed(r) => {
                self.worker.busy = None;
                self.status = self.updates.on_install(r);
            }
            Msg::RepoChanged(r) => {
                self.worker.busy = None;
                self.status = self.repo.on_changed(r);
            }
            Msg::Bios(r) => {
                self.worker.busy = None;
                self.status = self.bios.on_data(r);
            }
            Msg::History(r) => {
                self.worker.busy = None;
                self.status = self.history.on_data(r);
            }
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = &ui.ctx().clone();
        while let Ok(msg) = self.worker.rx.try_recv() {
            self.handle(msg);
        }

        egui::Panel::top("tabs").show(ui, |ui| {
            ui.horizontal(|ui| {
                for (tab, label) in [
                    (Tab::Updates, "Updates"),
                    (Tab::Repository, "Repository"),
                    (Tab::Bios, "BIOS"),
                    (Tab::History, "History"),
                    (Tab::Settings, "Settings"),
                ] {
                    ui.selectable_value(&mut self.tab, tab, label);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("About").clicked() {
                        self.about = true;
                    }
                    let dark = ui.visuals().dark_mode;
                    if ui.button(if dark { "Light mode" } else { "Dark mode" }).clicked() {
                        ui.ctx().set_theme(if dark { egui::Theme::Light } else { egui::Theme::Dark });
                        self.settings.theme = if dark { "light" } else { "dark" }.into();
                        self.settings.save();
                    }
                });
            });
        });

        egui::Panel::bottom("status").show(ui, |ui| {
            ui.horizontal(|ui| {
                if let Some(job) = &self.worker.busy {
                    ui.spinner();
                    ui.label(format!("{job}..."));
                } else {
                    ui.label(&self.status);
                }
            });
        });

        egui::Panel::bottom("log").resizable(true).default_size(140.0).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.strong("Log");
                if ui.small_button("Clear").clicked() {
                    self.log.clear();
                }
            });
            egui::ScrollArea::vertical().stick_to_bottom(true).auto_shrink([false, false]).show(ui, |ui| {
                for line in &self.log {
                    ui.monospace(line);
                }
            });
        });

        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Updates => updates::show(self, ui),
            Tab::Repository => repo::show(self, ui),
            Tab::Bios => bios::show(self, ui),
            Tab::History => history::show(self, ui),
            Tab::Settings => settings::show(self, ui),
        });

        if self.repo.wizard.is_some() {
            wizard::show(self, ctx);
        }

        if self.about {
            egui::Window::new("About ThinkUpdate").collapsible(false).resizable(false).open(&mut self.about).show(ctx, |ui| {
                ui.heading(format!("ThinkUpdate v{VERSION}"));
                ui.label("Updates, repositories and BIOS settings for Lenovo Think devices.");
                ui.label("Author: Martin Balaj");
                ui.label("Not an official Lenovo tool.");
            });
        }
    }
}

/// Splits `21V8, 20KH 30E0` into validated MTM4 values.
pub fn parse_mtms(text: &str) -> Result<Vec<String>, String> {
    let list: Vec<String> = text
        .split([',', ' ', ';', '\n'])
        .filter(|s| !s.trim().is_empty())
        .map(tu_app::parse_mtm4)
        .collect::<Result<_, _>>()?;
    if list.is_empty() { Err("enter at least one machine type".into()) } else { Ok(list) }
}
