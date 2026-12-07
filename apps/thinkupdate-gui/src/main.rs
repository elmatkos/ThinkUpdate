//! ThinkUpdate GUI: updates, repository management with a custom package
//! wizard, BIOS settings and install history.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bios;
mod history;
mod logs;
mod picker;
mod repo;
mod settings;
mod updates;
mod wizard;

use eframe::egui;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use tu_app::oplog::OpLog;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const ICON_256: &[u8] = include_bytes!("../assets/icon-256.png");
const ABOUT_LOGO: &[u8] = include_bytes!("../assets/about_logo.png");

/// Accent colour of the logo, used for the main action buttons.
const ACCENT: egui::Color32 = egui::Color32::from_rgb(204, 30, 66);

/// Main action button: filled with the accent colour while `enabled`, plain when not.
pub fn primary(text: impl Into<String>, enabled: bool) -> egui::Button<'static> {
    let t = egui::RichText::new(text.into()).strong();
    if enabled { egui::Button::new(t.color(egui::Color32::WHITE)).fill(ACCENT) } else { egui::Button::new(t) }
}

/// Destructive action button (dark red).
pub fn danger(text: impl Into<String>) -> egui::Button<'static> {
    egui::Button::new(egui::RichText::new(text.into()).color(egui::Color32::WHITE)).fill(egui::Color32::from_rgb(150, 20, 20))
}

/// Unique machine types of `systems`, in order ("21V8, 20KH").
pub fn mtm_list(systems: &[(String, String)]) -> String {
    let mut out: Vec<String> = Vec::new();
    for (m, _) in systems {
        let m = m.to_ascii_uppercase();
        if !out.contains(&m) {
            out.push(m);
        }
    }
    out.join(", ")
}

/// Decodes an embedded PNG into a texture (an empty one if decoding fails).
fn texture(ctx: &egui::Context, name: &str, png: &[u8]) -> egui::TextureHandle {
    let image = match image::load_from_memory_with_format(png, image::ImageFormat::Png) {
        Ok(i) => {
            let rgba = i.to_rgba8();
            let size = [rgba.width() as usize, rgba.height() as usize];
            egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw())
        }
        Err(_) => egui::ColorImage::filled([1, 1], egui::Color32::TRANSPARENT),
    };
    ctx.load_texture(name, image, egui::TextureOptions::LINEAR)
}

/// Shows `tex` scaled to `width`, keeping its aspect ratio.
fn image_width(ui: &mut egui::Ui, tex: &egui::TextureHandle, width: f32) {
    let [w, h] = tex.size();
    let size = egui::vec2(width, width * h as f32 / w.max(1) as f32);
    ui.add(egui::Image::new(egui::load::SizedTexture::new(tex.id(), size)));
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some(updates::WORKER_ARG) {
        std::process::exit(updates::install_worker(&args[2..]));
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!("ThinkUpdate v{VERSION}"))
            .with_inner_size([1200.0, 780.0])
            .with_min_inner_size([800.0, 500.0])
            .with_icon(eframe::icon_data::from_png_bytes(ICON_256).unwrap_or_default()),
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
    Catalog(Result<Vec<picker::Row>, String>),
}

/// Sends progress lines and the final result from a worker thread.
#[derive(Clone)]
pub struct Reporter {
    tx: Sender<Msg>,
    ctx: egui::Context,
    /// Log file that also receives the progress lines.
    log: Option<Arc<Mutex<OpLog>>>,
}

impl Reporter {
    pub fn line(&self, text: impl Into<String>) {
        let text = text.into();
        if let Some(Ok(mut log)) = self.log.as_ref().map(|l| l.lock()) {
            log.line(&text);
        }
        let _ = self.tx.send(Msg::Log(text));
        self.ctx.request_repaint();
    }

    /// A reporter whose lines are also written to `log`.
    pub fn logged(&self, log: OpLog) -> Self {
        Self { log: Some(Arc::new(Mutex::new(log))), ..self.clone() }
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
        let r = Reporter { tx: self.tx.clone(), ctx: ctx.clone(), log: None };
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
    Logs,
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
    logs: logs::LogsTab,
    about: bool,
    about_logo: egui::TextureHandle,
}

impl App {
    fn new(ctx: &egui::Context) -> Self {
        let settings = settings::Settings::load();
        settings.apply_theme(ctx);
        // Outline enabled buttons so they stand out from disabled (faded) ones.
        ctx.all_styles_mut(|s| {
            s.visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, egui::Color32::from_gray(140));
        });
        let repo = repo::RepoTab::new(&settings.repo_path);
        Self {
            tab: Tab::Updates,
            worker: Worker::new(),
            log: Vec::new(),
            status: if tu_app::elevated() {
                "Running as administrator.".into()
            } else {
                "Not elevated: installing updates and reading or changing BIOS settings need administrator rights.".into()
            },
            settings,
            updates: updates::UpdatesTab::default(),
            repo,
            bios: bios::BiosTab::default(),
            history: history::HistoryTab::default(),
            logs: logs::LogsTab::default(),
            about: false,
            about_logo: texture(ctx, "about_logo", ABOUT_LOGO),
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
            Msg::Catalog(r) => {
                self.worker.busy = None;
                if let Some(p) = &mut self.repo.picker {
                    self.status = p.on_rows(r);
                }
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
                    (Tab::Logs, "Logs"),
                    (Tab::Settings, "Settings"),
                ] {
                    if ui.selectable_value(&mut self.tab, tab, label).clicked() && tab == Tab::Logs {
                        self.logs.reload();
                    }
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
            Tab::Logs => logs::show(self, ui),
            Tab::Settings => settings::show(self, ui),
        });

        if self.repo.picker.is_some() {
            picker::show(self, ctx);
        }
        if self.repo.wizard.is_some() {
            wizard::show(self, ctx);
        }

        if self.about {
            egui::Window::new("About ThinkUpdate").collapsible(false).resizable(false).open(&mut self.about).show(ctx, |ui| {
                image_width(ui, &self.about_logo, 440.0);
                ui.add_space(6.0);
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
