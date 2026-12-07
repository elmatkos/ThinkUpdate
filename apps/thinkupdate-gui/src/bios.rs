//! BIOS tab: read settings, edit with allowed values, apply + save, INI export/import.

use crate::{App, Msg, Reporter};
use eframe::egui;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use tu_bios::{Bios, CurrentSetting, Setting};
use zeroize::Zeroizing;

pub struct BiosData {
    pub settings: Vec<CurrentSetting>,
    pub selections: HashMap<String, Vec<String>>,
    pub passwords: String,
    pub supervisor_set: bool,
    pub certificates: bool,
}

#[derive(Default)]
pub struct BiosTab {
    data: Option<BiosData>,
    /// Pending changes: setting name -> new value.
    changes: BTreeMap<String, String>,
    filter: String,
    password: String,
}

impl BiosTab {
    pub fn on_data(&mut self, r: Result<BiosData, String>) -> String {
        match r {
            Ok(d) => {
                let n = d.settings.len();
                self.data = Some(d);
                self.changes.clear();
                format!("{n} BIOS settings read.")
            }
            Err(e) if e.contains("0x80041003") && !tu_app::elevated() => {
                format!("BIOS: access denied ({e}). The Lenovo BIOS WMI interface needs administrator rights: use Restart as administrator.")
            }
            Err(e) => format!("BIOS: {e}"),
        }
    }
}

#[cfg(windows)]
fn open() -> Result<Bios<tu_bios::WmiBackend>, String> {
    Ok(Bios::new(tu_bios::WmiBackend::connect()?))
}

fn read(r: &Reporter) -> Result<BiosData, String> {
    let bios = open()?;
    let settings = bios.settings().map_err(|e| e.to_string())?;
    r.line(format!("{} settings, reading allowed values...", settings.len()));
    let mut selections = HashMap::new();
    for s in settings.iter().filter(|s| !s.read_only) {
        if let Ok(v) = bios.selections(&s.name)
            && !v.is_empty()
        {
            selections.insert(s.name.clone(), v);
        }
    }
    let state = bios.password_state().map_err(|e| e.to_string())?;
    Ok(BiosData {
        settings,
        selections,
        passwords: state.describe(),
        supervisor_set: state.supervisor(),
        certificates: bios.supports_certificates().unwrap_or(false),
    })
}

fn apply(changes: Vec<Setting>, password: Option<Zeroizing<String>>, data_dir: PathBuf, r: &Reporter) -> Result<BiosData, String> {
    let backend = tu_bios::WmiBackend::connect()?;
    let changed = tu_app::bios::apply(&backend, &changes, password.as_ref(), &data_dir)?;
    if changed.is_empty() {
        r.line("All settings already have the requested values.");
    } else {
        for s in &changed {
            r.line(format!("set {} = {}", s.name, s.value));
        }
        r.line("Saved. The changes take effect after a restart.");
    }
    read(r)
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let busy = app.worker.busy.is_some();
    ui.horizontal(|ui| {
        if ui.add_enabled(!busy, crate::primary("Read BIOS settings", !busy)).clicked() {
            app.worker.spawn(ui.ctx(), "Reading BIOS settings", |r| Msg::Bios(read(r)));
        }
        if !tu_app::elevated()
            && ui.button("Restart as administrator").on_hover_text("Reading and changing BIOS settings need administrator rights").clicked()
        {
            crate::updates::restart_elevated();
        }
        let tab = &mut app.bios;
        if let Some(d) = &tab.data {
            if ui.button("Export INI...").clicked()
                && let Some(f) = rfd::FileDialog::new().add_filter("INI", &["ini"]).set_file_name("bios.ini").save_file()
            {
                app.status = match std::fs::write(&f, tu_bios::write_ini(&d.settings)) {
                    Ok(()) => format!("Exported to {}", f.display()),
                    Err(e) => format!("{}: {e}", f.display()),
                };
            }
            if ui.button("Import INI...").on_hover_text("Loads the values as pending changes for review").clicked()
                && let Some(f) = rfd::FileDialog::new().add_filter("INI", &["ini"]).pick_file()
            {
                match std::fs::read_to_string(&f).map_err(|e| e.to_string()).and_then(|t| tu_bios::parse_ini(&t)) {
                    Ok(list) => {
                        for s in list {
                            let current = d.settings.iter().find(|c| c.name.eq_ignore_ascii_case(&s.name));
                            if current.is_some_and(|c| c.value != s.value && !c.read_only) {
                                tab.changes.insert(current.map(|c| c.name.clone()).unwrap_or(s.name), s.value);
                            }
                        }
                        app.status = format!("{} pending change(s) from {}", tab.changes.len(), f.display());
                    }
                    Err(e) => app.status = format!("{}: {e}", f.display()),
                }
            }
        }
    });
    let config = app.config_path();
    let tab = &mut app.bios;
    let Some(d) = &tab.data else {
        ui.label("Reads the settings through the Lenovo BIOS WMI interface.");
        return;
    };
    ui.label(format!("Passwords: {}   Certificate authentication: {}", d.passwords, if d.certificates { "supported" } else { "no" }));
    ui.separator();

    if !tab.changes.is_empty() {
        ui.horizontal_wrapped(|ui| {
            ui.strong(format!("{} pending change(s)", tab.changes.len()));
            if d.supervisor_set {
                ui.label("Supervisor password");
                ui.add(egui::TextEdit::singleline(&mut tab.password).password(true).desired_width(140.0));
            }
            let elevated = tu_app::elevated();
            let b = ui.add_enabled(!busy && elevated, crate::primary("Apply and save", !busy && elevated));
            let b = b.on_disabled_hover_text("Requires administrator rights.");
            if b.clicked() {
                let changes: Vec<Setting> = tab.changes.iter().map(|(n, v)| Setting { name: n.clone(), value: v.clone() }).collect();
                let pw = (d.supervisor_set && !tab.password.is_empty()).then(|| Zeroizing::new(std::mem::take(&mut tab.password)));
                let data_dir = tu_app::Config::load(config.as_deref()).unwrap_or_default().0.data_dir();
                app.worker.spawn(ui.ctx(), "Applying BIOS settings", move |r| Msg::Bios(apply(changes, pw, data_dir, r)));
                return;
            }
            if ui.button("Discard").clicked() {
                tab.changes.clear();
            }
        });
        ui.separator();
    }

    ui.horizontal(|ui| {
        ui.label("Filter");
        ui.text_edit_singleline(&mut tab.filter);
    });
    let needle = tab.filter.trim().to_ascii_lowercase();
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        egui::Grid::new("bios").striped(true).num_columns(3).spacing([12.0, 4.0]).show(ui, |ui| {
            ui.strong("Setting");
            ui.strong("Value");
            ui.strong("");
            ui.end_row();
            for s in d.settings.iter().filter(|s| needle.is_empty() || s.name.to_ascii_lowercase().contains(&needle)) {
                ui.label(&s.name);
                let pending = tab.changes.get(&s.name).cloned();
                let mut value = pending.clone().unwrap_or_else(|| s.value.clone());
                if s.read_only {
                    ui.label(&value).on_hover_text("Read-only");
                } else if let Some(options) = d.selections.get(&s.name) {
                    egui::ComboBox::from_id_salt(&s.name).selected_text(&value).show_ui(ui, |ui| {
                        for o in options {
                            ui.selectable_value(&mut value, o.clone(), o);
                        }
                    });
                } else {
                    ui.add(egui::TextEdit::singleline(&mut value).desired_width(260.0));
                }
                if value != s.value {
                    tab.changes.insert(s.name.clone(), value);
                    ui.colored_label(ui.visuals().warn_fg_color, format!("was {}", s.value));
                } else {
                    tab.changes.remove(&s.name);
                    ui.label("");
                }
                ui.end_row();
            }
        });
    });
}
