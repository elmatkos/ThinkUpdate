//! "Select and add": choose single Lenovo packages from the catalogs of the
//! chosen machine types instead of adding everything they offer.

use crate::{App, Reporter};
use eframe::egui;
use std::collections::{BTreeMap, BTreeSet};
use tu_repo::{TargetOs, UreqHttp};

pub struct Row {
    pub id: String,
    pub title: String,
    pub version: String,
    pub kind: &'static str,
    pub severity: String,
    pub reboot: u8,
    pub released: String,
    /// Systems whose catalog offers the package (MTM, OS).
    pub systems: Vec<(String, String)>,
}

pub struct Picker {
    pub systems: Vec<(String, TargetOs)>,
    pub url: String,
    pub status: String,
    rows: Option<Vec<Row>>,
    selected: BTreeSet<String>,
    filter: String,
    /// Empty = all severities.
    severity: String,
    hide_present: bool,
}

impl Picker {
    pub fn new(systems: Vec<(String, TargetOs)>, url: String, status: String) -> Self {
        Self {
            systems,
            url,
            status,
            rows: None,
            selected: BTreeSet::new(),
            filter: String::new(),
            severity: String::new(),
            hide_present: true,
        }
    }

    pub fn on_rows(&mut self, r: Result<Vec<Row>, String>) -> String {
        match r {
            Ok(rows) => {
                let n = rows.len();
                self.rows = Some(rows);
                format!("{n} package(s) offered for the chosen machine types.")
            }
            Err(e) => {
                self.rows = Some(Vec::new());
                format!("Reading catalogs failed: {e}")
            }
        }
    }
}

/// Reads the catalogs of `systems`; a package offered for several systems is one row.
pub fn list(systems: &[(String, TargetOs)], url: &str, r: &Reporter) -> Result<Vec<Row>, String> {
    let http = UreqHttp::new();
    let mut rows: BTreeMap<String, Row> = BTreeMap::new();
    let mut read = 0;
    for (mtm, os) in systems {
        r.line(format!("Reading catalog {mtm} {}", os.catalog_name()));
        match tu_retriever::list_catalog(mtm, *os, url, &http) {
            Ok(l) => {
                read += 1;
                for p in &l.problems {
                    r.line(format!("  problem: {p}"));
                }
                for p in l.packages {
                    let row = rows.entry(p.id.to_ascii_lowercase()).or_insert_with(|| Row {
                        id: p.id.clone(),
                        title: p.title.clone(),
                        version: p.version.clone(),
                        kind: tu_app::package_type_name(p.package_type.0),
                        severity: tu_app::severity_name(p.severity),
                        reboot: p.reboot.0,
                        released: p.release_date.clone().unwrap_or_default(),
                        systems: Vec::new(),
                    });
                    row.systems.push((mtm.clone(), os.catalog_name().to_string()));
                }
            }
            Err(e) => r.line(format!("  problem: {e}")),
        }
    }
    if read == 0 {
        return Err("no catalog could be read".into());
    }
    Ok(rows.into_values().collect())
}

pub fn show(app: &mut App, ctx: &egui::Context) {
    let busy = app.worker.busy.is_some();
    let present: BTreeSet<String> = app
        .repo
        .repo
        .as_ref()
        .map(|r| r.packages().iter().map(|p| p.id.to_ascii_lowercase()).collect())
        .unwrap_or_default();
    let Some(pk) = app.repo.picker.as_mut() else { return };
    let mut open = true;
    let mut add = false;
    egui::Window::new("Select updates to add")
        .open(&mut open)
        .default_size([980.0, 560.0])
        .resizable(true)
        .show(ctx, |ui| {
            let systems: Vec<String> = pk.systems.iter().map(|(m, o)| format!("{m} {}", o.catalog_name())).collect();
            ui.label(format!("Machine types: {}", systems.join(", ")));
            let Some(rows) = &pk.rows else {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Reading catalogs and verifying descriptors...");
                });
                return;
            };
            ui.horizontal(|ui| {
                ui.label("Filter");
                ui.add(egui::TextEdit::singleline(&mut pk.filter).hint_text("id, title, type").desired_width(200.0));
                ui.label("Severity");
                let label = if pk.severity.is_empty() { "All" } else { pk.severity.as_str() };
                egui::ComboBox::from_id_salt("pick_severity").selected_text(label.to_string()).show_ui(ui, |ui| {
                    ui.selectable_value(&mut pk.severity, String::new(), "All");
                    for s in ["Critical", "Recommended", "Optional"] {
                        ui.selectable_value(&mut pk.severity, s.to_string(), s);
                    }
                });
                ui.checkbox(&mut pk.hide_present, "Hide packages already in the repository");
            });
            let needle = pk.filter.trim().to_ascii_lowercase();
            let shown: Vec<&Row> = rows
                .iter()
                .filter(|r| pk.severity.is_empty() || r.severity == pk.severity)
                .filter(|r| !pk.hide_present || !present.contains(&r.id.to_ascii_lowercase()))
                .filter(|r| {
                    needle.is_empty() || [&r.id, &r.title, &r.version].iter().any(|s| s.to_ascii_lowercase().contains(&needle))
                        || r.kind.to_ascii_lowercase().contains(&needle)
                })
                .collect();
            ui.horizontal(|ui| {
                if ui.button("Select all").on_hover_text("All packages shown by the filters").clicked() {
                    pk.selected.extend(shown.iter().map(|r| r.id.clone()));
                }
                if ui.button("Reverse selection").on_hover_text("Inverts the shown packages").clicked() {
                    for r in &shown {
                        if !pk.selected.remove(&r.id) {
                            pk.selected.insert(r.id.clone());
                        }
                    }
                }
                if ui.button("Select none").clicked() {
                    pk.selected.clear();
                }
                ui.label(format!("{} shown, {} selected", shown.len(), pk.selected.len()));
            });
            ui.separator();
            let height = (ui.available_height() - 40.0).max(120.0);
            egui::ScrollArea::vertical().max_height(height).auto_shrink([false, false]).show(ui, |ui| {
                egui::Grid::new("pick_rows").striped(true).num_columns(10).spacing([10.0, 4.0]).show(ui, |ui| {
                    for h in ["", "ID", "Version", "Severity", "Type", "Reboot", "Released", "In repo", "Machine types", "Title"] {
                        ui.strong(h);
                    }
                    ui.end_row();
                    for r in &shown {
                        let mut checked = pk.selected.contains(&r.id);
                        if ui.add(egui::Checkbox::without_text(&mut checked)).changed() {
                            if checked {
                                pk.selected.insert(r.id.clone());
                            } else {
                                pk.selected.remove(&r.id);
                            }
                        }
                        ui.label(&r.id);
                        ui.label(&r.version);
                        ui.label(&r.severity);
                        ui.label(r.kind);
                        ui.label(r.reboot.to_string());
                        ui.label(&r.released);
                        ui.label(if present.contains(&r.id.to_ascii_lowercase()) { "yes" } else { "" });
                        let all: Vec<String> = r.systems.iter().map(|(m, o)| format!("{m} {o}")).collect();
                        ui.label(crate::mtm_list(&r.systems)).on_hover_text(all.join("\n"));
                        ui.label(&r.title);
                        ui.end_row();
                    }
                });
            });
            ui.separator();
            ui.horizontal(|ui| {
                let label = format!("Add selected ({})", pk.selected.len());
                let can_add = !busy && !pk.selected.is_empty();
                add = ui.add_enabled(can_add, crate::primary(label, can_add)).clicked();
                ui.label(format!("New packages get status {}.", pk.status));
            });
        });

    if add && let Some(pk) = app.repo.picker.take() {
        let ids: BTreeSet<String> = pk.selected.iter().map(|s| s.to_ascii_lowercase()).collect();
        let (systems, url, status) = (pk.systems, pk.url, pk.status);
        crate::repo::spawn_repo_job(app, ctx, "Adding selected packages", move |repo, r| {
            crate::repo::add_systems(repo, &systems, &url, &status, &|p| ids.contains(&p.id.to_ascii_lowercase()), r)
        });
    } else if !open {
        app.repo.picker = None;
    }
}
