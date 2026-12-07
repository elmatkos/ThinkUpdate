//! Repository tab: package list, editable properties, add machine types,
//! refresh, prune, sign and custom packages.

use crate::picker::Picker;
use crate::wizard::Wizard;
use crate::{App, Msg, Reporter, parse_mtms};
use eframe::egui;
use std::path::PathBuf;
use tu_app::oplog::{Category, OpLog};
use tu_repo::{TargetOs, UreqHttp};
use tu_retriever::{CustomPackage, Repository, SEVERITIES, STATUSES};

#[derive(Default)]
pub struct RepoTab {
    pub path: String,
    pub repo: Option<Repository>,
    error: Option<String>,
    filter: String,
    selected: Option<String>,
    /// Editable copies of the selected package's properties.
    edit_status: String,
    edit_severity: String,
    confirm_remove: bool,
    add_mtms: String,
    add_win10: bool,
    add_win11: bool,
    add_status: String,
    pub wizard: Option<Wizard>,
    pub picker: Option<Picker>,
    /// Severity shown in the package list; empty = all.
    severity_filter: String,
    /// Machine type shown in the package list; empty = all.
    mtm_filter: String,
}

impl RepoTab {
    pub fn new(path: &str) -> Self {
        let mut t = Self { path: path.to_string(), add_win11: true, add_status: "Active".into(), ..Default::default() };
        if !path.is_empty() {
            t.open();
        }
        t
    }

    pub fn open(&mut self) {
        match Repository::open(&PathBuf::from(self.path.trim())) {
            Ok(r) => {
                self.repo = Some(r);
                self.error = None;
                self.select(self.selected.clone());
            }
            Err(e) => {
                self.repo = None;
                self.error = Some(e);
            }
        }
    }

    fn select(&mut self, id: Option<String>) {
        let found = id.as_ref().and_then(|id| self.repo.as_ref()?.packages().iter().find(|p| &p.id == id).cloned());
        match found {
            Some(p) => {
                self.edit_status = p.status.clone();
                self.edit_severity = p.severity.clone();
                self.selected = Some(p.id);
            }
            None => self.selected = None,
        }
        self.confirm_remove = false;
    }

    pub fn on_changed(&mut self, r: Result<String, String>) -> String {
        self.open();
        match r {
            Ok(s) => s,
            Err(e) => format!("Error: {e}"),
        }
    }
}

/// Runs a repository job on the worker thread; the repository is reopened afterwards.
pub fn spawn_repo_job(
    app: &mut App,
    ctx: &egui::Context,
    label: &str,
    job: impl FnOnce(&mut Repository, &Reporter) -> Result<String, String> + Send + 'static,
) {
    let path = PathBuf::from(app.repo.path.trim());
    let data_dir = tu_app::Config::load(app.config_path().as_deref()).unwrap_or_default().0.data_dir();
    let operation = label.to_string();
    app.worker.spawn(ctx, label, move |r| {
        let r = &r.logged(OpLog::create(&data_dir, Category::Repository, &operation));
        r.line(format!("repository: {}", path.display()));
        let result = Repository::open(&path).and_then(|mut repo| job(&mut repo, r));
        match &result {
            Ok(msg) => r.line(msg),
            Err(e) => r.line(format!("error: {e}")),
        }
        Msg::RepoChanged(result)
    });
}

fn catalog_url(app: &App) -> Result<String, String> {
    Ok(tu_app::Config::load(app.config_path().as_deref())?.0.catalog_url())
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let busy = app.worker.busy.is_some();
    ui.horizontal(|ui| {
        ui.label("Repository folder");
        let edit = ui.add(egui::TextEdit::singleline(&mut app.repo.path).desired_width(360.0));
        let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if ui.button("Browse...").clicked()
            && let Some(dir) = rfd::FileDialog::new().pick_folder()
        {
            app.repo.path = dir.display().to_string();
            app.repo.open();
            remember(app);
        }
        if ui.button("Open").clicked() || enter {
            app.repo.open();
            remember(app);
        }
    });
    if let Some(e) = &app.repo.error {
        ui.colored_label(ui.visuals().error_fg_color, e);
    }
    if app.repo.repo.is_none() {
        ui.label("Choose a folder. An empty folder becomes a new repository when packages are added.");
        return;
    }
    toolbar(app, ui, busy);
    ui.separator();

    if app.repo.selected.is_some() {
        egui::Panel::right("repo_props").resizable(true).default_size(380.0).show(ui, |ui| {
            properties(app, ui, busy);
        });
    }
    package_list(app, ui);
}

fn remember(app: &mut App) {
    if app.repo.repo.is_some() {
        app.settings.repo_path = app.repo.path.trim().to_string();
        app.settings.save();
    }
}

fn toolbar(app: &mut App, ui: &mut egui::Ui, busy: bool) {
    ui.horizontal_wrapped(|ui| {
        ui.label("Machine types");
        ui.add(egui::TextEdit::singleline(&mut app.repo.add_mtms).hint_text("21V8, 20KH").desired_width(140.0));
        mtm_menu(app, ui);
        ui.checkbox(&mut app.repo.add_win11, "Win11");
        ui.checkbox(&mut app.repo.add_win10, "Win10");
        egui::ComboBox::from_id_salt("add_status").selected_text(&app.repo.add_status).show_ui(ui, |ui| {
            for s in STATUSES {
                ui.selectable_value(&mut app.repo.add_status, s.to_string(), s);
            }
        });
        if ui.add_enabled(!busy, crate::primary("Add all", !busy)).on_hover_text("Download every Lenovo package for these machine types").clicked() {
            match chosen_systems(app) {
                Ok((systems, url)) => {
                    let status = app.repo.add_status.clone();
                    spawn_repo_job(app, ui.ctx(), "Adding packages", move |repo, r| {
                        add_systems(repo, &systems, &url, &status, &|_| true, r)
                    });
                }
                Err(e) => app.status = e,
            }
        }
        let pick = ui.add_enabled(!busy, crate::primary("Select and add...", !busy));
        if pick.on_hover_text("Choose which packages of these machine types to download").clicked() {
            match chosen_systems(app) {
                Ok((systems, url)) => {
                    app.repo.picker = Some(Picker::new(systems.clone(), url.clone(), app.repo.add_status.clone()));
                    app.worker.spawn(ui.ctx(), "Reading catalogs", move |r| {
                        Msg::Catalog(crate::picker::list(&systems, &url, r))
                    });
                }
                Err(e) => app.status = e,
            }
        }
        ui.separator();
        if ui.add_enabled(!busy, egui::Button::new("Refresh all")).on_hover_text("New packages for every machine type in the repository").clicked() {
            match catalog_url(app) {
                Ok(url) => {
                    let status = app.repo.add_status.clone();
                    spawn_repo_job(app, ui.ctx(), "Refreshing", move |repo, r| {
                        let systems = repo.systems();
                        if systems.is_empty() {
                            return Err("the repository has no Windows 10/11 systems yet".into());
                        }
                        add_systems(repo, &systems, &url, &status, &|_| true, r)
                    });
                }
                Err(e) => app.status = e,
            }
        }
        if ui.add_enabled(!busy, egui::Button::new("Archive superseded")).on_hover_text("Archive packages Lenovo no longer offers").clicked() {
            match catalog_url(app) {
                Ok(url) => spawn_repo_job(app, ui.ctx(), "Checking catalogs", move |repo, r| prune(repo, &url, r)),
                Err(e) => app.status = e,
            }
        }
        ui.separator();
        if ui.add_enabled(!busy, egui::Button::new("New custom package...")).clicked() {
            app.repo.wizard = Some(Wizard::new(CustomPackage::default(), false));
        }
    });
}

/// Machine types already in the repository, sorted.
fn repo_mtms(app: &App) -> Vec<String> {
    let mut m: Vec<String> = app.repo.repo.as_ref().map(|r| r.systems().into_iter().map(|(m, _)| m).collect()).unwrap_or_default();
    m.sort();
    m.dedup();
    m
}

/// Menu with the repository's machine types; ticking one adds it to the toolbar list.
fn mtm_menu(app: &mut App, ui: &mut egui::Ui) {
    let known = repo_mtms(app);
    ui.menu_button("Known...", |ui| {
        if known.is_empty() {
            ui.label("The repository has no machine types yet.");
            return;
        }
        let mut current: Vec<String> = app.repo.add_mtms.split([',', ' ', ';']).filter(|s| !s.is_empty()).map(|s| s.to_ascii_uppercase()).collect();
        let mut changed = false;
        if ui.button("All").clicked() {
            current = known.clone();
            changed = true;
        }
        egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
            for m in &known {
                let mut on = current.contains(m);
                if ui.checkbox(&mut on, m).changed() {
                    if on {
                        current.push(m.clone());
                    } else {
                        current.retain(|c| c != m);
                    }
                    changed = true;
                }
            }
        });
        if changed {
            app.repo.add_mtms = current.join(", ");
        }
    })
    .response
    .on_hover_text("Machine types already in this repository");
}

/// Machine types x OS chosen in the toolbar, with the catalog URL.
fn chosen_systems(app: &App) -> Result<(Vec<(String, TargetOs)>, String), String> {
    let oses: Vec<TargetOs> = [(app.repo.add_win11, TargetOs::Win11), (app.repo.add_win10, TargetOs::Win10)]
        .into_iter()
        .filter_map(|(on, os)| on.then_some(os))
        .collect();
    if oses.is_empty() {
        return Err("Choose Win11 and/or Win10.".into());
    }
    let mtms = parse_mtms(&app.repo.add_mtms)?;
    let url = catalog_url(app)?;
    Ok((mtms.iter().flat_map(|m| oses.iter().map(|o| (m.clone(), *o))).collect(), url))
}

/// Adds the packages passing `filter` for every system. A package offered for
/// several systems is stored once and lists all of them in `database.xml`.
pub fn add_systems(
    repo: &mut Repository,
    systems: &[(String, TargetOs)],
    url: &str,
    status: &str,
    filter: &dyn Fn(&tu_catalog::Package) -> bool,
    r: &Reporter,
) -> Result<String, String> {
    let http = UreqHttp::new();
    r.line(format!("catalog: {url}, new packages get status {status}"));
    let (mut added, mut failed) = (0, 0);
    for (mtm, os) in systems {
        r.line(format!("{mtm} {}", os.catalog_name()));
        match repo.add_system(mtm, *os, url, filter, status, &http, &mut |l| r.line(format!("  {l}"))) {
            Ok(rep) => {
                for w in &rep.warnings {
                    r.line(format!("  warning: {w}"));
                }
                for p in &rep.problems {
                    r.line(format!("  problem: {p}"));
                }
                if !rep.added.is_empty() {
                    r.line(format!("  added: {}", rep.added.join(", ")));
                }
                if !rep.linked.is_empty() {
                    r.line(format!("  linked (already stored): {}", rep.linked.join(", ")));
                }
                r.line(format!(
                    "  {} added, {} linked, {} already present, {} failed",
                    rep.added.len(),
                    rep.linked.len(),
                    rep.unchanged,
                    rep.problems.len()
                ));
                added += rep.added.len();
                failed += rep.problems.len();
            }
            Err(e) => {
                r.line(format!("  problem: {e}"));
                failed += 1;
            }
        }
        repo.save()?;
    }
    Ok(format!("{added} package(s) added, {failed} problem(s)."))
}

fn prune(repo: &mut Repository, url: &str, r: &Reporter) -> Result<String, String> {
    let report = repo.find_obsolete(url, &UreqHttp::new());
    for f in &report.failed_systems {
        r.line(format!("problem: {f} (its packages were not judged)"));
    }
    let targets: Vec<String> = report
        .obsolete
        .iter()
        .filter(|id| repo.packages().iter().any(|p| &p.id == *id && p.status != "Archived"))
        .cloned()
        .collect();
    for id in &targets {
        r.line(format!("archive {id}"));
    }
    if targets.is_empty() {
        return Ok("Nothing to archive.".into());
    }
    let n = repo.set(&targets, Some("Archived"), None)?;
    repo.save()?;
    Ok(format!("{n} package(s) archived."))
}

fn package_list(app: &mut App, ui: &mut egui::Ui) {
    let tab = &mut app.repo;
    let Some(repo) = &tab.repo else { return };
    ui.horizontal(|ui| {
        ui.label("Filter");
        ui.add(egui::TextEdit::singleline(&mut tab.filter).hint_text("id, title, MTM, status").desired_width(220.0));
        ui.label("Severity");
        let label = if tab.severity_filter.is_empty() { "All" } else { tab.severity_filter.as_str() };
        egui::ComboBox::from_id_salt("list_severity").selected_text(label.to_string()).show_ui(ui, |ui| {
            ui.selectable_value(&mut tab.severity_filter, String::new(), "All");
            for s in SEVERITIES {
                ui.selectable_value(&mut tab.severity_filter, s.to_string(), s);
            }
        });
        ui.label("Machine type");
        let mtms = {
            let mut m: Vec<String> = repo.systems().into_iter().map(|(m, _)| m).collect();
            m.sort();
            m.dedup();
            m
        };
        let label = if tab.mtm_filter.is_empty() { "All" } else { tab.mtm_filter.as_str() };
        egui::ComboBox::from_id_salt("list_mtm").selected_text(label.to_string()).height(400.0).show_ui(ui, |ui| {
            ui.selectable_value(&mut tab.mtm_filter, String::new(), "All");
            for m in mtms {
                ui.selectable_value(&mut tab.mtm_filter, m.clone(), m);
            }
        });
        ui.label(format!("{} packages", repo.packages().len()));
    });
    let needle = tab.filter.trim().to_ascii_lowercase();
    let mut packages: Vec<_> = repo
        .packages()
        .iter()
        .filter(|p| tab.severity_filter.is_empty() || p.severity.eq_ignore_ascii_case(&tab.severity_filter))
        .filter(|p| tab.mtm_filter.is_empty() || p.systems.iter().any(|(m, _)| m.eq_ignore_ascii_case(&tab.mtm_filter)))
        .filter(|p| {
            needle.is_empty()
                || [&p.id, &p.description, &p.status, &p.kind, &p.version].iter().any(|s| s.to_ascii_lowercase().contains(&needle))
                || p.systems.iter().any(|(m, _)| m.to_ascii_lowercase().contains(&needle))
        })
        .collect();
    packages.sort_by(|a, b| a.id.cmp(&b.id));
    let mut clicked = None;
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        egui::Grid::new("repo_packages").striped(true).num_columns(8).spacing([10.0, 4.0]).show(ui, |ui| {
            for h in ["ID", "Version", "Status", "Severity", "Type", "Released", "Machine types", "Description"] {
                ui.strong(h);
            }
            ui.end_row();
            for p in packages {
                let selected = tab.selected.as_deref() == Some(p.id.as_str());
                if ui.selectable_label(selected, &p.id).clicked() {
                    clicked = Some(p.id.clone());
                }
                ui.label(&p.version);
                ui.label(&p.status);
                ui.label(&p.severity);
                ui.label(if p.kind.eq_ignore_ascii_case("Local") { "Custom" } else { "Lenovo" });
                ui.label(&p.release_date);
                let all: Vec<String> = p.systems.iter().map(|(m, o)| format!("{m} {o}")).collect();
                ui.label(crate::mtm_list(&p.systems)).on_hover_text(all.join("\n"));
                ui.label(&p.description);
                ui.end_row();
            }
        });
    });
    if let Some(id) = clicked {
        tab.select(Some(id));
    }
}

fn properties(app: &mut App, ui: &mut egui::Ui, busy: bool) {
    let tab = &mut app.repo;
    let Some(repo) = &tab.repo else { return };
    let Some(p) = tab.selected.as_ref().and_then(|id| repo.packages().iter().find(|p| &p.id == id)).cloned() else {
        return;
    };
    let custom = p.kind.eq_ignore_ascii_case("Local");
    ui.horizontal(|ui| {
        ui.heading(&p.id);
        if ui.small_button("x").clicked() {
            tab.selected = None;
        }
    });
    ui.label(&p.description);
    ui.add_space(6.0);
    egui::Grid::new("props").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
        ui.label("Version");
        ui.label(&p.version);
        ui.end_row();
        ui.label("Kind");
        ui.label(if custom { "Custom (Local)" } else { "Lenovo (Quest)" });
        ui.end_row();
        ui.label("Released");
        ui.label(&p.release_date);
        ui.end_row();
        ui.label("Size");
        ui.label(format!("{:.1} MB", p.size as f64 / 1_048_576.0));
        ui.end_row();
        ui.label("Descriptor");
        ui.monospace(&p.local_path);
        ui.end_row();
        ui.label("Status");
        egui::ComboBox::from_id_salt("prop_status").selected_text(&tab.edit_status).show_ui(ui, |ui| {
            for s in STATUSES {
                ui.selectable_value(&mut tab.edit_status, s.to_string(), s);
            }
        });
        ui.end_row();
        ui.label("Severity");
        egui::ComboBox::from_id_salt("prop_severity").selected_text(&tab.edit_severity).show_ui(ui, |ui| {
            for s in SEVERITIES {
                ui.selectable_value(&mut tab.edit_severity, s.to_string(), s);
            }
        });
        ui.end_row();
    });
    let changed = tab.edit_status != p.status || tab.edit_severity != p.severity;
    if ui.add_enabled(changed && !busy, crate::primary("Apply", changed && !busy)).clicked() {
        let (status, severity) = (tab.edit_status.clone(), tab.edit_severity.clone());
        let id = p.id.clone();
        spawn_repo_job(app, ui.ctx(), "Saving", move |repo, _| {
            repo.set(std::slice::from_ref(&id), Some(&status), Some(&severity))?;
            repo.save()?;
            Ok(format!("{id}: status {status}, severity {severity}."))
        });
        return;
    }

    ui.add_space(8.0);
    ui.strong(format!("Systems ({})", p.systems.len()));
    egui::ScrollArea::vertical().id_salt("systems").max_height(140.0).show(ui, |ui| {
        for (m, o) in &p.systems {
            ui.label(format!("{m}  {o}"));
        }
    });
    ui.add_space(8.0);
    ui.separator();

    if custom {
        ui.horizontal(|ui| {
            if ui.add_enabled(!busy, egui::Button::new("Edit package...")).clicked() {
                let tab = &mut app.repo;
                if let Some(repo) = &tab.repo {
                    match load_spec(repo, &p) {
                        Ok(spec) => tab.wizard = Some(Wizard::new(spec, true)),
                        Err(e) => app.status = format!("Cannot edit {}: {e}", p.id),
                    }
                }
            }
            let tp = app.settings.signing_thumbprint.trim().to_string();
            let sign = ui.add_enabled(!busy && !tp.is_empty(), egui::Button::new("Sign"));
            let sign = sign.on_disabled_hover_text("Set the signing certificate thumbprint in Settings.");
            if sign.clicked() {
                let id = p.id.clone();
                spawn_repo_job(app, ui.ctx(), "Signing", move |repo, _| sign_packages(repo, &[id], &tp));
            }
        });
    }
    let tab = &mut app.repo;
    if !tab.confirm_remove {
        if ui.add_enabled(!busy, egui::Button::new("Remove from repository...")).clicked() {
            tab.confirm_remove = true;
        }
    } else {
        ui.colored_label(ui.visuals().warn_fg_color, format!("Delete {} and its folder?", p.id));
        ui.horizontal(|ui| {
            if ui.add(crate::danger("Delete")).clicked() {
                let id = p.id.clone();
                app.repo.selected = None;
                spawn_repo_job(app, ui.ctx(), "Removing", move |repo, _| {
                    repo.remove(std::slice::from_ref(&id))?;
                    repo.save()?;
                    Ok(format!("{id} removed."))
                });
            }
            if ui.button("Cancel").clicked() {
                app.repo.confirm_remove = false;
            }
        });
    }
}

fn load_spec(repo: &Repository, p: &tu_repo::DbPackage) -> Result<CustomPackage, String> {
    let file = repo.descriptor_path(p);
    let bytes = std::fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    let pkg = tu_catalog::parse_package_unverified(&bytes).map_err(|e| e.to_string())?;
    let dir = file.parent().map(PathBuf::from).unwrap_or_default();
    CustomPackage::from_package(&pkg, &dir, &p.systems)
}

/// Signs custom packages with the certificate from CurrentUser\My.
pub fn sign_packages(repo: &mut Repository, ids: &[String], thumbprint: &str) -> Result<String, String> {
    let cert = tu_platform::StoreCertificate::open(thumbprint)?;
    let der = cert.der();
    let n = repo.sign(ids, &der, &|d| cert.sign_sha256(d))?;
    Ok(format!(
        "{n} package(s) signed. Clients need trusted_signers = [\"{}\"] for this repository.",
        tu_catalog::cert_thumbprint(&der)
    ))
}
