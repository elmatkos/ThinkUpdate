//! Custom package wizard (new package or edit of an existing custom package).

use crate::{App, Msg, parse_mtms};
use eframe::egui;
use std::path::PathBuf;
use tu_catalog::Severity;
use tu_repo::TargetOs;
use tu_retriever::{CustomPackage, Detection, Repository, STATUSES};

const STEPS: [&str; 5] = ["General", "Files", "Install & detection", "Systems", "Finish"];

#[derive(PartialEq, Eq, Clone, Copy)]
enum DetectKind {
    None,
    RegistryVersion,
    FileVersion,
    FileExists,
    RegistryKey,
}

pub struct Wizard {
    step: usize,
    editing: bool,
    spec: CustomPackage,
    codes: String,
    extract: String,
    detect: DetectKind,
    /// Registry key or file path, depending on `detect`.
    detect_path: String,
    detect_value: String,
    detect_version: String,
    mtms: String,
    win10: bool,
    win11: bool,
    status: String,
    sign: bool,
    errors: Vec<String>,
}

impl Wizard {
    pub fn new(mut spec: CustomPackage, editing: bool) -> Self {
        if spec.release_date.is_empty() {
            spec.release_date = today();
        }
        let (detect, detect_path, detect_value, detect_version) = match &spec.detection {
            Detection::None => (DetectKind::None, String::new(), String::new(), String::new()),
            Detection::RegistryVersion { key, value_name, min_version } => {
                (DetectKind::RegistryVersion, key.clone(), value_name.clone(), min_version.clone())
            }
            Detection::FileVersion { file, min_version } => {
                (DetectKind::FileVersion, file.clone(), String::new(), min_version.clone())
            }
            Detection::FileExists(f) => (DetectKind::FileExists, f.clone(), String::new(), String::new()),
            Detection::RegistryKey(k) => (DetectKind::RegistryKey, k.clone(), String::new(), String::new()),
        };
        let mut mtms: Vec<String> = spec.systems.iter().map(|(m, _)| m.clone()).collect();
        mtms.dedup();
        Self {
            step: 0,
            editing,
            codes: spec.success_codes.iter().map(i64::to_string).collect::<Vec<_>>().join(","),
            extract: spec.extract_command.clone().unwrap_or_default(),
            detect,
            detect_path,
            detect_value,
            detect_version,
            mtms: mtms.join(", "),
            win10: spec.systems.iter().any(|(_, o)| *o == TargetOs::Win10),
            win11: spec.systems.is_empty() || spec.systems.iter().any(|(_, o)| *o == TargetOs::Win11),
            status: "Test".into(),
            sign: true,
            errors: Vec::new(),
            spec,
        }
    }

    /// Specification with the text fields applied; errors are collected.
    fn build(&self) -> (CustomPackage, Vec<String>) {
        let mut spec = self.spec.clone();
        let mut errors = Vec::new();
        spec.success_codes = match self.codes.split(',').map(|c| c.trim().parse::<i64>()).collect::<Result<Vec<_>, _>>() {
            Ok(c) => c,
            Err(_) => {
                errors.push("success codes: comma-separated numbers, e.g. 0,3010".into());
                Vec::new()
            }
        };
        spec.extract_command = Some(self.extract.trim().to_string()).filter(|s| !s.is_empty());
        let (p, v, ver) = (self.detect_path.trim().to_string(), self.detect_value.trim().to_string(), self.detect_version.trim().to_string());
        spec.detection = match self.detect {
            DetectKind::None => Detection::None,
            DetectKind::RegistryVersion => Detection::RegistryVersion { key: p, value_name: v, min_version: ver },
            DetectKind::FileVersion => Detection::FileVersion { file: p, min_version: ver },
            DetectKind::FileExists => Detection::FileExists(p),
            DetectKind::RegistryKey => Detection::RegistryKey(p),
        };
        let oses: Vec<TargetOs> =
            [(self.win11, TargetOs::Win11), (self.win10, TargetOs::Win10)].into_iter().filter_map(|(on, o)| on.then_some(o)).collect();
        spec.systems = match parse_mtms(&self.mtms) {
            Ok(m) => m.iter().flat_map(|m| oses.iter().map(|o| (m.clone(), *o))).collect(),
            Err(e) => {
                errors.push(e);
                Vec::new()
            }
        };
        errors.extend(spec.validate());
        (spec, errors)
    }
}

fn today() -> String {
    // Days since 1970-01-01 -> civil date (Howard Hinnant's algorithm).
    let days = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() / 86_400).unwrap_or(0) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

pub fn show(app: &mut App, ctx: &egui::Context) {
    let Some(w) = &mut app.repo.wizard else { return };
    let mut open = true;
    let mut finish = None;
    let title = if w.editing { format!("Edit custom package {}", w.spec.id) } else { "New custom package".into() };
    egui::Window::new(title).open(&mut open).collapsible(false).default_size([620.0, 440.0]).show(ctx, |ui| {
        ui.horizontal(|ui| {
            for (i, s) in STEPS.iter().enumerate() {
                if ui.selectable_label(w.step == i, format!("{}. {s}", i + 1)).clicked() {
                    w.step = i;
                }
            }
        });
        ui.separator();
        match w.step {
            0 => general(w, ui),
            1 => files(w, ui),
            2 => install(w, ui),
            3 => systems(w, ui),
            _ => finish = summary(w, ui, &app.settings.signing_thumbprint),
        }
        ui.separator();
        ui.horizontal(|ui| {
            if ui.add_enabled(w.step > 0, egui::Button::new("< Back")).clicked() {
                w.step -= 1;
            }
            let next = w.step + 1 < STEPS.len();
            if ui.add_enabled(next, crate::primary("Next >", next)).clicked() {
                w.step += 1;
            }
        });
    });
    if let Some((spec, status, sign)) = finish {
        app.repo.wizard = None;
        let path = PathBuf::from(app.repo.path.trim());
        let tp = app.settings.signing_thumbprint.trim().to_string();
        app.worker.spawn(ctx, "Saving custom package", move |r| {
            Msg::RepoChanged((|| {
                let mut repo = Repository::open(&path)?;
                repo.add_custom(&spec, &status)?;
                repo.save()?;
                r.line(format!("{} written to {}", spec.id, path.display()));
                if sign {
                    let msg = crate::repo::sign_packages(&mut repo, std::slice::from_ref(&spec.id), &tp)?;
                    r.line(&msg);
                    return Ok(msg);
                }
                Ok(format!("{} saved (unsigned).", spec.id))
            })())
        });
    } else if !open {
        app.repo.wizard = None;
    }
}

fn general(w: &mut Wizard, ui: &mut egui::Ui) {
    egui::Grid::new("w_general").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
        ui.label("Package id");
        ui.add_enabled(!w.editing, egui::TextEdit::singleline(&mut w.spec.id).hint_text("mytool_2_1"));
        ui.end_row();
        ui.label("Title");
        ui.text_edit_singleline(&mut w.spec.title);
        ui.end_row();
        ui.label("Version");
        ui.text_edit_singleline(&mut w.spec.version);
        ui.end_row();
        ui.label("Vendor");
        ui.text_edit_singleline(&mut w.spec.vendor);
        ui.end_row();
        ui.label("Release date");
        ui.add(egui::TextEdit::singleline(&mut w.spec.release_date).hint_text("YYYY-MM-DD"));
        ui.end_row();
        ui.label("Type");
        egui::ComboBox::from_id_salt("w_type").selected_text(tu_app::package_type_name(w.spec.package_type)).show_ui(ui, |ui| {
            for t in 1..=4u8 {
                ui.selectable_value(&mut w.spec.package_type, t, tu_app::package_type_name(t));
            }
        });
        ui.end_row();
        ui.label("Severity");
        egui::ComboBox::from_id_salt("w_sev").selected_text(tu_app::severity_name(w.spec.severity)).show_ui(ui, |ui| {
            for s in [Severity::Critical, Severity::Recommended, Severity::Optional] {
                ui.selectable_value(&mut w.spec.severity, s, tu_app::severity_name(s));
            }
        });
        ui.end_row();
        ui.label("Reboot");
        egui::ComboBox::from_id_salt("w_reboot").selected_text(reboot_name(w.spec.reboot)).show_ui(ui, |ui| {
            for r in [0u8, 3, 1, 4, 5] {
                ui.selectable_value(&mut w.spec.reboot, r, reboot_name(r));
            }
        });
        ui.end_row();
    });
}

fn reboot_name(r: u8) -> &'static str {
    match r {
        0 => "0 - no restart",
        1 => "1 - package restarts itself",
        3 => "3 - restart required (ThinkUpdate restarts)",
        4 => "4 - package shuts down",
        5 => "5 - delayed forced restart (BIOS/firmware)",
        _ => "?",
    }
}

fn files(w: &mut Wizard, ui: &mut egui::Ui) {
    ui.label("Files copied into the package folder. Their SHA-256 hashes are pinned in the descriptor.");
    if ui.button("Add files...").clicked()
        && let Some(files) = rfd::FileDialog::new().pick_files()
    {
        for f in files {
            if !w.spec.files.contains(&f) {
                w.spec.files.push(f);
            }
        }
    }
    let mut remove = None;
    egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
        for (i, f) in w.spec.files.iter().enumerate() {
            ui.horizontal(|ui| {
                if ui.small_button("Remove").clicked() {
                    remove = Some(i);
                }
                let size = std::fs::metadata(f).map(|m| format!("{:.1} MB", m.len() as f64 / 1_048_576.0)).unwrap_or_else(|_| "missing".into());
                ui.monospace(f.display().to_string());
                ui.label(size);
            });
        }
    });
    if let Some(i) = remove {
        w.spec.files.remove(i);
    }
}

fn install(w: &mut Wizard, ui: &mut egui::Ui) {
    ui.label("%PACKAGEPATH% is the folder with the package files on the client.");
    egui::Grid::new("w_install").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
        ui.label("Extract command");
        ui.add(egui::TextEdit::singleline(&mut w.extract).hint_text("optional").desired_width(420.0));
        ui.end_row();
        ui.label("Install command");
        let hint = w.spec.files.first().and_then(|f| f.file_name()).map(|n| format!("%PACKAGEPATH%\\{} /S", n.to_string_lossy())).unwrap_or_default();
        ui.add(egui::TextEdit::singleline(&mut w.spec.install_command).hint_text(hint).desired_width(420.0));
        ui.end_row();
        ui.label("Success exit codes");
        ui.text_edit_singleline(&mut w.codes);
        ui.end_row();
    });
    ui.add_space(8.0);
    ui.strong("Already installed when");
    for (k, label) in [
        (DetectKind::None, "never (always offered)"),
        (DetectKind::RegistryVersion, "registry value has at least version"),
        (DetectKind::FileVersion, "file version is at least"),
        (DetectKind::FileExists, "file exists"),
        (DetectKind::RegistryKey, "registry key exists"),
    ] {
        ui.radio_value(&mut w.detect, k, label);
    }
    egui::Grid::new("w_detect").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| match w.detect {
        DetectKind::None => {}
        DetectKind::RegistryVersion => {
            ui.label("Key");
            ui.add(egui::TextEdit::singleline(&mut w.detect_path).hint_text("HKEY_LOCAL_MACHINE\\SOFTWARE\\Vendor\\Tool").desired_width(420.0));
            ui.end_row();
            ui.label("Value name");
            ui.add(egui::TextEdit::singleline(&mut w.detect_value).hint_text("DisplayVersion"));
            ui.end_row();
            ui.label("Minimum version");
            ui.text_edit_singleline(&mut w.detect_version);
            ui.end_row();
        }
        DetectKind::FileVersion => {
            ui.label("File");
            ui.add(egui::TextEdit::singleline(&mut w.detect_path).hint_text("%PROGRAMFILES%\\Vendor\\tool.exe").desired_width(420.0));
            ui.end_row();
            ui.label("Minimum version");
            ui.text_edit_singleline(&mut w.detect_version);
            ui.end_row();
        }
        DetectKind::FileExists | DetectKind::RegistryKey => {
            ui.label("Path");
            ui.add(egui::TextEdit::singleline(&mut w.detect_path).desired_width(420.0));
            ui.end_row();
        }
    });
}

fn systems(w: &mut Wizard, ui: &mut egui::Ui) {
    ui.label("Machine types (first four characters of the MTM) the package is offered for:");
    ui.add(egui::TextEdit::multiline(&mut w.mtms).hint_text("21V8, 20KH, 30E0").desired_rows(3).desired_width(420.0));
    ui.horizontal(|ui| {
        ui.checkbox(&mut w.win11, "Windows 11");
        ui.checkbox(&mut w.win10, "Windows 10");
    });
}

/// Returns the package to save when Finish is pressed and the input is valid.
fn summary(w: &mut Wizard, ui: &mut egui::Ui, thumbprint: &str) -> Option<(CustomPackage, String, bool)> {
    let (spec, errors) = w.build();
    w.errors = errors;
    if !w.editing {
        ui.horizontal(|ui| {
            ui.label("Status in the repository");
            egui::ComboBox::from_id_salt("w_status").selected_text(&w.status).show_ui(ui, |ui| {
                for s in STATUSES {
                    ui.selectable_value(&mut w.status, s.to_string(), s);
                }
            });
        });
    }
    let can_sign = !thumbprint.trim().is_empty();
    ui.add_enabled(can_sign, egui::Checkbox::new(&mut w.sign, "Sign with my certificate"))
        .on_disabled_hover_text("Set the signing certificate thumbprint in Settings.");
    if !can_sign || !w.sign {
        ui.colored_label(
            ui.visuals().warn_fg_color,
            "Unsigned custom packages are used only by clients with allow_unsigned_local = true.",
        );
    }
    ui.add_space(6.0);
    if w.errors.is_empty() {
        ui.label(format!(
            "{} {} - {} file(s), {} system(s), reboot {}",
            spec.id,
            spec.version,
            spec.files.len(),
            spec.systems.len(),
            spec.reboot
        ));
    } else {
        for e in &w.errors {
            ui.colored_label(ui.visuals().error_fg_color, e);
        }
    }
    let ok = w.errors.is_empty();
    (ui.add_enabled(ok, crate::primary("Finish", ok)).clicked()).then(|| (spec, w.status.clone(), w.sign && can_sign))
}
