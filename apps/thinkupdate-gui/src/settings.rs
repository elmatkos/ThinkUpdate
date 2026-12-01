//! GUI preferences (%APPDATA%\ThinkUpdate\gui.txt) and the Settings tab.

use crate::App;
use eframe::egui;
use std::path::PathBuf;

#[derive(Default)]
pub struct Settings {
    /// Configuration file; `None` = thinkupdate.toml next to the executable.
    pub config_path: Option<PathBuf>,
    pub repo_path: String,
    /// SHA-1 thumbprint of the code-signing certificate for custom packages.
    pub signing_thumbprint: String,
    /// "dark", "light" or empty (follow the system).
    pub theme: String,
}

fn file() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("ThinkUpdate").join("gui.txt"))
}

impl Settings {
    pub fn load() -> Self {
        let mut s = Self::default();
        let Some(text) = file().and_then(|f| std::fs::read_to_string(f).ok()) else { return s };
        for line in text.lines() {
            match line.split_once('=') {
                Some(("config", v)) if !v.is_empty() => s.config_path = Some(PathBuf::from(v)),
                Some(("repo", v)) => s.repo_path = v.to_string(),
                Some(("thumbprint", v)) => s.signing_thumbprint = v.to_string(),
                Some(("theme", v)) => s.theme = v.to_string(),
                _ => {}
            }
        }
        s
    }

    /// Applies the saved theme (none saved: follow the system).
    pub fn apply_theme(&self, ctx: &egui::Context) {
        match self.theme.as_str() {
            "dark" => ctx.set_theme(egui::Theme::Dark),
            "light" => ctx.set_theme(egui::Theme::Light),
            _ => {}
        }
    }

    pub fn save(&self) {
        let Some(f) = file() else { return };
        if let Some(dir) = f.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let config = self.config_path.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
        let _ = std::fs::write(
            f,
            format!(
                "config={config}\nrepo={}\nthumbprint={}\ntheme={}\n",
                self.repo_path, self.signing_thumbprint, self.theme
            ),
        );
    }
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    ui.heading("Settings");
    ui.add_space(8.0);
    let loaded = tu_app::Config::load(app.settings.config_path.as_deref());
    egui::Grid::new("settings").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
        ui.label("Configuration file");
        ui.horizontal(|ui| {
            match &loaded {
                Ok((_, Some(p))) => ui.monospace(p.display().to_string()),
                Ok((_, None)) => ui.label("(none: Lenovo online catalog)"),
                Err(e) => ui.colored_label(ui.visuals().error_fg_color, e),
            };
            if ui.button("Choose...").clicked()
                && let Some(p) = rfd::FileDialog::new().add_filter("TOML", &["toml"]).pick_file()
            {
                app.settings.config_path = Some(p);
                app.settings.save();
            }
            if app.settings.config_path.is_some() && ui.button("Use default").clicked() {
                app.settings.config_path = None;
                app.settings.save();
            }
        });
        ui.end_row();

        if let Ok((config, _)) = &loaded {
            ui.label("Repositories");
            ui.vertical(|ui| {
                for s in config.sources() {
                    ui.monospace(s.describe());
                }
            });
            ui.end_row();
            ui.label("Data folder");
            ui.monospace(config.data_dir().display().to_string());
            ui.end_row();
        }

        ui.label("Signing certificate");
        ui.horizontal(|ui| {
            if ui.text_edit_singleline(&mut app.settings.signing_thumbprint).lost_focus() {
                app.settings.save();
            }
            ui.label("SHA-1 thumbprint in CurrentUser\\My");
        });
        ui.end_row();
    });
    ui.add_space(12.0);
    ui.label("Edit the configuration file to add repositories, trusted_signers or allow_unsigned_local.");
}
