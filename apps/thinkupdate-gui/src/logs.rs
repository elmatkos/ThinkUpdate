//! Logs tab: scan/install, repository and BIOS logs.

use crate::App;
use eframe::egui;
use std::path::PathBuf;
use tu_app::oplog::{self, Category};

#[derive(Default)]
pub struct LogsTab {
    category: Category,
    /// `None` until (re)loaded.
    files: Option<Vec<PathBuf>>,
    selected: Option<PathBuf>,
    text: String,
    filter: String,
}

impl LogsTab {
    /// Forget the file list, so it is read again when the tab is shown.
    pub fn reload(&mut self) {
        self.files = None;
    }

    fn open(&mut self, file: PathBuf) {
        self.text = std::fs::read(&file)
            .map(|b| String::from_utf8_lossy(&b).replace('\r', ""))
            .unwrap_or_else(|e| format!("{}: {e}", file.display()));
        self.selected = Some(file);
    }
}

/// Lines shown for `needle`. Update logs are filtered by block (one package with
/// its whole rule trace), the others line by line.
fn matching<'a>(text: &'a str, needle: &str, by_block: bool) -> Vec<&'a str> {
    let hit = |s: &str| s.to_ascii_lowercase().contains(needle);
    if needle.is_empty() {
        text.lines().collect()
    } else if by_block {
        text.split("\n\n").filter(|b| hit(b)).flat_map(|b| b.lines().chain([""])).collect()
    } else {
        text.lines().filter(|l| hit(l)).collect()
    }
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let data_dir = tu_app::Config::load(app.config_path().as_deref()).unwrap_or_default().0.data_dir();
    let tab = &mut app.logs;
    ui.horizontal(|ui| {
        for c in Category::ALL {
            if ui.selectable_value(&mut tab.category, c, c.name()).changed() {
                tab.files = None;
                tab.selected = None;
                tab.text.clear();
            }
        }
        ui.separator();
        if ui.button("Reload").clicked() {
            tab.files = None;
        }
        if ui.button("Open folder").clicked() {
            let dir = tab.category.dir(&data_dir);
            let _ = std::fs::create_dir_all(&dir);
            let _ = std::process::Command::new("explorer.exe").arg(dir).spawn();
        }
        if ui.add_enabled(tab.selected.is_some(), egui::Button::new("Copy")).clicked() {
            ui.ctx().copy_text(tab.text.clone());
        }
        ui.label("Filter");
        let hint = if tab.category == Category::Updates { "package id, status, title" } else { "text" };
        ui.add(egui::TextEdit::singleline(&mut tab.filter).hint_text(hint).desired_width(220.0));
    });
    ui.separator();

    if tab.files.is_none() {
        let files = oplog::list(&data_dir, tab.category);
        match tab.selected.clone().filter(|s| files.contains(s)).or_else(|| files.first().cloned()) {
            Some(f) => tab.open(f),
            None => {
                tab.selected = None;
                tab.text.clear();
            }
        }
        tab.files = Some(files);
    }
    let mut clicked = None;
    egui::Panel::left("log_files").resizable(true).default_size(260.0).show(ui, |ui| {
        egui::ScrollArea::vertical().id_salt("log_list").auto_shrink([false, false]).show(ui, |ui| {
            let files = tab.files.as_deref().unwrap_or_default();
            if files.is_empty() {
                ui.label("No logs yet.");
            }
            for f in files {
                let name = f.file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                if ui.selectable_label(tab.selected.as_ref() == Some(f), name).clicked() {
                    clicked = Some(f.clone());
                }
            }
        });
    });
    if let Some(f) = clicked {
        tab.open(f);
    }

    let lines = matching(&tab.text, &tab.filter.trim().to_ascii_lowercase(), tab.category == Category::Updates);
    let height = ui.text_style_height(&egui::TextStyle::Monospace);
    egui::ScrollArea::both().id_salt("log_text").auto_shrink([false, false]).show_rows(ui, height, lines.len(), |ui, rows| {
        for l in &lines[rows] {
            ui.add(egui::Label::new(egui::RichText::new(*l).monospace()).extend());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::matching;

    #[test]
    fn filters_by_block_or_line() {
        let text = "head\n\n[aaa] one\n  x(True)\n\n[bbb] two\n  y(False)\n";
        assert_eq!(matching(text, "bbb", true), ["[bbb] two", "  y(False)", ""]);
        assert_eq!(matching(text, "bbb", false), ["[bbb] two"]);
        assert_eq!(matching(text, "", true).len(), 7);
    }
}
