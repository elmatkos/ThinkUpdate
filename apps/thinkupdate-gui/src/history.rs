//! History tab: packages installed by ThinkUpdate.

use crate::{App, Msg};
use eframe::egui;
use tu_install::history::Record;

#[derive(Default)]
pub struct HistoryTab {
    records: Option<Vec<Record>>,
}

impl HistoryTab {
    pub fn on_data(&mut self, r: Result<Vec<Record>, String>) -> String {
        match r {
            Ok(mut list) => {
                list.reverse();
                let n = list.len();
                self.records = Some(list);
                format!("{n} history record(s).")
            }
            Err(e) => format!("History: {e}"),
        }
    }
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let busy = app.worker.busy.is_some();
    if ui.add_enabled(!busy, egui::Button::new("Reload")).clicked() || (app.history.records.is_none() && !busy) {
        let config = app.config_path();
        app.worker.spawn(ui.ctx(), "Reading history", move |_| {
            Msg::History(tu_app::Config::load(config.as_deref()).and_then(|(c, _)| {
                tu_install::history::read(&c.data_dir().join(tu_app::HISTORY_FILE)).map(|(r, _)| r)
            }))
        });
    }
    let Some(records) = &app.history.records else { return };
    if records.is_empty() {
        ui.label("Nothing installed by ThinkUpdate yet.");
        return;
    }
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        egui::Grid::new("history").striped(true).num_columns(6).spacing([12.0, 4.0]).show(ui, |ui| {
            for h in ["Time (UTC)", "Result", "Exit", "ID", "Version", "Title"] {
                ui.strong(h);
            }
            ui.end_row();
            for r in records {
                ui.label(&r.time_utc);
                ui.label(&r.result);
                ui.label(r.exit_code.map_or("-".into(), |c| c.to_string()));
                ui.label(&r.package_id);
                ui.label(&r.version);
                let title = ui.label(&r.title);
                if let Some(d) = &r.detail {
                    title.on_hover_text(d);
                }
                ui.end_row();
            }
        });
    });
}
