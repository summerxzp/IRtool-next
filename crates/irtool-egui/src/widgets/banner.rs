use eframe::egui;

use crate::design::{
    fonts,
    icon::{self, Icon},
    theme as dtheme,
    widgets as dwidgets,
};

/// Render an error banner. Returns true if the close button was clicked.
///
/// Usage:
/// ```ignore
/// if let Some(ref err) = self.last_error {
///     let err = err.clone();
///     if crate::widgets::banner::error_banner(ui, &err) {
///         self.last_error = None;
///     }
/// }
/// ui.add_space(4.0);
/// ```
pub fn error_banner(ui: &mut egui::Ui, error: &str) -> bool {
    let pal = dtheme::palette();
    let mut close_clicked = false;
    egui::Frame::new()
        .fill(pal.danger.bg)
        .stroke(egui::Stroke::new(1.0, pal.danger.border))
        .inner_margin(egui::Margin::symmetric(10, 6))
        .corner_radius(6.0)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (ir, _) = ui.allocate_exact_size(egui::Vec2::splat(14.0), egui::Sense::hover());
                icon::draw(ui, Icon::Bell, ir.center(), 13.0, pal.danger.fg);
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(error)
                            .font(fonts::caption())
                            .color(pal.danger.fg),
                    )
                    .wrap(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let close_tip = rust_i18n::t!("common.close");
                    if dwidgets::icon_button(ui, Icon::X, close_tip.as_ref(), false, &pal).clicked()
                    {
                        close_clicked = true;
                    }
                });
            });
        });
    close_clicked
}
