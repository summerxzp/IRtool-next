#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if irtool_egui::uac::maybe_relaunch_elevated() {
        return;
    }
    irtool_egui::run(irtool_egui::StartupMode::Normal);
}
