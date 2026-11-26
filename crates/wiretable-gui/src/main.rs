mod app;
mod icons;
mod system;
mod theme;
mod types;
mod updater;
mod views;

use app::WireTableApp;
use eframe::egui;
use std::sync::Arc;

fn main() -> eframe::Result<()> {
    tracing_subscriber::fmt::init();

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("WireTable — WireGuard Split Tunneling")
            .with_icon(Arc::new(icons::app_window_icon()))
            .with_inner_size([1060.0, 680.0])
            .with_min_inner_size([800.0, 520.0]),
        ..Default::default()
    };

    eframe::run_native(
        "WireTable",
        native_options,
        Box::new(|cc| Ok(Box::new(WireTableApp::new(cc)))),
    )
}
