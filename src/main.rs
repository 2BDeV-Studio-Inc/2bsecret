use anyhow::{anyhow, Result};
use twobsecret::App;

fn main() -> Result<()> {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("2BSecret")
            .with_inner_size([1000.0, 780.0])
            .with_min_inner_size([760.0, 520.0]),
        ..Default::default()
    };
    eframe::run_native(
        "2BSecret",
        options,
        Box::new(|_cc| Box::new(App::default())),
    )
    .map_err(|e| anyhow!(e.to_string()))?;
    Ok(())
}
