use anyhow::{anyhow, Result};
use twobsecret::App;

fn main() -> Result<()> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = twobsecret::run_cli(&argv) {
        std::process::exit(code);
    }
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("2BSecret")
            .with_inner_size([1000.0, 780.0])
            .with_min_inner_size([760.0, 520.0]),
        ..Default::default()
    };
    let start = twobsecret::startup_path(&argv);
    eframe::run_native(
        "2BSecret",
        options,
        Box::new(move |_cc| {
            let app = App::default();
            Box::new(match start {
                Some(p) => app.with_selected_file(p),
                None => app,
            })
        }),
    )
    .map_err(|e| anyhow!(e.to_string()))?;
    Ok(())
}
