//! Punto de entrada. El día a día es el panel; la terminal solo arranca el proceso.

use std::sync::Arc;

use clap::{Parser, Subcommand};

use wifi_zero::paths;
use wifi_zero::App;

#[derive(Parser)]
#[command(name = "wifi-zero", version = wifi_zero::VERSION, about = "Vigilancia de tu red local")]
struct Cli {
    /// Abre el panel sin arrancar el monitor.
    #[arg(long, global = true)]
    no_monitor: bool,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Escribe data/reports/resumen-YYYY-MM-DD.md
    Report {
        /// `hoy` (defecto) o `ayer`
        day: Option<String>,
    },
    /// Copia WAL-safe de data/wifi.db
    Backup,
    /// Chequeos de salud (interfaz, base, panel, monitor)
    Check,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let base = paths::base_dir();
    paths::ensure_dirs(&base)?;
    let app = App::new(base)?;
    init_tracing(&app);

    match cli.cmd {
        Some(Cmd::Report { day }) => {
            let day = day.unwrap_or_else(|| "hoy".into());
            let path = wifi_zero::report::write_report(&app.db, &app.base, &day)?;
            println!("reporte: {}", path.display());
        }
        Some(Cmd::Backup) => {
            let r = wifi_zero::checks::make_backup(&app.db, &app.base);
            println!("{}", serde_json::to_string_pretty(&r)?);
            if r.get("ok").and_then(|v| v.as_bool()) != Some(true) {
                std::process::exit(1);
            }
        }
        Some(Cmd::Check) => {
            let port = app.config().panel_port();
            let r = wifi_zero::checks::run_checks(&app, port);
            let ok = r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            if let Some(checks) = r.get("checks").and_then(|v| v.as_array()) {
                for c in checks {
                    let name = c.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                    let good = c.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                    let opt = c.get("optional").and_then(|v| v.as_bool()).unwrap_or(false);
                    let detail = c.get("detail").and_then(|v| v.as_str()).unwrap_or("");
                    let mark = if good {
                        "ok"
                    } else if opt {
                        "skip"
                    } else {
                        "FAIL"
                    };
                    println!("  [{mark}] {name} — {detail}");
                }
            }
            println!(
                "== {} ==",
                r.get("summary").and_then(|v| v.as_str()).unwrap_or("")
            );
            if !ok {
                std::process::exit(1);
            }
        }
        None => {
            let issues = app.config().validar();
            let soft: Vec<_> = issues
                .into_iter()
                .filter(|i| !i.to_lowercase().contains("password"))
                .collect();
            if !soft.is_empty() {
                eprintln!("config inválida: {soft:?}");
                std::process::exit(1);
            }
            if !cli.no_monitor && !app.config().setup_needed() {
                wifi_zero::supervisor::start_monitor(&app);
                tracing::info!("monitor auto-start");
            } else {
                tracing::info!("solo panel (setup pendiente o --no-monitor)");
            }
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(wifi_zero::http::serve(app))?;
        }
    }
    Ok(())
}

fn init_tracing(app: &Arc<App>) {
    use tracing_subscriber::prelude::*;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let fmt = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_target(true);
    tracing_subscriber::registry()
        .with(filter)
        .with(fmt)
        .with(app.logs.layer())
        .init();
}
