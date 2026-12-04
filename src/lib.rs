//! wifi-zero — vigilancia de la LAN propia.
//!
//! El binario es el cerebro (Pi o PC). El teléfono solo abre el panel en `panel/`.
//!
//! ```text
//! main.rs          CLI: servir, informe, copia, chequeos
//! supervisor.rs    vida del monitor (hilo) y estado que ve el panel
//! monitor.rs       bucle LAN / Wi-Fi, silencio de reglas, batería
//! scanner/         adquisición: ARP+TCP y, si existe, Termux:API
//! rules.rs         alertas con cooldown
//! threat.rs        puntuación 0–100
//! db.rs            SQLite y migraciones
//! config.rs        config.json
//! auth.rs          scrypt + tokens HMAC (compatibles con v4)
//! http/            API, SSE, estáticos, gráficos
//! notify.rs        ntfy / Telegram / Termux
//! checks.rs        salud y backup
//! report.rs        resumen del día
//! ```

pub mod auth;
pub mod checks;
pub mod config;
pub mod db;
pub mod http;
pub mod logbuf;
pub mod monitor;
pub mod notify;
pub mod paths;
pub mod report;
pub mod rules;
pub mod runtime;
pub mod scanner;
pub mod supervisor;
pub mod threat;

pub const VERSION: &str = "5.0.0";

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;

use tokio::sync::broadcast;

use crate::config::Config;
use crate::db::Db;

/// Estado compartido del proceso: configuración, base y control del monitor.
pub struct App {
    pub base: std::path::PathBuf,
    pub db: Db,
    pub cfg: RwLock<Config>,
    pub mon: Mutex<MonCtl>,
    pub sse: broadcast::Sender<String>,
    pub login: Mutex<HashMap<String, (u32, i64)>>,
    pub logs: logbuf::LogBuf,
    pub cfg_generation: Mutex<u64>,
}

pub struct MonCtl {
    pub stop: Arc<AtomicBool>,
    pub pause: Arc<AtomicBool>,
    pub join: Option<JoinHandle<()>>,
    pub live: Arc<Live>,
}

pub struct Live {
    pub mode: Mutex<String>,
    pub started_at: Mutex<Option<i64>>,
    pub last_error: Mutex<Option<String>>,
    pub connection: Mutex<serde_json::Value>,
    pub manual_pause: AtomicBool,
}

impl App {
    pub fn new(base: std::path::PathBuf) -> anyhow::Result<Arc<Self>> {
        let cfg = Config::load(base.join("config.json"))?;
        let db = Db::open(&base.join("data").join("wifi.db"))?;
        let (sse, _) = broadcast::channel(64);
        let app = Arc::new(Self {
            base,
            db,
            cfg: RwLock::new(cfg),
            mon: Mutex::new(MonCtl {
                stop: Arc::new(AtomicBool::new(false)),
                pause: Arc::new(AtomicBool::new(false)),
                join: None,
                live: Arc::new(Live {
                    mode: Mutex::new("stopped".into()),
                    started_at: Mutex::new(None),
                    last_error: Mutex::new(None),
                    connection: Mutex::new(serde_json::Value::Null),
                    manual_pause: AtomicBool::new(false),
                }),
            }),
            sse,
            login: Mutex::new(HashMap::new()),
            logs: logbuf::LogBuf::new(),
            cfg_generation: Mutex::new(0),
        });
        Ok(app)
    }

    pub fn config(&self) -> Config {
        self.cfg.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn reload_config(&self) -> anyhow::Result<Config> {
        let cfg = Config::load(self.base.join("config.json"))?;
        *self.cfg.write().unwrap_or_else(|e| e.into_inner()) = cfg.clone();
        let mut g = self
            .cfg_generation
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *g = g.saturating_add(1);
        Ok(cfg)
    }
}

pub fn unix_now() -> i64 {
    chrono::Utc::now().timestamp()
}
