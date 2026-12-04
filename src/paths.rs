//! Dónde vive el proyecto en disco: panel, config, data y logs.
//!
//! `WZ_HOME` gana. Si no está, se sube desde el ejecutable hasta encontrar
//! `panel/` junto a `config.example.json` (vale para `target/release` y para
//! una copia instalada en `/opt/wifi-zero`).

use std::path::{Path, PathBuf};

pub fn base_dir() -> PathBuf {
    if let Ok(p) = std::env::var("WZ_HOME") {
        let p = p.trim();
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let mut d = dir.to_path_buf();
            for _ in 0..5 {
                if looks_like_root(&d) {
                    return d;
                }
                if !d.pop() {
                    break;
                }
            }
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn looks_like_root(p: &Path) -> bool {
    p.join("panel").is_dir() && p.join("config.example.json").is_file()
}

pub fn ensure_dirs(base: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(base.join("logs"))?;
    std::fs::create_dir_all(base.join("data"))?;
    Ok(())
}
