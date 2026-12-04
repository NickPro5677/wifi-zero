//! Dónde están `ip`, nmap, la base OUI y, si existen, las herramientas de Termux.
//!
//! En un Pi el camino principal es la LAN. El escaneo de redes cercanas solo
//! aparece cuando hay binarios de Termux:API.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const TERMUX_PREFIX: &str = "/data/data/com.termux/files/usr";

pub fn is_termux() -> bool {
    static CACHED: OnceLock<bool> = OnceLock::new();
    *CACHED.get_or_init(|| {
        let forced = std::env::var("WZ_RUNTIME")
            .ok()
            .map(|s| s.to_ascii_lowercase());
        match forced.as_deref() {
            Some("termux") | Some("android") => return true,
            Some("linux") | Some("pi") | Some("debian") => return false,
            _ => {}
        }
        Path::new(TERMUX_PREFIX).is_dir() || Path::new("/system/bin/ip").is_file()
    })
}

pub fn is_linux_host() -> bool {
    !is_termux()
}

pub fn ip_cmd() -> String {
    if let Ok(p) = std::env::var("WZ_IP_CMD") {
        if Path::new(&p).is_file() {
            return p;
        }
    }
    if Path::new("/system/bin/ip").is_file() {
        return "/system/bin/ip".into();
    }
    which("ip").unwrap_or_else(|| "ip".into())
}

pub fn nmap_bin() -> String {
    if let Ok(p) = std::env::var("WZ_NMAP") {
        if !p.is_empty() {
            return p;
        }
    }
    which("nmap").unwrap_or_else(|| "nmap".into())
}

pub fn oui_file() -> PathBuf {
    if let Ok(p) = std::env::var("WZ_OUI") {
        let pb = PathBuf::from(&p);
        if pb.is_file() {
            return pb;
        }
    }
    for c in [
        "/usr/share/nmap/nmap-mac-prefixes",
        "/usr/local/share/nmap/nmap-mac-prefixes",
        "/data/data/com.termux/files/usr/share/nmap/nmap-mac-prefixes",
    ] {
        if Path::new(c).is_file() {
            return PathBuf::from(c);
        }
    }
    PathBuf::from("/usr/share/nmap/nmap-mac-prefixes")
}

pub fn wifi_scaninfo_bin() -> Option<PathBuf> {
    env_bin("WZ_WIFI_SCANINFO").or_else(|| {
        which("termux-wifi-scaninfo")
            .map(PathBuf::from)
            .or_else(|| {
                let p = PathBuf::from("/data/data/com.termux/files/usr/bin/termux-wifi-scaninfo");
                p.is_file().then_some(p)
            })
    })
}

pub fn wifi_conninfo_bin() -> Option<PathBuf> {
    env_bin("WZ_WIFI_CONNINFO").or_else(|| {
        which("termux-wifi-connectioninfo")
            .map(PathBuf::from)
            .or_else(|| {
                let p =
                    PathBuf::from("/data/data/com.termux/files/usr/bin/termux-wifi-connectioninfo");
                p.is_file().then_some(p)
            })
    })
}

pub fn battery_bin() -> Option<PathBuf> {
    env_bin("WZ_BATTERY").or_else(|| {
        which("termux-battery-status")
            .map(PathBuf::from)
            .or_else(|| {
                let p = PathBuf::from("/data/data/com.termux/files/usr/bin/termux-battery-status");
                p.is_file().then_some(p)
            })
    })
}

pub fn notify_bin() -> Option<PathBuf> {
    env_bin("WZ_NOTIFY").or_else(|| {
        which("termux-notification").map(PathBuf::from).or_else(|| {
            let p = PathBuf::from("/data/data/com.termux/files/usr/bin/termux-notification");
            p.is_file().then_some(p)
        })
    })
}

pub fn wifi_scan_available() -> bool {
    wifi_scaninfo_bin().map(|p| p.is_file()).unwrap_or(false)
}

pub fn recommended_bind() -> &'static str {
    if is_linux_host() {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    }
}

pub fn host_profile() -> serde_json::Value {
    let linux = is_linux_host();
    let scan_ok = wifi_scan_available();
    serde_json::json!({
        "runtime": if linux { "linux" } else { "termux" },
        "is_linux_host": linux,
        "is_termux": !linux,
        "primary_role": if linux { "lan_brain" } else { "phone_host" },
        "recommended_bind": recommended_bind(),
        "wifi_nearby_optional": true,
        "wifi_scan_available": scan_ok,
        "lan_primary": true,
        "hints": hints(linux, scan_ok),
    })
}

fn hints(linux: bool, scan_ok: bool) -> Vec<String> {
    let mut h = Vec::new();
    if linux {
        h.push("Host Linux/Pi: el monitoreo principal es ARP/LAN. Abre el panel desde el teléfono (PWA) contra la IP del Pi.".into());
        h.push("Elige bind 0.0.0.0 para acceder desde la LAN. HTTP sin TLS: solo en red de confianza (ver docs/SECURITY.md).".into());
        h.push("Persiste WZ_SESSION_SECRET (p. ej. EnvironmentFile en systemd).".into());
        if !scan_ok {
            h.push("Escaneo Wi‑Fi cercano (Termux:API) no disponible aquí — es opcional; el inventario de hosts no lo necesita.".into());
        }
        h.push("En el teléfono: abre http://<IP-del-Pi>:8788 e instala como PWA.".into());
    } else {
        h.push("Runtime Termux (legado/opcional): preferible mover el cerebro a un Pi/PC.".into());
        h.push("Bind 127.0.0.1 mantiene el Bearer fuera de la Wi‑Fi; 0.0.0.0 solo en LAN de confianza.".into());
        if !scan_ok {
            h.push("Instala Termux:API + permisos de ubicación/Wi‑Fi cercanas si quieres el escaneo de redes cercanas.".into());
        }
    }
    h
}

fn env_bin(key: &str) -> Option<PathBuf> {
    let p = std::env::var(key).ok()?;
    let pb = PathBuf::from(p);
    pb.is_file().then_some(pb)
}

fn which(name: &str) -> Option<String> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand.to_string_lossy().into_owned());
        }
    }
    None
}

pub fn run_ip(args: &[&str]) -> String {
    let cmd = ip_cmd();
    match std::process::Command::new(cmd).args(args).output() {
        Ok(out) => String::from_utf8_lossy(&out.stdout).into_owned(),
        Err(_) => String::new(),
    }
}
