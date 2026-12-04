//! Chequeos de salud y copia consistente de la base.

use std::path::Path;

use serde_json::{json, Value};

use crate::db::Db;
use crate::runtime::{self, is_linux_host};
use crate::{unix_now, App};

pub fn run_checks(app: &App, port: u16) -> Value {
    let mut checks = Vec::new();
    let linux = is_linux_host();
    let ip = runtime::ip_cmd();
    let text = runtime::run_ip(&["-brief", "addr"]);
    let mut iface_ok = false;
    let mut detail = "sin ip privada".to_string();
    for line in text.lines() {
        if line.contains("192.168.") || line.contains("10.") || line.contains("172.") {
            iface_ok = true;
            detail = line.trim().chars().take(120).collect();
            break;
        }
    }
    if !iface_ok && !text.trim().is_empty() {
        detail = text.trim().chars().take(120).collect();
    }
    checks.push(item("interfaz LAN", iface_ok, &detail, false));
    let ip_ok = Path::new(&ip).is_file() || crate::runtime::ip_cmd() == "ip";
    checks.push(item("ip (iproute2)", ip_ok, &ip, false));
    let oui = runtime::oui_file();
    checks.push(item(
        "nmap OUI db",
        oui.is_file(),
        &oui.display().to_string(),
        false,
    ));
    let scan = runtime::wifi_scaninfo_bin();
    let scan_ok = scan.as_ref().map(|p| p.is_file()).unwrap_or(false);
    if linux {
        let d = if scan_ok {
            scan.unwrap().display().to_string()
        } else {
            "opcional — no instalado (normal en Pi/PC; LAN no lo necesita)".into()
        };
        checks.push(item("termux-wifi-scaninfo (opcional)", true, &d, true));
    } else {
        checks.push(item(
            "termux-wifi-scaninfo",
            scan_ok,
            scan.as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "no encontrado".into())
                .as_str(),
            false,
        ));
    }
    match app.db.all_hosts() {
        Ok(hosts) => {
            checks.push(item(
                "sqlite",
                true,
                &format!("{} hosts", hosts.len()),
                false,
            ));
            checks.push(item(
                "base de datos",
                true,
                &app.db.path().display().to_string(),
                false,
            ));
        }
        Err(e) => {
            checks.push(item("sqlite", false, &e.to_string(), false));
            checks.push(item("base de datos", false, &e.to_string(), false));
        }
    }
    let panel_ok = panel_up(port);
    checks.push(item(
        "panel web",
        panel_ok,
        &format!("127.0.0.1:{port}"),
        false,
    ));
    let st = crate::supervisor::status(app);
    let mon_ok = st
        .get("monitor_running")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || st
            .get("monitor_thread")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
    let mode = st
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("monitor off");
    checks.push(item("monitor corriendo", mon_ok, mode, false));
    let required_ok = checks.iter().all(|c| {
        c.get("optional").and_then(|v| v.as_bool()).unwrap_or(false)
            || c.get("ok").and_then(|v| v.as_bool()).unwrap_or(false)
    });
    json!({
        "ok": required_ok,
        "checks": checks,
        "summary": if required_ok { "TODO OK" } else { "hay fallos" },
        "runtime": if linux { "linux" } else { "termux" },
    })
}

fn item(name: &str, ok: bool, detail: &str, optional: bool) -> Value {
    json!({
        "name": name,
        "ok": ok,
        "detail": if detail.is_empty() { if ok { "ok" } else { "fail" } } else { detail },
        "optional": optional,
    })
}

fn panel_up(port: u16) -> bool {
    std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        std::time::Duration::from_secs(2),
    )
    .is_ok()
}

pub fn make_backup(db: &Db, base: &Path) -> Value {
    let src = base.join("data").join("wifi.db");
    if !src.is_file() && db.path() != Path::new(":memory:") && !db.path().is_file() {
        return json!({"ok": false, "error": "no existe data/wifi.db"});
    }
    let bak_dir = base.join("data").join("backups");
    if let Err(e) = std::fs::create_dir_all(&bak_dir) {
        return json!({"ok": false, "error": e.to_string()});
    }
    let stamp = chrono::Local::now().format("wifi-%Y%m%d-%H%M.db");
    let dest = bak_dir.join(stamp.to_string());
    if let Err(e) = db.backup_to(&dest) {
        return json!({"ok": false, "error": format!("backup falló: {e}")});
    }
    let cutoff = unix_now() - 7 * 86400;
    let mut removed = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&bak_dir) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if !name.starts_with("wifi-") || !name.ends_with(".db") {
                continue;
            }
            if let Ok(meta) = ent.metadata() {
                if let Ok(modified) = meta.modified() {
                    if let Ok(age) = modified.duration_since(std::time::UNIX_EPOCH) {
                        if (age.as_secs() as i64) < cutoff
                            && std::fs::remove_file(ent.path()).is_ok()
                        {
                            removed.push(name);
                        }
                    }
                }
            }
        }
    }
    let mut recent: Vec<String> = std::fs::read_dir(&bak_dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|n| n.starts_with("wifi-"))
                .collect()
        })
        .unwrap_or_default();
    recent.sort();
    recent.reverse();
    recent.truncate(5);
    json!({
        "ok": true,
        "path": dest.display().to_string(),
        "removed": removed,
        "recent": recent,
    })
}
