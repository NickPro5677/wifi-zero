//! Informe del día en Markdown (`data/reports/`).

use std::fs;
use std::path::Path;

use anyhow::Result;

use crate::db::Db;
use crate::unix_now;

pub fn write_report(db: &Db, base: &Path, day: &str) -> Result<std::path::PathBuf> {
    let st = db.stats()?;
    let cfg = crate::config::Config::load(base.join("config.json")).unwrap_or_else(|_| {
        crate::config::Config::from_overlay(base.join("config.json"), serde_json::json!({}))
    });
    let hosts = db.hosts_with_threat(&cfg)?;
    let events = db.all_events(1000)?;
    let aps = db.all_aps()?;
    let now = chrono::Local::now();
    let mut day_start = chrono::Local::now()
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_local_timezone(chrono::Local)
        .single()
        .map(|d| d.timestamp())
        .unwrap_or_else(unix_now);
    if day == "ayer" {
        day_start -= 86400;
    }
    let today_ev: Vec<_> = events
        .iter()
        .filter(|e| e.get("ts").and_then(|v| v.as_i64()).unwrap_or(0) >= day_start)
        .collect();
    let warn = today_ev
        .iter()
        .filter(|e| e.get("level").and_then(|v| v.as_str()) == Some("warn"))
        .count();
    let crit = today_ev
        .iter()
        .filter(|e| e.get("level").and_then(|v| v.as_str()) == Some("crit"))
        .count();
    let open_aps: Vec<_> = aps
        .iter()
        .filter(|a| {
            let enc = a
                .get("encryption")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_uppercase();
            enc.is_empty() || enc == "OPEN" || enc == "WEP"
        })
        .collect();
    let gw = db.last_gateway()?.unwrap_or_else(|| "no detectado".into());
    let mut lines = vec![
        format!("# Resumen wifi-zero · {}", now.format("%d/%m/%Y %H:%M")),
        String::new(),
        format!("- Hosts: {} (online {})", st["hosts"], st["up"]),
        format!(
            "- APs visibles: {} ({} sin cifrar o débiles)",
            st["aps"],
            open_aps.len()
        ),
        format!("- Eventos hoy: {} (⚠ {warn} · 🚨 {crit})", today_ev.len()),
        format!("- Puertos en uso: {}", st["port_ips"]),
        format!("- Gateway: {gw}"),
        format!("- Schema: v{}", st["version"]),
        String::new(),
        "## Riesgo por host".into(),
        "| IP | MAC | Fabricante | Riesgo | Nivel |".into(),
        "|---|-----|-----------|:-----:|-------|".into(),
    ];
    for h in &hosts {
        lines.push(format!(
            "| {} | {} | {} | {} | {} |",
            h.get("ip").and_then(|v| v.as_str()).unwrap_or("—"),
            h.get("mac").and_then(|v| v.as_str()).unwrap_or("—"),
            h.get("vendor").and_then(|v| v.as_str()).unwrap_or("?"),
            h.get("score").and_then(|v| v.as_i64()).unwrap_or(0),
            h.get("tier").and_then(|v| v.as_str()).unwrap_or("ok"),
        ));
    }
    lines.push(String::new());
    lines.push(format!("## Alertas del día ({})", today_ev.len()));
    lines.push(String::new());
    if today_ev.is_empty() {
        lines.push("- sin eventos hoy (red tranquila)".into());
    } else {
        for e in today_ev.iter().rev().take(30).rev() {
            let ts = e.get("ts").and_then(|v| v.as_i64()).unwrap_or(0);
            let when = chrono::DateTime::from_timestamp(ts, 0)
                .map(|d| {
                    d.with_timezone(&chrono::Local)
                        .format("%d/%m %H:%M")
                        .to_string()
                })
                .unwrap_or_else(|| "—".into());
            lines.push(format!(
                "- `{when}` **{}** · {}",
                e.get("level").and_then(|v| v.as_str()).unwrap_or(""),
                e.get("message").and_then(|v| v.as_str()).unwrap_or("")
            ));
        }
    }
    let dir = base.join("data").join("reports");
    fs::create_dir_all(&dir)?;
    let out = dir.join(format!("resumen-{}.md", now.format("%Y-%m-%d")));
    fs::write(&out, lines.join("\n") + "\n")?;
    Ok(out)
}
