//! Bucle del monitor: mira la LAN (y el Wi-Fi, si hay herramientas) y deja
//! los cambios en SQLite. El hilo lo arranca `supervisor`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::rules::{encryption_rank, Rules};
use crate::scanner::lan::{self, LanSnap};
use crate::scanner::wifi::{self, battery_state};
use crate::threat::is_randomized_mac;
use crate::{unix_now, App, Live};

pub fn spawn(
    app: Arc<App>,
    stop: Arc<AtomicBool>,
    pause: Arc<AtomicBool>,
    live: Arc<Live>,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("wz-monitor".into())
        .spawn(move || {
            if let Err(e) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                loop_body(app, &stop, &pause, &live);
            })) {
                let msg = e
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_string()))
                    .unwrap_or_else(|| "panic en el monitor".into());
                tracing::error!("{msg}");
                *live.last_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg);
                *live.mode.lock().unwrap_or_else(|e| e.into_inner()) = "error".into();
            }
        })
        .expect("hilo del monitor")
}

fn set_mode(live: &Live, mode: &str) {
    *live.mode.lock().unwrap_or_else(|e| e.into_inner()) = mode.into();
}

fn loop_body(app: Arc<App>, stop: &AtomicBool, pause: &AtomicBool, live: &Live) {
    let _ = std::fs::write(
        app.base.join("logs").join("monitor.pid"),
        std::process::id().to_string(),
    );
    tracing::info!("monitor en marcha");
    let mut next_lan = Instant::now();
    let mut next_wifi = Instant::now();
    let mut next_sv = Instant::now();
    let mut next_prune = Instant::now() + Duration::from_secs(3600);
    let mut first = true;
    let mut wifi_fail = 0u32;
    let mut was_offline = false;
    let app_emit = app.clone();
    let mut rules = Rules::new(move |rule, level, message, ip, mac| {
        let cfg = app_emit.config();
        if let Some(until) = cfg.muted_until(rule) {
            if until < 0 || until > unix_now() {
                tracing::debug!("regla {rule} silenciada");
                return false;
            }
        }
        if let Err(e) = app_emit.db.add_event(rule, level, message, ip, mac) {
            tracing::error!("evento: {e}");
        }
        tracing::info!("[{rule}·{level}] {message}");
        crate::notify::notify(&cfg, rule, level, message);
        true
    });

    while !stop.load(Ordering::Relaxed) {
        if pause.load(Ordering::Relaxed) || live.manual_pause.load(Ordering::Relaxed) {
            set_mode(live, "paused");
            sleep_interruptible(stop, 1);
            continue;
        }
        let (connected, link) = wifi::link_snapshot();
        *live.connection.lock().unwrap_or_else(|e| e.into_inner()) = serde_json::json!({
            "connected": connected,
            "link": link,
            "mode": live.mode.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            "wifi_fail_streak": wifi_fail,
            "wifi_backoff_s": if connected { 0 } else { wifi::offline_backoff_seconds(wifi_fail.max(1)) },
            "was_offline": was_offline,
        });
        if !connected {
            wifi_fail = wifi_fail.saturating_add(1);
            was_offline = true;
            set_mode(live, "offline_wifi");
            let backoff = wifi::offline_backoff_seconds(wifi_fail);
            tracing::info!("sin enlace — reintento en {backoff}s");
            sleep_interruptible(stop, backoff);
            continue;
        }
        if was_offline {
            tracing::info!("enlace recuperado");
            was_offline = false;
            wifi_fail = 0;
            next_lan = Instant::now();
            next_wifi = Instant::now();
        } else {
            wifi_fail = 0;
        }
        let (charging, pct) = battery_state();
        let cfg = app.config();
        let pause_b = !charging && pct <= cfg.pause_below();
        let eco = !charging && pct <= cfg.eco_below();
        if pause_b {
            set_mode(live, "paused");
            sleep_interruptible(stop, 15);
            continue;
        }
        set_mode(live, if eco { "eco" } else { "running" });
        let factor = if eco { 2 } else { 1 };
        let mut did = false;
        if Instant::now() >= next_lan {
            let deep = Instant::now() >= next_sv;
            if deep {
                next_sv = Instant::now() + Duration::from_secs(cfg.sv_interval() * factor);
            }
            if let Err(e) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                cycle_lan(&app, &cfg, &mut rules, deep, eco, &mut first);
            })) {
                tracing::error!("ciclo LAN: {e:?}");
            }
            next_lan = Instant::now() + Duration::from_secs(cfg.lan_interval() * factor);
            let _ = record_scores(&app, &cfg);
            did = true;
        }
        if Instant::now() >= next_wifi {
            let skip = crate::runtime::is_linux_host() && !crate::runtime::wifi_scan_available();
            if !skip {
                cycle_wifi(&app, &mut rules, first);
            }
            next_wifi = Instant::now() + Duration::from_secs(cfg.wifi_interval() * factor);
            did = true;
        }
        if did && Instant::now() >= next_prune {
            let cfg = app.config();
            match app.db.prune(
                cfg.retention_days("signals", 7),
                cfg.retention_days("hosts_history", 14),
                cfg.retention_days("scores", 30),
                cfg.retention_days("stations", 7),
                cfg.retention_days("events", 30),
                cfg.retention_days("ports_closed", 7),
            ) {
                Ok(n) => tracing::info!("poda {n}"),
                Err(e) => tracing::error!("poda: {e}"),
            }
            next_prune = Instant::now() + Duration::from_secs(86400);
        }
        // El primer ciclo ya pasó: las alertas de "nuevo" empiezan en el siguiente.
        // cycle_lan pone first=false al terminar. Si solo corrió wifi, también.
        if did {
            first = false;
        }
        sleep_interruptible(stop, 5);
    }
    set_mode(live, "stopped");
    let _ = std::fs::remove_file(app.base.join("logs").join("monitor.pid"));
    tracing::info!("monitor detenido");
}

fn sleep_interruptible(stop: &AtomicBool, secs: u64) {
    for _ in 0..secs.max(1) {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn cycle_lan(
    app: &App,
    cfg: &Config,
    rules: &mut Rules<impl FnMut(&str, &str, &str, Option<&str>, Option<&str>) -> bool>,
    deep: bool,
    eco: bool,
    first: &mut bool,
) {
    let before = app.db.all_hosts().unwrap_or_default();
    let snap = lan::scan_once(&app.db, cfg, deep, eco);
    if *first {
        watch_ports_and_gateway(app, cfg, rules, &snap);
        return;
    }
    let cur = app.db.all_hosts().unwrap_or_default();
    for ip in snap.live.keys() {
        let h = cur
            .iter()
            .find(|h| h.get("ip").and_then(|v| v.as_str()) == Some(ip.as_str()));
        let prev = before
            .iter()
            .find(|h| h.get("ip").and_then(|v| v.as_str()) == Some(ip.as_str()));
        let mac = h.and_then(|h| h.get("mac").and_then(|v| v.as_str()));
        let vendor = h.and_then(|h| h.get("vendor").and_then(|v| v.as_str()));
        let prev_mac = prev.and_then(|h| h.get("mac").and_then(|v| v.as_str()));
        let trusted = mac.and_then(|m| app.db.trusted_mac(m).ok()).flatten();
        let label = mac.and_then(|m| watch_label(cfg, m));
        rules.host_seen(
            ip,
            mac,
            vendor,
            prev.is_none(),
            prev_mac,
            trusted,
            label.as_deref(),
        );
        if prev.is_none() {
            if let Some(m) = mac {
                if is_randomized_mac(m) {
                    rules.mac_randomized(ip, m, vendor);
                }
            }
        }
    }
    for h in &before {
        let ip = h.get("ip").and_then(|v| v.as_str()).unwrap_or("");
        let state = h.get("state").and_then(|v| v.as_i64()).unwrap_or(0);
        if state == 1 && !snap.live.contains_key(ip) {
            let mac = h.get("mac").and_then(|v| v.as_str());
            let trusted = mac.and_then(|m| app.db.trusted_mac(m).ok()).flatten();
            let label = mac.and_then(|m| watch_label(cfg, m));
            rules.host_offline(ip, mac, label.as_deref(), trusted);
            let _ = app.db.mark_offline(ip);
        }
    }
    for (ip, macs) in &snap.conflicts {
        rules.ip_conflict(ip, macs);
    }
    watch_ports_and_gateway(app, cfg, rules, &snap);
}

fn watch_ports_and_gateway(
    app: &App,
    cfg: &Config,
    rules: &mut Rules<impl FnMut(&str, &str, &str, Option<&str>, Option<&str>) -> bool>,
    snap: &LanSnap,
) {
    if let Ok(ports) = app.db.fresh_ports() {
        for p in ports {
            let ip = p.get("ip").and_then(|v| v.as_str()).unwrap_or("");
            let port = p.get("port").and_then(|v| v.as_i64()).unwrap_or(0);
            let svc = p.get("service").and_then(|v| v.as_str());
            rules.port_new(ip, port, svc);
        }
    }
    if cfg.gateway_watch() {
        if let Some(gw) = &snap.gateway {
            if let Some(mac) = snap.live.get(gw).and_then(|m| m.clone()) {
                if let Some(info) = app.db.last_gateway().ok().flatten() {
                    let mut parts = info.splitn(2, '|');
                    let _old_ip = parts.next();
                    let old_mac = parts.next();
                    if let Some(old) = old_mac {
                        if !old.is_empty() && old != mac {
                            rules.gateway_changed(old, &mac, gw);
                        }
                    }
                }
                let _ = app.db.log_run("gateway", 0, None, &format!("{gw}|{mac}"));
                let vendor = lan::mac_vendor(&mac);
                let _ = app
                    .db
                    .upsert_host(gw, Some(&mac), vendor.as_deref(), None, None, 1);
            }
        }
    }
}

fn cycle_wifi(
    app: &App,
    rules: &mut Rules<impl FnMut(&str, &str, &str, Option<&str>, Option<&str>) -> bool>,
    first: bool,
) {
    let (found, new_aps) = wifi::track_once(&app.db);
    if first {
        return;
    }
    let new_set: std::collections::HashSet<String> = new_aps
        .iter()
        .filter_map(|a| {
            a.get("bssid")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .collect();
    for ap in &found {
        let bssid = ap.get("bssid").and_then(|v| v.as_str()).unwrap_or("");
        if bssid.is_empty() {
            continue;
        }
        if new_set.contains(bssid) {
            rules.ap_new(
                bssid,
                ap.get("ssid").and_then(|v| v.as_str()),
                ap.get("channel").and_then(|v| v.as_i64()),
                ap.get("rssi").and_then(|v| v.as_i64()),
                ap.get("encryption")
                    .and_then(|v| v.as_str())
                    .unwrap_or("OPEN"),
            );
        }
        let prev = ap
            .get("prev_encryption")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let new_enc = ap.get("encryption").and_then(|v| v.as_str()).unwrap_or("");
        if !prev.is_empty()
            && !new_enc.is_empty()
            && encryption_rank(new_enc) < encryption_rank(prev)
        {
            rules.ap_encryption_downgrade(bssid, prev, new_enc);
        }
    }
    let mut seen = std::collections::HashSet::new();
    let mut dups = std::collections::HashSet::new();
    for ap in &found {
        let s = ap.get("ssid").and_then(|v| v.as_str()).unwrap_or("").trim();
        if s.is_empty() || s.starts_with('<') {
            continue;
        }
        if !seen.insert(s.to_string()) {
            dups.insert(s.to_string());
        }
    }
    for s in dups {
        rules.ap_twin(&s);
    }
}

fn record_scores(app: &App, cfg: &Config) -> anyhow::Result<()> {
    let hosts = app.db.hosts_with_threat(cfg)?;
    let rows: Vec<(String, i64, String)> = hosts
        .into_iter()
        .filter(|h| {
            h.get("state").and_then(|v| v.as_i64()).unwrap_or(0) == 1
                || h.get("score").and_then(|v| v.as_i64()).unwrap_or(0) >= 30
        })
        .filter_map(|h| {
            Some((
                h.get("ip")?.as_str()?.to_string(),
                h.get("score")?.as_i64()?,
                h.get("tier")?.as_str()?.to_string(),
            ))
        })
        .collect();
    app.db.record_scores(&rows)
}

fn watch_label(cfg: &Config, mac: &str) -> Option<String> {
    cfg.watchlist()
        .into_iter()
        .find(|(m, _)| m.eq_ignore_ascii_case(mac))
        .map(|(_, label)| label)
}

/// Una pasada pedida desde el panel. No usa el estado `first` del bucle.
pub fn scan_now(app: &Arc<App>) {
    let cfg = app.config();
    let app_emit = app.clone();
    let mut rules = Rules::new(move |rule, level, message, ip, mac| {
        let cfg = app_emit.config();
        if let Some(until) = cfg.muted_until(rule) {
            if until < 0 || until > unix_now() {
                return false;
            }
        }
        let _ = app_emit.db.add_event(rule, level, message, ip, mac);
        crate::notify::notify(&cfg, rule, level, message);
        true
    });
    let mut first = false;
    cycle_lan(app, &cfg, &mut rules, true, false, &mut first);
    if !(crate::runtime::is_linux_host() && !crate::runtime::wifi_scan_available()) {
        cycle_wifi(app, &mut rules, false);
    }
    let _ = record_scores(app, &cfg);
}
