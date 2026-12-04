//! Redes Wi-Fi cercanas, solo si el sistema las ofrece (Termux:API).
//!
//! No hay modo monitor, deauth ni lectura de tráfico ajeno. En un Pi sin esas
//! herramientas el monitor de la LAN sigue igual.

use std::collections::HashSet;
use std::process::Command;

use serde_json::{json, Value};

use crate::db::Db;
use crate::runtime::{self, is_linux_host};
use crate::scanner::lan::{mac_vendor, resolve_iface};
use crate::unix_now;

pub const SCAN_DISCLAIMER: &str = "Escaneo pasivo opcional vía Termux:API / Android Wi‑Fi scan. Solo campos reportados por el SO (SSID, BSSID, frecuencia/canal, RSSI, capabilities/cifrado). En Pi/PC el inventario principal es ARP/LAN; este escaneo es secundario. Sin modo monitor, deauth ni cracking.";

#[derive(Clone, Debug)]
pub struct Caps {
    pub encryption: String,
    pub cipher: Option<String>,
}

pub fn parse_capabilities(caps: &str) -> Caps {
    let mut enc = "OPEN".to_string();
    let mut cipher = None;
    if !caps.is_empty() {
        if caps.contains("WPA3") || caps.contains("SAE") {
            enc = "WPA3".into();
        } else if caps.contains("WPA2") || caps.contains("RSN") {
            enc = "WPA2".into();
        } else if caps.contains("WPA") {
            enc = "WPA".into();
        } else if caps.contains("WEP") {
            enc = "WEP".into();
        }
        if caps.contains("CCMP") {
            cipher = Some("CCMP".into());
        } else if caps.contains("GCMP") {
            cipher = Some("GCMP".into());
        }
        if caps.contains("TKIP") && cipher.is_none() {
            cipher = Some("TKIP".into());
        }
    }
    Caps {
        encryption: enc,
        cipher,
    }
}

pub fn channel_of(freq: Option<i64>) -> Option<i64> {
    let freq = freq?;
    if (2412..=2484).contains(&freq) {
        Some((freq - 2412) / 5 + 1)
    } else if (5180..=5825).contains(&freq) {
        Some((freq - 5180) / 5 + 36)
    } else if (5955..=7115).contains(&freq) {
        Some((freq - 5955) / 5 + 1)
    } else {
        None
    }
}

pub fn band_of(freq: Option<i64>) -> Option<&'static str> {
    let freq = freq?;
    if (2400..=2500).contains(&freq) {
        Some("2.4GHz")
    } else if (5150..=5925).contains(&freq) {
        Some("5GHz")
    } else if (5925..=7125).contains(&freq) {
        Some("6GHz")
    } else {
        Some("?")
    }
}

pub fn offline_backoff_seconds(failures: u32) -> u64 {
    let n = failures.min(6);
    (5u64.saturating_mul(1u64 << n)).min(60)
}

pub fn rssi_quality(rssi: Option<i64>) -> Option<&'static str> {
    let rssi = rssi?;
    Some(if rssi >= -50 {
        "excelente"
    } else if rssi >= -60 {
        "buena"
    } else if rssi >= -70 {
        "aceptable"
    } else if rssi >= -80 {
        "débil"
    } else {
        "muy débil"
    })
}

fn norm_i64(v: &Value, keys: &[&str]) -> Option<i64> {
    for k in keys {
        if let Some(n) = v.get(*k).and_then(|x| x.as_i64()) {
            return Some(n);
        }
        if let Some(s) = v.get(*k).and_then(|x| x.as_str()) {
            if let Ok(n) = s.parse() {
                return Some(n);
            }
        }
    }
    None
}

fn norm_timestamp(v: &Value) -> Option<i64> {
    let t = norm_i64(v, &["timestamp", "last_seen", "seen"])?;
    if t > 100_000_000_000_000 {
        None
    } else if t > 1_000_000_000_000 {
        Some(t / 1000)
    } else {
        Some(t)
    }
}

pub fn enrich_raw(a: &Value) -> Option<Value> {
    let bssid = a
        .get("bssid")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if bssid.is_empty() {
        return None;
    }
    let ssid_raw = a
        .get("ssid")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let hidden = ssid_raw.is_empty();
    let caps = a
        .get("capabilities")
        .and_then(|v| v.as_str())
        .or_else(|| a.get("caps").and_then(|v| v.as_str()))
        .unwrap_or("");
    let pc = parse_capabilities(caps);
    let freq = norm_i64(a, &["frequency_mhz", "frequency"]);
    let bw = a
        .get("channel_bandwidth_mhz")
        .or_else(|| a.get("bandwidth"))
        .cloned();
    Some(json!({
        "bssid": bssid,
        "ssid": if hidden { Value::Null } else { json!(ssid_raw) },
        "frequency_mhz": freq,
        "channel": channel_of(freq),
        "band": band_of(freq),
        "channel_utilization": a.get("channel_utilization").cloned().unwrap_or(Value::Null),
        "dfs": a.get("is_dfs").and_then(|v| v.as_bool()).unwrap_or(false) || a.get("dfs").and_then(|v| v.as_bool()).unwrap_or(false),
        "rssi": norm_i64(a, &["rssi", "level"]),
        "vendor": mac_vendor(&bssid),
        "encryption": pc.encryption,
        "cipher": pc.cipher,
        "encryption_raw": if caps.is_empty() { Value::Null } else { json!(caps) },
        "capabilities": if caps.is_empty() { Value::Null } else { json!(caps) },
        "bandwidth": bw,
        "center_frequency": a.get("center_frequency_mhz").or_else(|| a.get("center_frequency")).cloned().unwrap_or(Value::Null),
        "hidden": if hidden { 1 } else { 0 },
        "timestamp": norm_timestamp(a),
    }))
}

fn run_tool(path: &std::path::Path) -> Result<Value, String> {
    let out = Command::new(path)
        .output()
        .map_err(|_| missing_tool(path))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(if out.stderr.is_empty() {
            &out.stdout
        } else {
            &out.stderr
        });
        return Err(err.trim().to_string());
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        return Err("respuesta vacía (¿permisos de ubicación/Wi‑Fi?)".into());
    }
    serde_json::from_str(&raw).map_err(|e| format!("JSON inválido: {e}"))
}

fn missing_tool(path: &std::path::Path) -> String {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("termux-wifi-scaninfo");
    if is_linux_host() {
        format!("opcional no disponible: {name} (escaneo cercano solo en Termux/Android; en Pi/PC el monitoreo LAN no lo necesita)")
    } else {
        format!("no encontrado: {name} (instala termux-api)")
    }
}

pub fn scan_nearby(db: Option<&Db>, persist: bool) -> Value {
    let scanned_at = unix_now();
    let optional = is_linux_host();
    let Some(bin) = runtime::wifi_scaninfo_bin() else {
        return fail_scan(
            scanned_at,
            &missing_tool(std::path::Path::new("termux-wifi-scaninfo")),
            optional,
        );
    };
    let data = match run_tool(&bin) {
        Ok(v) => v,
        Err(e) => return fail_scan(scanned_at, &e, optional),
    };
    let Some(list) = data.as_array() else {
        return fail_scan(scanned_at, "formato inesperado (no es lista)", optional);
    };
    let mut networks = Vec::new();
    let mut seen = HashSet::new();
    for a in list {
        let Some(mut ap) = enrich_raw(a) else {
            continue;
        };
        let bssid = ap
            .get("bssid")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if !seen.insert(bssid) {
            continue;
        }
        if ap.get("timestamp").map(|v| v.is_null()).unwrap_or(true) {
            if let Some(obj) = ap.as_object_mut() {
                obj.insert("timestamp".into(), json!(scanned_at));
            }
        }
        networks.push(ap);
    }
    networks.sort_by(|a, b| {
        let ra = a.get("rssi").and_then(|v| v.as_i64());
        let rb = b.get("rssi").and_then(|v| v.as_i64());
        match (rb, ra) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        }
    });
    if persist {
        if let Some(db) = db {
            for ap in &networks {
                let _ = db.upsert_ap(ap);
                let _ = db.record_signal(
                    ap.get("bssid").and_then(|v| v.as_str()).unwrap_or(""),
                    ap.get("rssi").and_then(|v| v.as_i64()),
                    ap.get("frequency_mhz").and_then(|v| v.as_i64()),
                    None,
                );
            }
            let rssi = networks
                .iter()
                .filter_map(|n| n.get("rssi").and_then(|v| v.as_i64()))
                .max();
            let _ = db.log_run(
                "wifi",
                0,
                rssi,
                &format!("{} aps (on-demand)", networks.len()),
            );
        }
    }
    json!({
        "ok": true,
        "networks": networks,
        "count": networks.len(),
        "scanned_at": scanned_at,
        "error": null,
        "disclaimer": SCAN_DISCLAIMER,
        "source": "termux-wifi-scaninfo",
        "optional": optional,
    })
}

fn fail_scan(scanned_at: i64, err: &str, optional: bool) -> Value {
    json!({
        "ok": false,
        "networks": [],
        "count": 0,
        "scanned_at": scanned_at,
        "error": err,
        "disclaimer": SCAN_DISCLAIMER,
        "source": "termux-wifi-scaninfo",
        "optional": optional,
    })
}

pub fn get_aps() -> Vec<Value> {
    let Some(bin) = runtime::wifi_scaninfo_bin() else {
        return vec![];
    };
    let Ok(data) = run_tool(&bin) else {
        return vec![];
    };
    let Some(list) = data.as_array() else {
        return vec![];
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for a in list {
        let Some(ap) = enrich_raw(a) else { continue };
        let bssid = ap
            .get("bssid")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if seen.insert(bssid) {
            out.push(ap);
        }
    }
    out
}

pub fn get_link() -> Option<Value> {
    let bin = runtime::wifi_conninfo_bin()?;
    let d = run_tool(&bin).ok()?;
    let bssid = d
        .get("bssid")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if bssid.is_empty() {
        return None;
    }
    let state = d
        .get("supplicant_state")
        .or_else(|| d.get("state"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    Some(json!({
        "bssid": bssid,
        "ssid": d.get("ssid").cloned().unwrap_or(Value::Null),
        "ip": d.get("ip").cloned().unwrap_or(Value::Null),
        "link_speed_mbps": d.get("link_speed_mbps").or_else(|| d.get("link_speed")).cloned().unwrap_or(Value::Null),
        "network_id": d.get("network_id").cloned().unwrap_or(Value::Null),
        "rssi": norm_i64(&d, &["rssi", "level"]),
        "state": state,
        "hidden": d.get("ssid_hidden").and_then(|v| v.as_bool()).unwrap_or(false),
        "connected": state == "COMPLETED",
        "frequency_mhz": norm_i64(&d, &["frequency_mhz", "frequency"]),
        "mac_address": d.get("mac_address").cloned().unwrap_or(Value::Null),
    }))
}

pub fn connection_status() -> Value {
    let checked_at = unix_now();
    let bin = runtime::wifi_conninfo_bin();
    let run = bin.as_ref().and_then(|p| run_tool(p).ok());
    if run.is_none() {
        let err = bin
            .as_ref()
            .map(|p| missing_tool(p))
            .unwrap_or_else(|| missing_tool(std::path::Path::new("termux-wifi-connectioninfo")));
        if is_linux_host() {
            return linux_lan_status(checked_at, &err);
        }
        return json!({
            "ok": false,
            "connected": false,
            "state": "UNKNOWN",
            "checked_at": checked_at,
            "error": err,
            "link": null,
            "quality": null,
            "hint": "Instala Termux:API (`pkg install termux-api`) y la app Termux:API.",
            "optional_scan": false,
        });
    }
    let d = run.unwrap();
    let bssid = d.get("bssid").and_then(|v| v.as_str()).unwrap_or("");
    if bssid.is_empty() {
        let state = d
            .get("supplicant_state")
            .and_then(|v| v.as_str())
            .unwrap_or("DISCONNECTED");
        return json!({
            "ok": true,
            "connected": false,
            "state": state,
            "checked_at": checked_at,
            "error": null,
            "link": null,
            "quality": null,
            "hint": "Wi‑Fi no asociado. Conéctate a tu red en Ajustes de Android.",
        });
    }
    let state = d
        .get("supplicant_state")
        .or_else(|| d.get("state"))
        .and_then(|v| v.as_str())
        .unwrap_or("UNKNOWN")
        .to_string();
    let connected = state == "COMPLETED";
    let freq = norm_i64(&d, &["frequency_mhz", "frequency"]);
    let rssi = norm_i64(&d, &["rssi", "level"]);
    let quality = rssi_quality(rssi);
    let link = json!({
        "bssid": bssid.to_ascii_lowercase(),
        "ssid": d.get("ssid").cloned().unwrap_or(Value::Null),
        "ip": d.get("ip").cloned().unwrap_or(Value::Null),
        "link_speed_mbps": d.get("link_speed_mbps").or_else(|| d.get("link_speed")).cloned().unwrap_or(Value::Null),
        "network_id": d.get("network_id").cloned().unwrap_or(Value::Null),
        "rssi": rssi,
        "state": state,
        "hidden": d.get("ssid_hidden").and_then(|v| v.as_bool()).unwrap_or(false),
        "connected": connected,
        "frequency_mhz": freq,
        "channel": channel_of(freq),
        "band": band_of(freq),
        "quality": quality,
    });
    let hint = if !connected {
        Some(format!(
            "Supplicant en {state}; esperando COMPLETED antes de escanear LAN."
        ))
    } else if matches!(quality, Some("débil" | "muy débil")) {
        Some("Señal baja — el monitor puede fallar o ir lento.".into())
    } else {
        None
    };
    json!({
        "ok": true,
        "connected": connected,
        "state": state,
        "checked_at": checked_at,
        "error": null,
        "link": link,
        "quality": quality,
        "hint": hint,
    })
}

fn linux_lan_status(checked_at: i64, missing_err: &str) -> Value {
    let _ = missing_err;
    if let Some(iface) = resolve_iface("wlan0") {
        json!({
            "ok": true,
            "connected": true,
            "state": "LAN_HOST",
            "checked_at": checked_at,
            "error": null,
            "link": {
                "ip": iface.ip.to_string(),
                "state": "LAN_HOST",
                "connected": true,
                "source": "linux",
            },
            "quality": null,
            "hint": "Host Linux/Pi: monitoreo ARP/LAN activo. Escaneo Wi‑Fi cercano opcional (Termux) no instalado.",
            "optional_scan": true,
        })
    } else {
        json!({
            "ok": false,
            "connected": false,
            "state": "NO_IFACE",
            "checked_at": checked_at,
            "error": "sin interfaz LAN con IP privada",
            "link": null,
            "quality": null,
            "hint": "Conecta eth0/wlan0 a tu red o revisa `ip -br addr`.",
            "optional_scan": true,
        })
    }
}

/// Enlace que decide si el monitor puede trabajar.
pub fn link_snapshot() -> (bool, Value) {
    if let Some(st) = get_link() {
        if st
            .get("connected")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return (true, st);
        }
    }
    if is_linux_host() {
        if let Some(iface) = resolve_iface("wlan0") {
            return (
                true,
                json!({
                    "connected": true,
                    "state": "LAN_HOST",
                    "ip": iface.ip.to_string(),
                    "iface": iface.name,
                    "source": "linux",
                }),
            );
        }
        return (false, json!(null));
    }
    (false, json!(null))
}

pub fn track_once(db: &Db) -> (Vec<Value>, Vec<Value>) {
    let raw = get_aps();
    let mut found = Vec::new();
    let mut fresh = Vec::new();
    for ap in raw {
        let bssid = ap
            .get("bssid")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let prev = db.ap_encryption(&bssid).ok().flatten();
        let mut ap = ap;
        if let Some(obj) = ap.as_object_mut() {
            obj.insert(
                "prev_encryption".into(),
                match &prev {
                    Some(s) => json!(s),
                    None => Value::Null,
                },
            );
        }
        let _ = db.upsert_ap(&ap);
        let _ = db.record_signal(
            &bssid,
            ap.get("rssi").and_then(|v| v.as_i64()),
            ap.get("frequency_mhz").and_then(|v| v.as_i64()),
            None,
        );
        if prev.is_none() {
            fresh.push(ap.clone());
        }
        found.push(ap);
    }
    if let Some(st) = get_link() {
        let _ = db.record_station(&st);
    }
    let rssi = found
        .iter()
        .filter_map(|a| a.get("rssi").and_then(|v| v.as_i64()))
        .max();
    let _ = db.log_run("wifi", 0, rssi, &format!("{} aps", found.len()));
    (found, fresh)
}

pub fn battery_state() -> (bool, i64) {
    let Some(bin) = runtime::battery_bin() else {
        return (true, 100);
    };
    let Ok(out) = Command::new(bin).output() else {
        return (true, 100);
    };
    if !out.status.success() {
        return (true, 100);
    }
    let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) else {
        return (true, 100);
    };
    let charging = v.get("status").and_then(|s| s.as_str()) == Some("CHARGING");
    let pct = v.get("percentage").and_then(|n| n.as_i64()).unwrap_or(100);
    (charging, pct)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_and_channels() {
        assert_eq!(
            parse_capabilities("[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS]").encryption,
            "WPA2"
        );
        assert_eq!(
            parse_capabilities("[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS]")
                .cipher
                .as_deref(),
            Some("CCMP")
        );
        assert_eq!(parse_capabilities("[ESS]").encryption, "OPEN");
        assert_eq!(parse_capabilities("[RSN-SAE-CCMP][ESS]").encryption, "WPA3");
        assert_eq!(
            parse_capabilities("[WPA3-SAE][RSN-SAE-CCMP][ESS]").encryption,
            "WPA3"
        );
        assert_eq!(channel_of(Some(2412)), Some(1));
        assert_eq!(channel_of(Some(5180)), Some(36));
        assert_eq!(channel_of(Some(5995)), Some(9));
        assert_eq!(channel_of(None), None);
        assert_eq!(band_of(Some(2412)), Some("2.4GHz"));
        assert_eq!(band_of(Some(5200)), Some("5GHz"));
        assert_eq!(band_of(Some(6000)), Some("6GHz"));
        assert_eq!(band_of(None), None);
        assert_eq!(offline_backoff_seconds(0), 5);
        assert_eq!(offline_backoff_seconds(1), 10);
        assert_eq!(offline_backoff_seconds(4), 60);
    }
}
