//! Puntuación de riesgo 0–100 para hosts y puntos de acceso.

use serde_json::{json, Value};

use crate::config::Config;

const DANGEROUS: &[u16] = &[
    21, 23, 25, 110, 143, 445, 1433, 1521, 2049, 2375, 3306, 3389, 5432, 5900, 6379, 8081, 8443,
    9090, 27017,
];
const WEAK: &[&str] = &["telnet", "ftp", "upnp", "dns", "snmp", "tftp", "http-alt"];

pub fn is_randomized_mac(mac: &str) -> bool {
    let compact: String = mac.chars().filter(|c| *c != ':' && *c != '-').collect();
    if compact.len() < 2 {
        return false;
    }
    u8::from_str_radix(&compact[..2], 16)
        .map(|b| b & 0x02 != 0)
        .unwrap_or(false)
}

pub fn score_host(row: &Value, ports: &[Value], trusted: Option<bool>, cfg: &Config) -> Value {
    let untrusted = cfg.weight("untrusted", 25);
    let unknown = cfg.weight("unknown", 10);
    let no_vendor = cfg.weight("no_vendor", 15);
    let random_mac = cfg.weight("random_mac", 15);
    let per_port = cfg.weight("per_port", 6);
    let max_ports = cfg.weight("max_ports", 30);
    let weak_svc = cfg.weight("weak_svc", 10);
    let danger_port = cfg.weight("danger_port", 15);

    let mut s = 0i64;
    match trusted {
        Some(false) => s += untrusted,
        None => s += unknown,
        Some(true) => {}
    }
    let ven = row.get("vendor").and_then(|v| v.as_str()).unwrap_or("");
    if ven.is_empty() || ven == "?" || ven == "unknown" {
        s += no_vendor;
        let host = row.get("hostname").and_then(|v| v.as_str()).unwrap_or("");
        if host.is_empty() {
            s += 5;
        }
    }
    let mac = row.get("mac").and_then(|v| v.as_str()).unwrap_or("");
    if is_randomized_mac(mac) {
        s += random_mac;
    }
    s += (ports.len() as i64 * per_port).min(max_ports);
    for p in ports {
        let svc = p
            .get("service")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if WEAK.iter().any(|w| *w == svc) {
            s += weak_svc;
        }
        if let Some(port) = p.get("port").and_then(|v| v.as_i64()) {
            if DANGEROUS.contains(&(port as u16)) {
                s += danger_port;
            }
        }
    }
    let score = s.clamp(0, 100);
    json!({"score": score, "tier": tier(score)})
}

pub fn score_ap(ap: &Value, twin: bool, _cfg: &Config) -> Value {
    let mut s = 0i64;
    let enc = ap
        .get("encryption")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_uppercase();
    if enc.is_empty() || enc == "OPEN" {
        s += 40;
    } else if enc == "WPA" || enc == "WEP" {
        s += 20;
    }
    let hidden = ap.get("hidden").and_then(|v| v.as_i64()).unwrap_or(0) != 0
        || ap.get("hidden").and_then(|v| v.as_bool()).unwrap_or(false);
    if hidden {
        s += 15;
    }
    if twin {
        s += 25;
    }
    if let Some(rssi) = ap.get("rssi").and_then(|v| v.as_i64()) {
        if rssi >= -45 {
            s += 10;
        } else if rssi <= -75 {
            s += 5;
        }
    }
    let chan = ap.get("channel").map(|v| v.to_string()).unwrap_or_default();
    let chan = chan.trim_matches('"').to_string();
    if chan == "13" || chan == "14" {
        s += 5;
    }
    let score = s.clamp(0, 100);
    json!({"score": score, "tier": tier(score)})
}

pub fn tier(score: i64) -> &'static str {
    if score >= 60 {
        "crit"
    } else if score >= 30 {
        "warn"
    } else {
        "ok"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use serde_json::json;
    use std::path::PathBuf;

    fn cfg(extra: serde_json::Value) -> Config {
        Config::from_overlay(PathBuf::from("t"), extra)
    }

    #[test]
    fn scores_match_v3() {
        let s = score_host(
            &json!({"vendor": null, "mac": "dc:a6:32:5c:01:02"}),
            &[],
            Some(false),
            &cfg(json!({})),
        );
        assert_eq!(s["score"], 45);
        assert_eq!(s["tier"], "warn");
        let s2 = score_host(
            &json!({"vendor": "Nokia Shanghai Bell", "mac": "dc:a6:32:5c:01:02"}),
            &[],
            Some(true),
            &cfg(json!({})),
        );
        assert!(s2["score"].as_i64().unwrap() < 20);
        assert_eq!(s2["tier"], "ok");
    }

    #[test]
    fn weights_from_config() {
        let c = cfg(json!({"threat": {"weights": {"untrusted": 40, "no_vendor": 0}}}));
        let s = score_host(
            &json!({"vendor": "X", "mac": "dc:a6:32:5c:01:02"}),
            &[],
            Some(false),
            &c,
        );
        assert_eq!(s["score"], 40);
    }

    #[test]
    fn randomized_and_ports_and_ap() {
        assert!(is_randomized_mac("02:00:00:00:00:01"));
        assert!(!is_randomized_mac("dc:a6:32:5c:01:02"));
        assert!(!is_randomized_mac(""));
        let base = json!({"vendor": "Nokia", "mac": "dc:a6:32:5c:01:02"});
        let c = cfg(json!({}));
        let s0 = score_host(&base, &[], Some(true), &c);
        let s1 = score_host(
            &base,
            &[json!({"port": 23, "service": "telnet"})],
            Some(true),
            &c,
        );
        assert!(s1["score"].as_i64().unwrap() > s0["score"].as_i64().unwrap());
        assert!(s1["score"].as_i64().unwrap() >= 10);
        let open = score_ap(&json!({"encryption": "OPEN", "rssi": -55}), false, &c);
        let secure = score_ap(&json!({"encryption": "WPA3", "rssi": -55}), false, &c);
        assert!(open["score"].as_i64().unwrap() > secure["score"].as_i64().unwrap());
        assert_eq!(secure["tier"], "ok");
    }
}
