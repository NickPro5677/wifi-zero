//! `config.json`: valores por defecto, validación y vista pública (sin secretos).

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::{json, Value};

#[derive(Clone, Debug)]
pub struct Config {
    pub path: PathBuf,
    pub data: Value,
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let loaded = if path.is_file() {
            match fs::read_to_string(&path) {
                Ok(text) => serde_json::from_str(&text).unwrap_or_else(|e| {
                    tracing::warn!("config.json inválido ({e}), usando defaults");
                    json!({})
                }),
                Err(e) => {
                    tracing::warn!("no se pudo leer config ({e})");
                    json!({})
                }
            }
        } else {
            json!({})
        };
        Ok(Self::from_overlay(path, loaded))
    }

    pub fn from_overlay(path: PathBuf, overlay: Value) -> Self {
        let mut data = defaults();
        deep_merge(&mut data, &overlay);
        Self { path, data }
    }

    pub fn lan_interval(&self) -> u64 {
        dig_u64(&self.data, &["intervalos", "lan"], 60).max(1)
    }
    pub fn wifi_interval(&self) -> u64 {
        dig_u64(&self.data, &["intervalos", "wifi"], 120).max(1)
    }
    pub fn sv_interval(&self) -> u64 {
        dig_u64(&self.data, &["intervalos", "sv"], 300).max(1)
    }
    pub fn notify_min_level(&self) -> String {
        dig_str(&self.data, &["notify", "min_level"], "warn")
    }
    pub fn panel_port(&self) -> u16 {
        dig_u64(&self.data, &["panel", "port"], 8788).min(u16::MAX as u64) as u16
    }
    pub fn panel_bind(&self) -> String {
        dig_str(&self.data, &["panel", "bind"], "127.0.0.1")
    }
    pub fn panel_user(&self) -> String {
        dig_str(&self.data, &["panel", "user"], "admin")
    }
    pub fn panel_password(&self) -> String {
        dig_str(&self.data, &["panel", "password"], "")
    }
    pub fn auth_enabled(&self) -> bool {
        dig_bool(&self.data, &["panel", "auth"], true)
    }
    pub fn scanner_ports(&self) -> Vec<u16> {
        let v = dig(&self.data, &["scanner", "ports_scan"]);
        let Some(arr) = v.and_then(|x| x.as_array()) else {
            return default_ports();
        };
        arr.iter()
            .filter_map(|n| n.as_u64().and_then(|p| u16::try_from(p).ok()))
            .collect()
    }
    pub fn service_versions(&self) -> bool {
        dig_bool(&self.data, &["scanner", "service_versions"], true)
    }
    pub fn gateway_watch(&self) -> bool {
        dig_bool(&self.data, &["gateway_watch"], true)
    }
    pub fn eco_below(&self) -> i64 {
        dig_i64(&self.data, &["battery", "eco_below"], 35)
    }
    pub fn pause_below(&self) -> i64 {
        dig_i64(&self.data, &["battery", "pause_below"], 15)
    }
    pub fn pushes_enabled(&self) -> bool {
        dig_bool(&self.data, &["pushes", "enabled"], false)
    }
    pub fn watchlist(&self) -> Vec<(String, String)> {
        let Some(arr) = dig(&self.data, &["watchlist"]).and_then(|v| v.as_array()) else {
            return vec![];
        };
        arr.iter()
            .filter_map(|e| {
                let mac = e.get("mac")?.as_str()?.to_string();
                let label = e
                    .get("label")
                    .and_then(|x| x.as_str())
                    .unwrap_or("crítico")
                    .to_string();
                Some((mac, label))
            })
            .collect()
    }
    pub fn retention_days(&self, key: &str, default: i64) -> i64 {
        dig_i64(&self.data, &["retention", key], default).max(1)
    }
    pub fn weight(&self, key: &str, default: i64) -> i64 {
        dig_i64(&self.data, &["threat", "weights", key], default)
    }
    pub fn muted_until(&self, rule: &str) -> Option<i64> {
        let v = dig(&self.data, &["muted_rules", rule])?;
        v.as_i64().or_else(|| v.as_u64().map(|n| n as i64))
    }

    pub fn setup_needed(&self) -> bool {
        self.auth_enabled() && self.panel_password().is_empty()
    }

    pub fn validar(&self) -> Vec<String> {
        let mut issues = Vec::new();
        let level = self.notify_min_level();
        if !matches!(level.as_str(), "info" | "warn" | "crit") {
            issues.push(format!("notify.min_level '{level}' inválido"));
        }
        let port = dig_i64(&self.data, &["panel", "port"], 0);
        if !(1..65536).contains(&port) {
            issues.push("panel.port fuera de rango".into());
        }
        for k in ["lan", "wifi", "sv"] {
            if dig_i64(&self.data, &["intervalos", k], 0) <= 0 {
                issues.push("intervalos.lan/wifi/sv deben ser > 0".into());
                break;
            }
        }
        if self.pause_below() >= self.eco_below() {
            issues.push("battery.eco_below debe ser mayor que pause_below".into());
        }
        let ports = self.scanner_ports();
        let raw = dig(&self.data, &["scanner", "ports_scan"]).and_then(|v| v.as_array());
        let ok_ports = raw
            .map(|a| {
                !a.is_empty()
                    && a.iter()
                        .all(|p| p.as_u64().map(|n| (1..65536).contains(&n)).unwrap_or(false))
            })
            .unwrap_or(false);
        if !ok_ports || ports.is_empty() {
            issues.push("scanner.ports_scan: lista de puertos 1-65535".into());
        }
        if self.pushes_enabled() {
            let ntfy = dig_str(&self.data, &["pushes", "ntfy_url"], "");
            let tok = dig_str(&self.data, &["pushes", "telegram_token"], "");
            let chat = dig_str(&self.data, &["pushes", "telegram_chat"], "");
            if ntfy.is_empty() && (tok.is_empty() || chat.is_empty()) {
                issues.push("pushes.enabled=true sin ntfy_url ni telegram completo".into());
            }
        }
        issues
    }

    pub fn public_dict(&self) -> Value {
        let mut data = self.data.clone();
        if let Some(panel) = data.get_mut("panel").and_then(|v| v.as_object_mut()) {
            let set = panel
                .get("password")
                .and_then(|v| v.as_str())
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            panel.insert("password".into(), json!(""));
            panel.insert("password_set".into(), json!(set));
        }
        if let Some(pushes) = data.get_mut("pushes").and_then(|v| v.as_object_mut()) {
            let set = pushes
                .get("telegram_token")
                .and_then(|v| v.as_str())
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            pushes.insert("telegram_token".into(), json!(if set { "***" } else { "" }));
            pushes.insert("telegram_token_set".into(), json!(set));
        }
        data
    }

    pub fn merge_patch(&mut self, mut patch: Value) {
        if let Some(panel) = patch.get_mut("panel").and_then(|v| v.as_object_mut()) {
            if panel
                .get("password")
                .and_then(|v| v.as_str())
                .map(|s| s.is_empty())
                .unwrap_or(false)
            {
                panel.remove("password");
            }
            panel.remove("password_set");
        }
        if let Some(pushes) = patch.get_mut("pushes").and_then(|v| v.as_object_mut()) {
            if matches!(
                pushes.get("telegram_token").and_then(|v| v.as_str()),
                Some("" | "***")
            ) {
                pushes.remove("telegram_token");
            }
            pushes.remove("telegram_token_set");
        }
        deep_merge(&mut self.data, &patch);
    }

    pub fn set_password_hash(&mut self, hashed: &str) {
        self.data
            .as_object_mut()
            .unwrap()
            .entry("panel")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .unwrap()
            .insert("password".into(), json!(hashed));
    }

    pub fn save(&self) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            if !dir.as_os_str().is_empty() {
                fs::create_dir_all(dir)?;
            }
        }
        let text = serde_json::to_string_pretty(&self.data).context("serializar config")?;
        let tmp = self.path.with_extension("json.tmp");
        fs::write(&tmp, format!("{text}\n"))?;
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

pub fn defaults() -> Value {
    json!({
        "intervalos": {"lan": 60, "wifi": 120, "sv": 300},
        "notify": {"min_level": "warn", "channel": "wifi-zero"},
        "panel": {"port": 8788, "bind": "127.0.0.1", "auth": true, "user": "admin", "password": ""},
        "battery": {"eco_below": 35, "pause_below": 15},
        "scanner": {
            "ports_scan": default_ports(),
            "nse_broadcast": true,
            "service_versions": true
        },
        "pushes": {"enabled": false, "ntfy_url": "", "telegram_token": "", "telegram_chat": ""},
        "watchlist": [],
        "retention": {
            "signals": 7, "hosts_history": 14, "scores": 30,
            "stations": 7, "events": 30, "ports_closed": 7
        },
        "gateway_watch": true,
        "threat": {
            "unknown_vendor_warn": true,
            "new_open_port": 15,
            "weights": {
                "untrusted": 25, "unknown": 10, "no_vendor": 15,
                "random_mac": 15, "per_port": 6, "max_ports": 30,
                "weak_svc": 10, "danger_port": 15
            }
        },
        "muted_rules": {}
    })
}

fn default_ports() -> Vec<u16> {
    vec![
        22, 53, 80, 123, 443, 445, 554, 1900, 5060, 5353, 8000, 8080, 8443, 8888, 9090, 49152,
    ]
}

fn deep_merge(base: &mut Value, over: &Value) {
    match (base, over) {
        (Value::Object(dst), Value::Object(src)) => {
            for (k, v) in src {
                if let Some(slot) = dst.get_mut(k) {
                    if slot.is_object() && v.is_object() {
                        deep_merge(slot, v);
                        continue;
                    }
                }
                dst.insert(k.clone(), v.clone());
            }
        }
        (dst, src) => *dst = src.clone(),
    }
}

pub fn dig<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    let mut cur = v;
    for k in keys {
        cur = cur.as_object()?.get(*k)?;
    }
    Some(cur)
}

pub fn dig_i64(v: &Value, keys: &[&str], default: i64) -> i64 {
    dig(v, keys)
        .and_then(|x| x.as_i64().or_else(|| x.as_u64().map(|n| n as i64)))
        .unwrap_or(default)
}

pub fn dig_u64(v: &Value, keys: &[&str], default: u64) -> u64 {
    dig_i64(v, keys, default as i64).max(0) as u64
}

pub fn dig_str(v: &Value, keys: &[&str], default: &str) -> String {
    dig(v, keys)
        .and_then(|x| x.as_str())
        .unwrap_or(default)
        .to_string()
}

pub fn dig_bool(v: &Value, keys: &[&str], default: bool) -> bool {
    dig(v, keys).and_then(|x| x.as_bool()).unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn setup_and_redact() {
        let cfg = Config::from_overlay(
            PathBuf::from("x"),
            json!({"panel": {"password": "", "auth": true}}),
        );
        assert!(cfg.setup_needed());
        let cfg2 = Config::from_overlay(
            PathBuf::from("x"),
            json!({"panel": {"password": "salt|hash", "auth": true}}),
        );
        assert!(!cfg2.setup_needed());
        let cfg3 = Config::from_overlay(
            PathBuf::from("x"),
            json!({"panel": {"password": "abc|def"}, "pushes": {"telegram_token": "SECRET"}}),
        );
        let pubd = cfg3.public_dict();
        assert_eq!(pubd["panel"]["password"], "");
        assert_eq!(pubd["panel"]["password_set"], true);
        assert_eq!(pubd["pushes"]["telegram_token"], "***");
        assert_eq!(pubd["pushes"]["telegram_token_set"], true);
    }

    #[test]
    fn merge_keeps_secrets() {
        let mut cfg = Config::from_overlay(
            PathBuf::from("x"),
            json!({"panel": {"password": "keep|me"}, "intervalos": {"lan": 60}}),
        );
        cfg.merge_patch(json!({"panel": {"password": ""}, "intervalos": {"lan": 90}}));
        assert_eq!(cfg.panel_password(), "keep|me");
        assert_eq!(cfg.lan_interval(), 90);
    }

    #[test]
    fn save_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cfg.json");
        let cfg = Config::from_overlay(path.clone(), json!({"intervalos": {"lan": 42}}));
        cfg.save().unwrap();
        let loaded = Config::load(&path).unwrap();
        assert_eq!(loaded.lan_interval(), 42);
    }
}
