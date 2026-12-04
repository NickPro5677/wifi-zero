//! Alertas con un tiempo de silencio por regla y entidad (IP, MAC o BSSID).

use std::collections::HashMap;

use crate::unix_now;

pub const COOLDOWNS: &[(&str, i64)] = &[
    ("new_host", 60),
    ("mac_change", 300),
    ("offline", 600),
    ("new_ap", 900),
    ("ap_encryption_downgrade", 1800),
    ("ap_twin", 360),
    ("new_port", 300),
    ("watchlist_down", 300),
    ("watchlist_unknown", 600),
    ("ap_reconnect", 120),
    ("mac_randomized", 1800),
    ("ip_conflict", 600),
    ("gateway_changed", 1800),
    ("ap_open", 1800),
];

fn cooldown(rule: &str) -> i64 {
    COOLDOWNS
        .iter()
        .find(|(k, _)| *k == rule)
        .map(|(_, v)| *v)
        .unwrap_or(0)
}

pub struct Rules<F> {
    last: HashMap<(String, String), i64>,
    emit: F,
}

impl<F> Rules<F>
where
    F: FnMut(&str, &str, &str, Option<&str>, Option<&str>) -> bool,
{
    pub fn new(emit: F) -> Self {
        Self {
            last: HashMap::new(),
            emit,
        }
    }

    fn allowed(&mut self, rule: &str, entity: &str) -> bool {
        let now = unix_now();
        let key = (rule.to_string(), entity.to_string());
        let prev = self.last.get(&key).copied().unwrap_or(0);
        if now - prev < cooldown(rule) {
            return false;
        }
        self.last.insert(key, now);
        true
    }

    fn dedupe(
        &mut self,
        rule: &str,
        level: &str,
        message: &str,
        ip: Option<&str>,
        mac: Option<&str>,
    ) -> bool {
        let entity = ip.or(mac).unwrap_or(message);
        let entity: String = entity.chars().take(60).collect();
        if !self.allowed(rule, &entity) {
            return false;
        }
        (self.emit)(rule, level, message, ip, mac)
    }

    pub fn host_seen(
        &mut self,
        ip: &str,
        mac: Option<&str>,
        vendor: Option<&str>,
        is_new: bool,
        replaced_mac: Option<&str>,
        trusted: Option<bool>,
        watch_label: Option<&str>,
    ) {
        if is_new {
            if trusted == Some(false) {
                let msg = format!(
                    "Intruso (MAC no confiable) entró en la red: {ip} ({}, {})",
                    mac.unwrap_or("?"),
                    vendor.unwrap_or("?")
                );
                self.dedupe("new_host", "crit", &msg, Some(ip), mac);
            } else if trusted != Some(true) {
                let msg = format!(
                    "Nuevo host en la red: {ip} ({}, {})",
                    mac.unwrap_or("?"),
                    vendor.unwrap_or("?")
                );
                self.dedupe("new_host", "warn", &msg, Some(ip), mac);
            }
        }
        if let (Some(old), Some(new_mac)) = (replaced_mac, mac) {
            if !old.is_empty() && old != new_mac {
                let msg = format!("IP {ip} CAMBIÓ de MAC {old} → {new_mac} (¿spoofing?)");
                self.dedupe("mac_change", "crit", &msg, Some(ip), Some(new_mac));
            }
        }
        if let Some(label) = watch_label {
            if trusted != Some(true) {
                let msg = format!(
                    "Dispositivo watchlist ' {label}' ({}) llegó DESCONOCIDO",
                    mac.unwrap_or("?")
                );
                self.dedupe("watchlist_unknown", "warn", &msg, Some(ip), mac);
            }
        }
    }

    pub fn mac_randomized(&mut self, ip: &str, mac: &str, vendor: Option<&str>) {
        let msg = format!(
            "MAC randomizada (LAA) detectada: {ip} ({mac}, {}) — ¿privacidad o evasión?",
            vendor.unwrap_or("?")
        );
        self.dedupe("mac_randomized", "warn", &msg, Some(ip), Some(mac));
    }

    pub fn ip_conflict(&mut self, ip: &str, macs: &[String]) {
        let shown = macs.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
        let msg = format!("CONFLICTO DE IP: {ip} responde con {shown}");
        let mac = macs.first().map(|s| s.as_str());
        self.dedupe("ip_conflict", "crit", &msg, Some(ip), mac);
    }

    pub fn gateway_changed(&mut self, old_mac: &str, new_mac: &str, gw_ip: &str) {
        let msg = format!("⚠ GATEWAY {gw_ip} cambió de MAC {old_mac} → {new_mac} (¿MITM?)");
        self.dedupe("gateway_changed", "crit", &msg, Some(gw_ip), Some(new_mac));
    }

    pub fn host_offline(
        &mut self,
        ip: &str,
        mac: Option<&str>,
        critical_label: Option<&str>,
        trusted: Option<bool>,
    ) {
        if critical_label.is_some() && trusted != Some(true) {
            let label = critical_label.unwrap_or("crítico");
            let msg = format!(
                "⚠ DISPOSITIVO CRÍTICO OFFLINE: {label} ({ip}, {})",
                mac.unwrap_or("?")
            );
            self.dedupe("watchlist_down", "crit", &msg, Some(ip), mac);
        } else if trusted != Some(false) {
            let msg = format!("Host fuera de red: {ip}");
            self.dedupe("offline", "info", &msg, Some(ip), mac);
        }
    }

    pub fn port_new(&mut self, ip: &str, port: i64, service: Option<&str>) {
        let msg = format!(
            "Puerto abierto nuevo en {ip}: {port}/tcp ({})",
            service.unwrap_or("?")
        );
        self.dedupe("new_port", "warn", &msg, Some(ip), None);
    }

    pub fn ap_new(
        &mut self,
        bssid: &str,
        ssid: Option<&str>,
        channel: Option<i64>,
        rssi: Option<i64>,
        encryption: &str,
    ) {
        let name = ssid.unwrap_or("<oculto>");
        let msg = format!(
            "AP nuevo visible: {name} (BSSID {bssid}, canal {}, RSSI {}, {encryption})",
            channel.map(|c| c.to_string()).unwrap_or_else(|| "?".into()),
            rssi.map(|r| r.to_string()).unwrap_or_else(|| "?".into())
        );
        self.dedupe("new_ap", "warn", &msg, None, Some(bssid));
        if encryption.is_empty() || encryption == "OPEN" {
            let msg = format!(
                "AP ABIERTO (SIN CIFRADO) visible: {name} (BSSID {bssid}, canal {})",
                channel.map(|c| c.to_string()).unwrap_or_else(|| "?".into())
            );
            self.dedupe("ap_open", "crit", &msg, None, Some(bssid));
        }
    }

    pub fn ap_encryption_downgrade(&mut self, bssid: &str, old_enc: &str, new_enc: &str) {
        let msg = format!("ALERTA: BSSID {bssid} bajó cifrado {old_enc}→ {new_enc}");
        self.dedupe("ap_encryption_downgrade", "crit", &msg, None, Some(bssid));
    }

    pub fn ap_twin(&mut self, ssid: &str) {
        let msg = format!("SSID clonado/doble visible: '{ssid}' (posible evil-twin)");
        self.dedupe("ap_twin", "warn", &msg, None, None);
    }
}

pub fn encryption_rank(enc: &str) -> i32 {
    match enc {
        "OPEN" => 0,
        "WEP" => 1,
        "WPA" => 2,
        "WPA2" => 3,
        "WPA3" => 4,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn capturing() -> (
        Rules<impl FnMut(&str, &str, &str, Option<&str>, Option<&str>) -> bool>,
        Arc<Mutex<Vec<(String, String)>>>,
    ) {
        let fired = Arc::new(Mutex::new(Vec::new()));
        let f2 = fired.clone();
        let rules = Rules::new(move |rule, level, _, _, _| {
            f2.lock()
                .unwrap()
                .push((rule.to_string(), level.to_string()));
            true
        });
        (rules, fired)
    }

    #[test]
    fn gateway_conflict_mac_and_open_ap() {
        let (mut r, fired) = capturing();
        r.gateway_changed("aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb", "192.168.1.1");
        assert_eq!(fired.lock().unwrap()[0].0, "gateway_changed");
        assert_eq!(fired.lock().unwrap()[0].1, "crit");

        let (mut r, fired) = capturing();
        r.ip_conflict("192.168.1.50", &["aa:1".into(), "bb:2".into()]);
        r.ip_conflict("192.168.1.50", &["aa:1".into(), "bb:2".into()]);
        assert_eq!(fired.lock().unwrap().len(), 1);

        let (mut r, fired) = capturing();
        r.mac_randomized("192.168.1.60", "02:00:00:00:00:01", None);
        assert_eq!(fired.lock().unwrap()[0].0, "mac_randomized");

        let (mut r, fired) = capturing();
        r.ap_new(
            "cc:cc:cc:cc:cc:cc",
            Some("VECINO"),
            Some(6),
            Some(-60),
            "OPEN",
        );
        let names: Vec<_> = fired.lock().unwrap().iter().map(|x| x.0.clone()).collect();
        assert!(names.contains(&"ap_open".into()));
        assert!(names.contains(&"new_ap".into()));
    }

    #[test]
    fn offline_transition() {
        let (mut r, fired) = capturing();
        r.host_offline("192.168.1.10", Some("aa:bb:cc:dd:ee:ff"), None, None);
        assert_eq!(fired.lock().unwrap()[0].0, "offline");
    }
}
