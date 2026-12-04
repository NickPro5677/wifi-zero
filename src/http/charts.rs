//! Gráficos SVG que el panel pide como imágenes.

use serde_json::Value;

use crate::db::Db;

pub fn svg_signal(db: &Db, bssid: Option<&str>) -> String {
    let w = 760.0;
    let h = 180.0;
    let pts = db.signal_trend(bssid, 120).unwrap_or_default();
    if pts.is_empty() {
        return empty(w, h, "sin datos");
    }
    let times: Vec<f64> = pts
        .iter()
        .map(|p| p.get("ts").and_then(|v| v.as_i64()).unwrap_or(0) as f64)
        .collect();
    let rssis: Vec<f64> = pts
        .iter()
        .map(|p| p.get("rssi").and_then(|v| v.as_i64()).unwrap_or(-100) as f64)
        .collect();
    let t0 = times.iter().cloned().fold(f64::MAX, f64::min);
    let t1 = times.iter().cloned().fold(f64::MIN, f64::max);
    let span = (t1 - t0).max(1.0);
    let r0 = rssis.iter().cloned().fold(f64::MAX, f64::min);
    let r1 = rssis.iter().cloned().fold(f64::MIN, f64::max);
    let rspan = (r1 - r0).max(1.0);
    let mut path = Vec::new();
    for (t, y) in times.iter().zip(rssis.iter()) {
        let px = 10.0 + ((*t - t0) / span) * (w - 30.0);
        let py = 150.0 - ((*y - r0) / rspan) * (h - 45.0);
        path.push(format!("{px:.1},{py:.1}"));
    }
    let color = if rssis.iter().cloned().fold(f64::MAX, f64::min) < -70.0 {
        "#e8c66a"
    } else {
        "#7ab89f"
    };
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{w}\" height=\"{h}\"><polyline points=\"{}\" fill=\"none\" stroke=\"{color}\" stroke-width=\"1.5\"/></svg>",
        path.join(" ")
    )
}

pub fn svg_uptime(db: &Db, ip: &str) -> String {
    let w = 760.0;
    let h = 60.0;
    let pts = db.host_history(ip, 120).unwrap_or_default();
    if pts.is_empty() {
        return empty(w, h, "sin historia");
    }
    let times: Vec<f64> = pts.iter().map(ts_f).collect();
    let t0 = times.iter().cloned().fold(f64::MAX, f64::min);
    let t1 = times.iter().cloned().fold(f64::MIN, f64::max);
    let span = (t1 - t0).max(1.0);
    let mut blocks = String::new();
    for p in &pts {
        let t = ts_f(p);
        let x = 10.0 + (t - t0) / span * (w - 30.0);
        let on = p.get("state").and_then(|v| v.as_i64()).unwrap_or(0) != 0;
        let y = if on { 10 } else { 40 };
        let fill = if on { "#6fce9a" } else { "#e07a7a" };
        blocks.push_str(&format!(
            "<rect x=\"{x:.1}\" y=\"{y}\" width=\"2.2\" height=\"6\" fill=\"{fill}\"/>"
        ));
    }
    format!("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{w}\" height=\"{h}\">{blocks}</svg>")
}

pub fn svg_risk(db: &Db, ip: &str) -> String {
    let w = 760.0;
    let h = 120.0;
    let pts = db.score_history(ip, 43200).unwrap_or_default();
    if pts.is_empty() {
        return empty(w, h, "sin historial de riesgo");
    }
    let times: Vec<f64> = pts.iter().map(ts_f).collect();
    let vals: Vec<f64> = pts
        .iter()
        .map(|p| p.get("score").and_then(|v| v.as_i64()).unwrap_or(0) as f64)
        .collect();
    let t0 = times.iter().cloned().fold(f64::MAX, f64::min);
    let t1 = times.iter().cloned().fold(f64::MIN, f64::max);
    let span = (t1 - t0).max(1.0);
    let mut path = Vec::new();
    for (t, y) in times.iter().zip(vals.iter()) {
        let px = 10.0 + ((*t - t0) / span) * (w - 30.0);
        let py = h - 15.0 - (*y / 100.0) * (h - 40.0);
        path.push(format!("{px:.1},{py:.1}"));
    }
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{w}\" height=\"{h}\"><polyline points=\"{}\" fill=\"none\" stroke=\"#e8c66a\" stroke-width=\"1.5\"/></svg>",
        path.join(" ")
    )
}

fn empty(w: f64, h: f64, msg: &str) -> String {
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{w}\" height=\"{h}\"><text x=\"10\" y=\"20\" fill=\"#555\" font-size=\"12\">{msg}</text></svg>"
    )
}

fn ts_f(p: &Value) -> f64 {
    p.get("ts").and_then(|v| v.as_i64()).unwrap_or(0) as f64
}
