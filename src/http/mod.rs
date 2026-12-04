//! Panel HTTP: la API que ya usa la PWA, los estáticos y los eventos en vivo.
//!
//! El teléfono no habla con la base ni con `ip`. Todo pasa por estas rutas.

mod charts;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, Method, Request, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response, Sse};
use axum::routing::{any, get, post};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

use crate::auth;
use crate::runtime::host_profile;
use crate::scanner::wifi;
use crate::{supervisor, unix_now, App, VERSION};

pub async fn serve(app: Arc<App>) -> anyhow::Result<()> {
    let port = std::env::var("WZ_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| app.config().panel_port());
    let bind = app.config().panel_bind();
    let addr = format!("{bind}:{port}");
    std::fs::write(
        app.base.join("logs").join("server.pid"),
        std::process::id().to_string(),
    )?;
    std::fs::write(
        app.base.join("logs").join("supervisor.pid"),
        std::process::id().to_string(),
    )?;

    let pump = app.clone();
    tokio::spawn(async move {
        let mut last = pump.db.last_event_id();
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tick.tick().await;
            if let Ok(evs) = pump.db.events_since(last, 80) {
                for e in evs {
                    if let Some(id) = e.get("id").and_then(|v| v.as_i64()) {
                        last = last.max(id);
                    }
                    let _ = pump.sse.send(e.to_string());
                }
            }
        }
    });

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("panel http://{addr}  auth={}", app.config().auth_enabled());
    let app_for_stop = app.clone();
    axum::serve(
        listener,
        router(app).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        supervisor::stop_monitor(&app_for_stop);
    })
    .await?;
    Ok(())
}

fn router(app: Arc<App>) -> axum::Router {
    axum::Router::new()
        .route("/", get(page_index))
        .route("/login", get(page_login))
        .route("/login.html", get(page_login))
        .route("/setup", get(page_setup))
        .route("/setup.html", get(page_setup))
        .route("/host.html", get(page_host))
        .route("/app.js", get(static_js))
        .route("/style.css", get(static_css))
        .route("/favicon.svg", get(static_svg))
        .route("/manifest.webmanifest", get(static_manifest))
        .route("/sw.js", get(static_sw))
        .route("/icon-192.png", get(static_icon))
        .route("/icon-512.png", get(static_icon))
        .route("/api/login", post(login))
        .route("/api/setup", post(setup))
        .route("/api/setup/status", get(setup_status))
        .route("/api/password", post(password))
        .route(
            "/api/config",
            get(config_get).put(config_put).post(config_put),
        )
        .route("/api/stats", get(stats))
        .route("/api/health", get(health))
        .route("/api/dashboard", get(dashboard))
        .route("/api/control/status", get(health))
        .route("/api/control/start", post(control_start))
        .route("/api/control/stop", post(control_stop))
        .route("/api/control/restart", post(control_restart))
        .route("/api/control/pause", post(control_pause))
        .route("/api/control/resume", post(control_resume))
        .route("/api/control/scan", post(scan))
        .route("/api/scan", post(scan))
        .route("/api/checks", post(checks))
        .route("/api/backup", post(backup))
        .route("/api/logs", get(logs))
        .route("/api/hosts", get(hosts))
        .route("/api/hosts/:ip/risk", get(host_risk))
        .route("/api/hosts/:ip", get(host_one))
        .route("/api/aps", get(aps))
        .route("/api/aps/signals", get(ap_signals))
        .route("/api/wifi/scan", get(wifi_get).post(wifi_post))
        .route("/api/wifi/link", get(wifi_link))
        .route(
            "/api/whitelist",
            get(wl_get).post(wl_post).delete(wl_delete),
        )
        .route("/api/events", get(events))
        .route("/api/topology", get(topology))
        .route("/api/rules/mute", post(mute))
        .route("/export/hosts.csv", get(csv_hosts))
        .route("/export/events.csv", get(csv_events))
        .route("/chart/signals.svg", get(chart_signal))
        .route("/chart/uptime.svg", get(chart_uptime))
        .route("/chart/risk.svg", get(chart_risk))
        .route("/sse/events", get(sse))
        .fallback(any(not_found))
        .layer(middleware::from_fn(security_headers))
        .with_state(app)
}

async fn security_headers(req: Request<Body>, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    h.insert(header::X_FRAME_OPTIONS, "DENY".parse().unwrap());
    res
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM");
        tokio::select! {
            _ = ctrl_c => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
}

// ---------------------------------------------------------------- páginas

async fn page_index(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if app.config().setup_needed() {
        return redirect("/setup");
    }
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    file(&app, "index.html", "text/html; charset=utf-8", "no-store")
}

async fn page_login(State(app): State<Arc<App>>) -> Response {
    if app.config().setup_needed() {
        return redirect("/setup");
    }
    file(&app, "login.html", "text/html; charset=utf-8", "no-store")
}

async fn page_setup(State(app): State<Arc<App>>) -> Response {
    file(&app, "setup.html", "text/html; charset=utf-8", "no-store")
}

async fn page_host(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    file(&app, "host.html", "text/html; charset=utf-8", "no-store")
}

async fn static_js(State(app): State<Arc<App>>) -> Response {
    file(
        &app,
        "app.js",
        "text/javascript; charset=utf-8",
        "public, max-age=60",
    )
}
async fn static_css(State(app): State<Arc<App>>) -> Response {
    file(
        &app,
        "style.css",
        "text/css; charset=utf-8",
        "public, max-age=60",
    )
}
async fn static_svg(State(app): State<Arc<App>>) -> Response {
    file(
        &app,
        "favicon.svg",
        "image/svg+xml",
        "public, max-age=86400",
    )
}
async fn static_manifest(State(app): State<Arc<App>>) -> Response {
    file(
        &app,
        "manifest.webmanifest",
        "application/manifest+json",
        "public, max-age=3600",
    )
}
async fn static_sw(State(app): State<Arc<App>>) -> Response {
    file(&app, "sw.js", "text/javascript; charset=utf-8", "no-cache")
}
async fn static_icon(State(app): State<Arc<App>>, uri: Uri) -> Response {
    let name = uri.path().trim_start_matches('/');
    let path = app.base.join("panel").join(name);
    if path.is_file() {
        return file(&app, name, "image/png", "public, max-age=86400");
    }
    file(
        &app,
        "favicon.svg",
        "image/svg+xml",
        "public, max-age=86400",
    )
}

// ---------------------------------------------------------------- API

async fn login(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    if let Err(res) = csrf(&app, &headers) {
        return res;
    }
    let ip = peer.ip().to_string();
    if login_blocked(&app, &ip) {
        return json_res(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "demasiados intentos, espera 10 min"}),
        );
    }
    let data = match parse_json(&body) {
        Ok(v) => v,
        Err(res) => return res,
    };
    let cfg = app.config();
    let user = data.get("user").and_then(|v| v.as_str()).unwrap_or("");
    let pw = data.get("password").and_then(|v| v.as_str()).unwrap_or("");
    if user == cfg.panel_user() && auth::verify_password(pw, &cfg.panel_password()) {
        let tok = auth::create_token(&cfg.panel_user());
        return json_res(
            StatusCode::OK,
            json!({"token": tok, "user": cfg.panel_user()}),
        );
    }
    login_fail(&app, &ip);
    json_res(
        StatusCode::UNAUTHORIZED,
        json!({"error": "credenciales inválidas"}),
    )
}

async fn setup(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    uri: Uri,
    body: Bytes,
) -> Response {
    if let Err(res) = authorize(&app, &Method::POST, &uri, &headers, peer) {
        return res;
    }
    if let Err(res) = csrf(&app, &headers) {
        return res;
    }
    if !app.config().setup_needed() {
        return json_res(StatusCode::BAD_REQUEST, json!({"error": "ya configurado"}));
    }
    let data = match parse_json(&body) {
        Ok(v) => v,
        Err(res) => return res,
    };
    let pw = data.get("password").and_then(|v| v.as_str()).unwrap_or("");
    if pw.len() < 6 {
        return json_res(
            StatusCode::BAD_REQUEST,
            json!({"error": "contraseña demasiado corta (mín. 6)"}),
        );
    }
    let user = data
        .get("user")
        .and_then(|v| v.as_str())
        .unwrap_or("admin")
        .trim();
    let user = if user.is_empty() { "admin" } else { user };
    let mut cfg = app.config();
    let bind = data
        .get("bind")
        .and_then(|v| v.as_str())
        .unwrap_or(&cfg.panel_bind())
        .to_string();
    if let Some(panel) = cfg.data.get_mut("panel").and_then(|v| v.as_object_mut()) {
        panel.insert("user".into(), json!(user));
        panel.insert("bind".into(), json!(bind));
        panel.insert("auth".into(), json!(true));
    }
    cfg.set_password_hash(&auth::hash_password(pw));
    let issues = cfg.validar();
    if !issues.is_empty() {
        return json_res(
            StatusCode::BAD_REQUEST,
            json!({"error": "config inválida", "issues": issues}),
        );
    }
    if let Err(e) = cfg.save() {
        return json_res(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": e.to_string()}),
        );
    }
    let _ = app.reload_config();
    if data
        .get("start_monitor")
        .and_then(|v| v.as_bool())
        .unwrap_or(true)
    {
        supervisor::start_monitor(&app);
    }
    let tok = auth::create_token(user);
    json_res(
        StatusCode::OK,
        json!({"ok": true, "token": tok, "user": user}),
    )
}

async fn setup_status(State(app): State<Arc<App>>) -> Response {
    let cfg = app.config();
    let profile = host_profile();
    json_res(
        StatusCode::OK,
        json!({
            "setup_needed": cfg.setup_needed(),
            "user": cfg.panel_user(),
            "bind": cfg.panel_bind(),
            "port": cfg.panel_port(),
            "runtime": profile.get("runtime").cloned().unwrap_or(json!("unknown")),
            "recommended_bind": profile.get("recommended_bind").cloned().unwrap_or(json!("127.0.0.1")),
            "wifi_scan_available": profile.get("wifi_scan_available").cloned().unwrap_or(json!(false)),
            "wifi_nearby_optional": true,
            "hints": profile.get("hints").cloned().unwrap_or(json!([])),
        }),
    )
}

async fn password(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    if let Err(res) = gate(&app, &headers, &uri, peer) {
        return res;
    }
    let data = match parse_json(&body) {
        Ok(v) => v,
        Err(res) => return res,
    };
    let old = data
        .get("old_password")
        .or_else(|| data.get("current"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let new = data
        .get("password")
        .or_else(|| data.get("new_password"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if new.len() < 6 {
        return json_res(
            StatusCode::BAD_REQUEST,
            json!({"error": "contraseña demasiado corta (mín. 6)"}),
        );
    }
    let mut cfg = app.config();
    if !cfg.panel_password().is_empty() && !auth::verify_password(old, &cfg.panel_password()) {
        return json_res(
            StatusCode::UNAUTHORIZED,
            json!({"error": "contraseña actual incorrecta"}),
        );
    }
    cfg.set_password_hash(&auth::hash_password(new));
    if let Some(user) = data.get("user").and_then(|v| v.as_str()) {
        if let Some(panel) = cfg.data.get_mut("panel").and_then(|v| v.as_object_mut()) {
            panel.insert("user".into(), json!(user));
        }
    }
    if let Err(e) = cfg.save() {
        return json_res(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": e.to_string()}),
        );
    }
    let _ = app.reload_config();
    json_res(StatusCode::OK, json!({"ok": true}))
}

async fn config_get(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    json_res(
        StatusCode::OK,
        json!({"config": app.config().public_dict()}),
    )
}

async fn config_put(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    if let Err(res) = gate(&app, &headers, &uri, peer) {
        return res;
    }
    let data = match parse_json(&body) {
        Ok(v) => v,
        Err(res) => return res,
    };
    let patch = data
        .get("config")
        .cloned()
        .filter(|v| v.is_object())
        .unwrap_or(data);
    let mut cfg = app.config();
    let old_bind = cfg.panel_bind();
    let old_port = cfg.panel_port();
    cfg.merge_patch(patch);
    let issues = cfg.validar();
    if !issues.is_empty() {
        return json_res(
            StatusCode::BAD_REQUEST,
            json!({"error": "config inválida", "issues": issues}),
        );
    }
    if let Err(e) = cfg.save() {
        return json_res(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": e.to_string()}),
        );
    }
    let cfg = match app.reload_config() {
        Ok(c) => c,
        Err(e) => {
            return json_res(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": e.to_string()}),
            )
        }
    };
    let restart = cfg.panel_bind() != old_bind || cfg.panel_port() != old_port;
    json_res(
        StatusCode::OK,
        json!({
            "ok": true,
            "config": cfg.public_dict(),
            "restart_required": restart,
            "msg": if restart { "reinicia el supervisor para aplicar bind/port" } else { "aplicado" },
        }),
    )
}

async fn stats(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    match app.db.stats() {
        Ok(v) => json_res(StatusCode::OK, v),
        Err(e) => json_res(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": e.to_string()}),
        ),
    }
}

async fn health(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    json_res(StatusCode::OK, health_body(&app))
}

async fn dashboard(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    let cfg = app.config();
    let hosts = app.db.hosts_with_threat(&cfg).unwrap_or_default();
    let aps = app.db.aps_scored(&cfg).unwrap_or_default();
    let mut st = app.db.stats().unwrap_or(json!({}));
    let crit = hosts
        .iter()
        .filter(|h| h.get("tier").and_then(|v| v.as_str()) == Some("crit"))
        .count();
    let warn = hosts
        .iter()
        .filter(|h| h.get("tier").and_then(|v| v.as_str()) == Some("warn"))
        .count();
    if let Some(obj) = st.as_object_mut() {
        obj.insert("crit_hosts".into(), json!(crit));
        obj.insert("warn_hosts".into(), json!(warn));
    }
    json_res(
        StatusCode::OK,
        json!({
            "stats": st,
            "hosts": hosts,
            "aps": aps,
            "networks": app.db.networks().unwrap_or_default(),
            "stations": app.db.stations_recent(8).unwrap_or_default(),
            "whitelist": app.db.whitelist().unwrap_or_default(),
            "events": app.db.events_since(0, 80).unwrap_or_default(),
            "health": health_body(&app),
        }),
    )
}

async fn hosts(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    match app.db.hosts_with_threat(&app.config()) {
        Ok(v) => json_res(StatusCode::OK, json!(v)),
        Err(e) => json_res(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": e.to_string()}),
        ),
    }
}

async fn host_one(
    State(app): State<Arc<App>>,
    Path(ip): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    let Some(mut hit) = app.db.host_by_ip(&ip).unwrap_or(None) else {
        return json_res(StatusCode::OK, Value::Null);
    };
    if let Some(obj) = hit.as_object_mut() {
        obj.insert(
            "history".into(),
            json!(app.db.host_history(&ip, 120).unwrap_or_default()),
        );
        obj.insert(
            "ports".into(),
            json!(app.db.all_ports(Some(&ip)).unwrap_or_default()),
        );
        obj.insert(
            "risk".into(),
            json!(app.db.score_history(&ip, 1440).unwrap_or_default()),
        );
        let ev = app.db.all_events(300).unwrap_or_default();
        let mine: Vec<_> = ev
            .into_iter()
            .filter(|e| e.get("ip").and_then(|v| v.as_str()) == Some(ip.as_str()))
            .collect();
        obj.insert("events".into(), json!(mine));
    }
    json_res(StatusCode::OK, hit)
}

async fn host_risk(
    State(app): State<Arc<App>>,
    Path(ip): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    json_res(
        StatusCode::OK,
        json!({"risk": app.db.score_history(&ip, 1440).unwrap_or_default()}),
    )
}

async fn aps(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    let cfg = app.config();
    json_res(
        StatusCode::OK,
        json!({
            "aps": app.db.aps_scored(&cfg).unwrap_or_default(),
            "networks": app.db.networks().unwrap_or_default(),
            "stations": app.db.stations_recent(20).unwrap_or_default(),
        }),
    )
}

#[derive(Deserialize)]
struct BssidQ {
    bssid: Option<String>,
}

async fn ap_signals(
    State(app): State<Arc<App>>,
    Query(q): Query<BssidQ>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    let sig = app
        .db
        .signal_trend(q.bssid.as_deref(), 120)
        .unwrap_or_default();
    json_res(StatusCode::OK, json!({"signals": sig}))
}

async fn wifi_get(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    json_res(StatusCode::OK, wifi::scan_nearby(Some(&app.db), false))
}

async fn wifi_post(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    _body: Bytes,
) -> Response {
    if let Err(res) = gate(&app, &headers, &uri, peer) {
        return res;
    }
    let persist = uri
        .query()
        .map(|q| !q.contains("persist=0") && !q.contains("persist=false"))
        .unwrap_or(true);
    json_res(StatusCode::OK, wifi::scan_nearby(Some(&app.db), persist))
}

async fn wifi_link(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    let mon = {
        let m = app.mon.lock().unwrap_or_else(|e| e.into_inner());
        let snap = m
            .live
            .connection
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        snap
    };
    json_res(
        StatusCode::OK,
        json!({"ok": true, "live": wifi::connection_status(), "monitor": mon}),
    )
}

async fn wl_get(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    json_res(
        StatusCode::OK,
        json!({"whitelist": app.db.whitelist().unwrap_or_default()}),
    )
}

async fn wl_post(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    if let Err(res) = gate(&app, &headers, &uri, peer) {
        return res;
    }
    let data = match parse_json(&body) {
        Ok(v) => v,
        Err(res) => return res,
    };
    let mac = data
        .get("mac")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if mac.is_empty() {
        return json_res(StatusCode::BAD_REQUEST, json!({"error": "mac requerido"}));
    }
    let label = data
        .get("label")
        .or_else(|| data.get("vendor"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let trusted = if data
        .get("trusted")
        .and_then(|v| v.as_bool())
        .unwrap_or(true)
    {
        1
    } else {
        0
    };
    if let Err(e) = app.db.add_whitelist(&mac, label, trusted) {
        return json_res(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": e.to_string()}),
        );
    }
    json_res(StatusCode::OK, json!({"ok": true}))
}

async fn wl_delete(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = gate(&app, &headers, &uri, peer) {
        return res;
    }
    let mac = query_param(&uri, "mac")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if mac.is_empty() {
        return json_res(StatusCode::BAD_REQUEST, json!({"error": "mac requerido"}));
    }
    let _ = app.db.delete_whitelist(&mac);
    json_res(StatusCode::OK, json!({"ok": true}))
}

#[derive(Deserialize)]
struct SinceQ {
    since: Option<i64>,
}

async fn events(
    State(app): State<Arc<App>>,
    Query(q): Query<SinceQ>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    json_res(
        StatusCode::OK,
        json!({"events": app.db.events_since(q.since.unwrap_or(0), 300).unwrap_or_default()}),
    )
}

async fn topology(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    json_res(StatusCode::OK, crate::scanner::lan::interfaces_json())
}

async fn mute(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    if let Err(res) = gate(&app, &headers, &uri, peer) {
        return res;
    }
    let data = match parse_json(&body) {
        Ok(v) => v,
        Err(res) => return res,
    };
    let rule = data
        .get("rule")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if rule.is_empty() {
        return json_res(StatusCode::BAD_REQUEST, json!({"error": "rule requerido"}));
    }
    let mut cfg = app.config();
    let muted = cfg
        .data
        .as_object_mut()
        .unwrap()
        .entry("muted_rules")
        .or_insert_with(|| json!({}));
    let obj = muted.as_object_mut().unwrap();
    if data.get("clear").and_then(|v| v.as_bool()).unwrap_or(false) {
        obj.remove(&rule);
    } else {
        let minutes = data.get("minutes").and_then(|v| v.as_i64());
        let until = match minutes {
            Some(m) if m >= 0 => unix_now() + m * 60,
            _ => -1,
        };
        obj.insert(rule, json!(until));
    }
    let snapshot = cfg.data.get("muted_rules").cloned().unwrap_or(json!({}));
    if let Err(e) = cfg.save() {
        return json_res(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": e.to_string()}),
        );
    }
    let _ = app.reload_config();
    json_res(StatusCode::OK, json!({"ok": true, "muted_rules": snapshot}))
}

async fn scan(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    _body: Bytes,
) -> Response {
    if let Err(res) = authorize(&app, &Method::POST, &uri, &headers, peer) {
        return res;
    }
    if let Err(res) = csrf(&app, &headers) {
        return res;
    }
    let (_ok, msg) = supervisor::trigger_scan(&app);
    json_res(StatusCode::OK, json!({"ok": true, "msg": msg}))
}

async fn control_start(
    s: State<Arc<App>>,
    h: HeaderMap,
    u: Uri,
    c: ConnectInfo<SocketAddr>,
    b: Bytes,
) -> Response {
    control(s, h, u, c, b, "start").await
}
async fn control_stop(
    s: State<Arc<App>>,
    h: HeaderMap,
    u: Uri,
    c: ConnectInfo<SocketAddr>,
    b: Bytes,
) -> Response {
    control(s, h, u, c, b, "stop").await
}
async fn control_restart(
    s: State<Arc<App>>,
    h: HeaderMap,
    u: Uri,
    c: ConnectInfo<SocketAddr>,
    b: Bytes,
) -> Response {
    control(s, h, u, c, b, "restart").await
}
async fn control_pause(
    s: State<Arc<App>>,
    h: HeaderMap,
    u: Uri,
    c: ConnectInfo<SocketAddr>,
    b: Bytes,
) -> Response {
    control(s, h, u, c, b, "pause").await
}
async fn control_resume(
    s: State<Arc<App>>,
    h: HeaderMap,
    u: Uri,
    c: ConnectInfo<SocketAddr>,
    b: Bytes,
) -> Response {
    control(s, h, u, c, b, "resume").await
}

async fn control(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    _body: Bytes,
    action: &str,
) -> Response {
    if let Err(res) = gate(&app, &headers, &uri, peer) {
        return res;
    }
    let (ok, msg) = match action {
        "start" => supervisor::start_monitor(&app),
        "stop" => supervisor::stop_monitor(&app),
        "restart" => supervisor::restart_monitor(&app),
        "pause" => supervisor::pause_monitor(&app),
        "resume" => supervisor::resume_monitor(&app),
        _ => (false, "acción desconocida"),
    };
    let code = if ok {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    json_res(
        code,
        json!({"ok": ok, "msg": msg, "status": supervisor::status(&app)}),
    )
}

async fn checks(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    _body: Bytes,
) -> Response {
    if let Err(res) = gate(&app, &headers, &uri, peer) {
        return res;
    }
    let port = app.config().panel_port();
    json_res(StatusCode::OK, crate::checks::run_checks(&app, port))
}

async fn backup(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    _body: Bytes,
) -> Response {
    if let Err(res) = gate(&app, &headers, &uri, peer) {
        return res;
    }
    json_res(
        StatusCode::OK,
        crate::checks::make_backup(&app.db, &app.base),
    )
}

#[derive(Deserialize)]
struct TailQ {
    tail: Option<usize>,
}

async fn logs(
    State(app): State<Arc<App>>,
    Query(q): Query<TailQ>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    let n = q.tail.unwrap_or(80);
    let mut lines = Vec::new();
    for name in ["monitor.log", "server.log", "wifi-zero.log"] {
        let path = app.base.join("logs").join(name);
        if let Ok(text) = std::fs::read_to_string(&path) {
            for ln in text.lines().rev().take(n) {
                lines.push(json!({"file": name, "line": ln}));
            }
        }
    }
    for ln in app.logs.tail(n) {
        lines.push(json!({"file": "wifi-zero", "line": ln}));
    }
    if lines.len() > n {
        lines = lines.split_off(lines.len() - n);
    }
    json_res(StatusCode::OK, json!({"lines": lines}))
}

async fn csv_hosts(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    let hosts = app.db.hosts_with_threat(&app.config()).unwrap_or_default();
    let mut lines =
        vec!["ip;mac;vendor;hostname;os;state;score;tier;first_seen;last_seen;ports".to_string()];
    for h in hosts {
        let ports = h
            .get("ports")
            .and_then(|v| v.as_array())
            .map(|ps| {
                ps.iter()
                    .map(|p| {
                        format!(
                            "{}/{}",
                            p.get("port").and_then(|v| v.as_i64()).unwrap_or(0),
                            p.get("service").and_then(|v| v.as_str()).unwrap_or("?")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(";")
            })
            .unwrap_or_default();
        let cols = [
            json_s(&h, "ip"),
            json_s(&h, "mac"),
            json_s(&h, "vendor"),
            json_s(&h, "hostname"),
            json_s(&h, "os"),
            h.get("state").map(|v| v.to_string()).unwrap_or_default(),
            h.get("score").map(|v| v.to_string()).unwrap_or_default(),
            json_s(&h, "tier"),
            fmt_ts(h.get("first_seen").and_then(|v| v.as_i64())),
            fmt_ts(h.get("last_seen").and_then(|v| v.as_i64())),
            ports,
        ];
        lines.push(
            cols.iter()
                .map(|c| csv_cell(c))
                .collect::<Vec<_>>()
                .join(";"),
        );
    }
    csv_res("hosts.csv", &lines)
}

async fn csv_events(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    let evs = app.db.events_since(0, 2000).unwrap_or_default();
    let mut lines = vec!["id;ts;kind;level;ip;mac;message".to_string()];
    for e in evs {
        let cols = [
            e.get("id").map(|v| v.to_string()).unwrap_or_default(),
            fmt_ts(e.get("ts").and_then(|v| v.as_i64())),
            json_s(&e, "kind"),
            json_s(&e, "level"),
            json_s(&e, "ip"),
            json_s(&e, "mac"),
            json_s(&e, "message"),
        ];
        lines.push(
            cols.iter()
                .map(|c| csv_cell(c))
                .collect::<Vec<_>>()
                .join(";"),
        );
    }
    csv_res("events.csv", &lines)
}

#[derive(Deserialize)]
struct ChartQ {
    ip: Option<String>,
    bssid: Option<String>,
}

async fn chart_signal(
    State(app): State<Arc<App>>,
    Query(q): Query<ChartQ>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    svg_res(&charts::svg_signal(&app.db, q.bssid.as_deref()))
}
async fn chart_uptime(
    State(app): State<Arc<App>>,
    Query(q): Query<ChartQ>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    svg_res(&charts::svg_uptime(&app.db, q.ip.as_deref().unwrap_or("")))
}
async fn chart_risk(
    State(app): State<Arc<App>>,
    Query(q): Query<ChartQ>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    svg_res(&charts::svg_risk(&app.db, q.ip.as_deref().unwrap_or("")))
}

async fn sse(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = authorize(&app, &Method::GET, &uri, &headers, peer) {
        return res;
    }
    let rx = app.sse.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|item| match item {
        Ok(data) => Some(Ok::<_, std::convert::Infallible>(
            axum::response::sse::Event::default().data(data),
        )),
        Err(_) => None,
    });
    Sse::new(stream)
        .keep_alive(axum::response::sse::KeepAlive::new().interval(Duration::from_secs(3)))
        .into_response()
}

async fn not_found() -> Response {
    json_res(StatusCode::NOT_FOUND, json!({"error": "not found"}))
}

// ---------------------------------------------------------------- apoyo

fn health_body(app: &App) -> Value {
    let (charging, pct) = wifi::battery_state();
    let stats = app.db.stats().unwrap_or(json!({}));
    let station = app
        .db
        .stations_recent(1)
        .ok()
        .and_then(|v| v.into_iter().next());
    let st = supervisor::status(app);
    let mut out = json!({
        "ok": true,
        "server_pid": std::process::id(),
        "monitor_pid": if st.get("monitor_thread").and_then(|v| v.as_bool()).unwrap_or(false) { json!(std::process::id()) } else { Value::Null },
        "last_run": stats.get("last_run").cloned().unwrap_or(Value::Null),
        "battery_pct": pct,
        "charging": charging,
        "station": station,
        "version": stats.get("version").cloned().unwrap_or(json!(0)),
        "app_version": VERSION,
        "setup_needed": app.config().setup_needed(),
    });
    if let (Some(dst), Some(src)) = (out.as_object_mut(), st.as_object()) {
        for (k, v) in src {
            if k == "connection" && !v.is_object() {
                continue;
            }
            dst.insert(k.clone(), v.clone());
        }
        dst.insert("app_version".into(), json!(VERSION));
        dst.insert(
            "last_run".into(),
            stats.get("last_run").cloned().unwrap_or(Value::Null),
        );
        if !dst
            .get("connection")
            .map(|v| v.is_object())
            .unwrap_or(false)
        {
            dst.insert(
                "connection".into(),
                json!({"live": wifi::connection_status()}),
            );
        }
    }
    out
}

fn authorize(
    app: &App,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    peer: SocketAddr,
) -> Result<(), Response> {
    let cfg = app.config();
    if !cfg.auth_enabled() {
        return Ok(());
    }
    let path = uri.path();
    if is_public(method, path, cfg.setup_needed(), peer) {
        return Ok(());
    }
    let user = cfg.panel_user();
    match token_from(headers, uri) {
        Some(tok) if auth::verify_token(&tok, &user) => Ok(()),
        _ => Err(json_res(
            StatusCode::UNAUTHORIZED,
            json!({"error": "no autorizado", "login": "/login"}),
        )),
    }
}

fn gate(app: &App, headers: &HeaderMap, uri: &Uri, peer: SocketAddr) -> Result<(), Response> {
    authorize(app, &Method::POST, uri, headers, peer)?;
    csrf(app, headers)
}

fn is_public(method: &Method, path: &str, setup_needed: bool, peer: SocketAddr) -> bool {
    matches!(
        path,
        "/app.js"
            | "/style.css"
            | "/favicon.svg"
            | "/manifest.webmanifest"
            | "/sw.js"
            | "/login"
            | "/login.html"
            | "/setup"
            | "/setup.html"
            | "/api/setup/status"
            | "/api/login"
    ) || (path == "/api/setup" && *method == Method::POST && setup_needed)
        || (matches!(path, "/api/scan" | "/api/control/scan")
            && *method == Method::POST
            && peer.ip().is_loopback())
}

fn csrf(app: &App, headers: &HeaderMap) -> Result<(), Response> {
    if !app.config().auth_enabled() {
        return Ok(());
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let host = host.split(':').next().unwrap_or("");
    for name in [header::ORIGIN, header::REFERER] {
        if let Some(v) = headers.get(name).and_then(|v| v.to_str().ok()) {
            if v.is_empty() {
                continue;
            }
            if let Some(h) = host_of_url(v) {
                if !h.is_empty() && h != host {
                    return Err(json_res(
                        StatusCode::FORBIDDEN,
                        json!({"error": "origen no permitido (CSRF)"}),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn host_of_url(url: &str) -> Option<&str> {
    let rest = url.split("://").nth(1)?;
    let hostport = rest.split(['/', '?', '#']).next()?;
    Some(hostport.split(':').next().unwrap_or(""))
}

fn token_from(headers: &HeaderMap, uri: &Uri) -> Option<String> {
    if let Some(h) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(t) = h.strip_prefix("Bearer ") {
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    query_param(uri, "token")
}

fn query_param(uri: &Uri, key: &str) -> Option<String> {
    let q = uri.query()?;
    for pair in q.split('&') {
        let mut it = pair.splitn(2, '=');
        let k = it.next()?;
        if k == key {
            return Some(percent_decode(it.next().unwrap_or("")));
        }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn login_blocked(app: &App, ip: &str) -> bool {
    let mut g = app.login.lock().unwrap_or_else(|e| e.into_inner());
    let now = unix_now();
    match g.get(ip).copied() {
        Some((cnt, ts)) if now - ts <= 600 => cnt >= 5,
        Some(_) => {
            g.remove(ip);
            false
        }
        None => false,
    }
}

fn login_fail(app: &App, ip: &str) {
    let mut g = app.login.lock().unwrap_or_else(|e| e.into_inner());
    let now = unix_now();
    let (cnt, ts) = match g.get(ip).copied() {
        Some((c, t)) if now - t <= 600 => (c, t),
        _ => (0, now),
    };
    g.insert(ip.to_string(), (cnt + 1, ts));
}

fn parse_json(body: &Bytes) -> Result<Value, Response> {
    if body.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(body)
        .map_err(|e| json_res(StatusCode::BAD_REQUEST, json!({"error": e.to_string()})))
}

fn json_res(code: StatusCode, v: Value) -> Response {
    (code, [(header::CACHE_CONTROL, "no-store")], Json(v)).into_response()
}

fn redirect(loc: &str) -> Response {
    (StatusCode::FOUND, [(header::LOCATION, loc)]).into_response()
}

fn file(app: &App, name: &str, ctype: &'static str, cache: &'static str) -> Response {
    let path = app.base.join("panel").join(name);
    match std::fs::read(&path) {
        Ok(bytes) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, ctype),
                (header::CACHE_CONTROL, cache),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => json_res(StatusCode::NOT_FOUND, json!({"error": "not found"})),
    }
}

fn svg_res(body: &str) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/svg+xml"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body.to_string(),
    )
        .into_response()
}

fn csv_res(name: &str, lines: &[String]) -> Response {
    let mut body = String::from("\u{feff}");
    body.push_str(&lines.join("\n"));
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        "text/csv; charset=utf-8".parse().unwrap(),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        format!("attachment; filename=\"{name}\"").parse().unwrap(),
    );
    (headers, body).into_response()
}

fn csv_cell(v: &str) -> String {
    format!("\"{}\"", v.replace('"', "\"\""))
}

fn json_s(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string()
}

fn fmt_ts(ts: Option<i64>) -> String {
    let Some(ts) = ts else {
        return "—".into();
    };
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|d| {
            d.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|| "—".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn setup_status_is_public() {
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(dir.path().to_path_buf()).unwrap();
        let res = router(app)
            .oneshot(
                Request::builder()
                    .uri("/api/setup/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["setup_needed"], true);
    }
}
