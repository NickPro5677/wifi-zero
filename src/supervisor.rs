//! Arranque, parada y estado del hilo que vigila la red.

use std::sync::atomic::Ordering;

use serde_json::{json, Value};

use crate::scanner::wifi::battery_state;
use crate::{unix_now, App, VERSION};

pub fn status(app: &App) -> Value {
    let mon = app.mon.lock().unwrap_or_else(|e| e.into_inner());
    let alive = mon.join.as_ref().map(|j| !j.is_finished()).unwrap_or(false);
    let manual = mon.live.manual_pause.load(Ordering::Relaxed);
    let mut mode = mon
        .live
        .mode
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if manual {
        mode = "paused".into();
    } else if !alive {
        let err = mon
            .live
            .last_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        mode = if err.is_some() {
            "error".into()
        } else {
            "stopped".into()
        };
    }
    let (charging, pct) = battery_state();
    let started = *mon
        .live
        .started_at
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let last_error = mon
        .live
        .last_error
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let connection = mon
        .live
        .connection
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let generation = *app.cfg_generation.lock().unwrap_or_else(|e| e.into_inner());
    drop(mon);
    json!({
        "ok": true,
        "mode": mode,
        "monitor_running": alive && !manual,
        "monitor_thread": alive,
        "manual_pause": manual,
        "started_at": started,
        "last_error": last_error,
        "battery_pct": pct,
        "charging": charging,
        "cfg_generation": generation,
        "setup_needed": app.config().setup_needed(),
        "version": VERSION,
        "connection": connection,
    })
}

pub fn start_monitor(app: &std::sync::Arc<App>) -> (bool, &'static str) {
    {
        let mon = app.mon.lock().unwrap_or_else(|e| e.into_inner());
        let alive = mon.join.as_ref().map(|j| !j.is_finished()).unwrap_or(false);
        if alive {
            if mon.live.manual_pause.load(Ordering::Relaxed) {
                drop(mon);
                resume_flag(app);
                return (true, "reanudado");
            }
            return (true, "ya en marcha");
        }
    }
    launch(app);
    (true, "monitor arrancado")
}

fn resume_flag(app: &App) {
    let mon = app.mon.lock().unwrap_or_else(|e| e.into_inner());
    mon.pause.store(false, Ordering::Relaxed);
    mon.live.manual_pause.store(false, Ordering::Relaxed);
    *mon.live.mode.lock().unwrap_or_else(|e| e.into_inner()) = "running".into();
}

fn launch(app: &std::sync::Arc<App>) {
    let (stop, pause, live) = {
        let mon = app.mon.lock().unwrap_or_else(|e| e.into_inner());
        mon.stop.store(false, Ordering::Relaxed);
        mon.pause.store(false, Ordering::Relaxed);
        mon.live.manual_pause.store(false, Ordering::Relaxed);
        *mon.live
            .last_error
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        *mon.live.mode.lock().unwrap_or_else(|e| e.into_inner()) = "running".into();
        *mon.live
            .started_at
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(unix_now());
        (mon.stop.clone(), mon.pause.clone(), mon.live.clone())
    };
    let handle = crate::monitor::spawn(app.clone(), stop, pause, live);
    app.mon.lock().unwrap_or_else(|e| e.into_inner()).join = Some(handle);
}

pub fn stop_monitor(app: &App) -> (bool, &'static str) {
    let handle = {
        let mut mon = app.mon.lock().unwrap_or_else(|e| e.into_inner());
        let alive = mon.join.as_ref().map(|j| !j.is_finished()).unwrap_or(false);
        if !alive {
            *mon.live.mode.lock().unwrap_or_else(|e| e.into_inner()) = "stopped".into();
            return (true, "ya parado");
        }
        mon.stop.store(true, Ordering::Relaxed);
        mon.live.manual_pause.store(false, Ordering::Relaxed);
        mon.join.take()
    };
    if let Some(handle) = handle {
        let _ = handle.join();
    }
    (true, "monitor detenido")
}

pub fn pause_monitor(app: &App) -> (bool, &'static str) {
    let mon = app.mon.lock().unwrap_or_else(|e| e.into_inner());
    let alive = mon.join.as_ref().map(|j| !j.is_finished()).unwrap_or(false);
    if !alive {
        return (false, "monitor no está en marcha");
    }
    mon.pause.store(true, Ordering::Relaxed);
    mon.live.manual_pause.store(true, Ordering::Relaxed);
    *mon.live.mode.lock().unwrap_or_else(|e| e.into_inner()) = "paused".into();
    (true, "monitor en pausa")
}

pub fn resume_monitor(app: &std::sync::Arc<App>) -> (bool, &'static str) {
    start_monitor(app)
}

pub fn restart_monitor(app: &std::sync::Arc<App>) -> (bool, &'static str) {
    stop_monitor(app);
    std::thread::sleep(std::time::Duration::from_millis(300));
    launch(app);
    (true, "monitor arrancado")
}

pub fn trigger_scan(app: &std::sync::Arc<App>) -> (bool, &'static str) {
    let app = app.clone();
    std::thread::Builder::new()
        .name("wz-scan".into())
        .spawn(move || {
            if let Err(e) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                crate::monitor::scan_now(&app)
            })) {
                tracing::error!("escaneo manual: {e:?}");
                let _ = app
                    .db
                    .add_event("error", "warn", "escaneo manual falló", None, None);
            }
        })
        .ok();
    (true, "escaneo lanzado")
}
