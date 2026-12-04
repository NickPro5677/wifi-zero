//! Avisos fuera del panel: notificación de Termux, ntfy o Telegram.
//!
//! Los envíos HTTP salen por `curl`, que ya forma parte de la instalación.
//! Si no está, el aviso se queda en el registro y en el panel.

use std::process::Command;

use crate::config::Config;

fn level_rank(level: &str) -> i32 {
    match level {
        "info" => 0,
        "warn" => 1,
        "crit" => 2,
        _ => 1,
    }
}

fn icon(level: &str) -> &'static str {
    match level {
        "info" => "ℹ",
        "warn" => "⚠",
        "crit" => "🚨",
        _ => "⚠",
    }
}

pub fn notify(cfg: &Config, rule: &str, level: &str, message: &str) {
    if level_rank(level) < level_rank(&cfg.notify_min_level()) {
        return;
    }
    let title = format!("wifi-zero·{level} [{rule}]");
    if let Some(bin) = crate::runtime::notify_bin() {
        let _ = Command::new(bin)
            .args([
                "-t",
                &format!("{} {title}", icon(level)),
                "-c",
                message,
                "--alert-once",
            ])
            .output();
    }
    if !cfg.pushes_enabled() {
        return;
    }
    let ntfy = crate::config::dig_str(&cfg.data, &["pushes", "ntfy_url"], "");
    if !ntfy.is_empty() {
        let _ = Command::new("curl")
            .args([
                "-sS",
                "-m",
                "10",
                "-X",
                "POST",
                "-H",
                &format!("Title: {title}"),
                "--data-binary",
                message,
                &ntfy,
            ])
            .output();
    }
    let token = crate::config::dig_str(&cfg.data, &["pushes", "telegram_token"], "");
    let chat = crate::config::dig_str(&cfg.data, &["pushes", "telegram_chat"], "");
    if !token.is_empty() && !chat.is_empty() {
        let url = format!("https://api.telegram.org/bot{token}/sendMessage");
        let text = format!("{title}\n{message}");
        let _ = Command::new("curl")
            .args([
                "-sS",
                "-m",
                "10",
                "-X",
                "POST",
                "--data-urlencode",
                &format!("chat_id={chat}"),
                "--data-urlencode",
                &format!("text={text}"),
                &url,
            ])
            .output();
    }
}
