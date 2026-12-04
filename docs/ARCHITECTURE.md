# Arquitectura

## Visión general (v5 — binario Rust, panel PWA)

wifi-zero vigila **tu propia red local**. El runtime es un **PC o Raspberry Pi**.
El teléfono es un **cliente PWA** contra el panel HTTP. Termux/Android queda
como runtime **opcional**.

```
┌────────────────────┐         ┌──────────────────┐
│  Pi / PC (brain)   │  HTTP   │  Teléfono (PWA)  │
│  wifi-zero         │◄───────►│  navegador /     │
│  supervisor + HTTP │   LAN   │  pantalla inicio │
└─────────┬──────────┘         └──────────────────┘
          │
   ┌──────┴───────┐
   ▼              ▼
monitor (hilo)   http/ (axum: API + SSE + estáticos)
   │                  │
   ▼                  ▼
scanner/lan           │
scanner/wifi (opc.)   │
   │                  │
   └────► SQLite ◄────┘
```

## Dónde está cada cosa

| Pieza | Archivo | Qué hace |
|---|---|---|
| Arranque | `src/main.rs` | CLI: servir, `report`, `backup`, `check` |
| Proceso | `src/supervisor.rs` | Hilo del monitor, pausa, estado |
| Bucle | `src/monitor.rs` | Intervalos, batería, silencio de reglas |
| LAN | `src/scanner/lan.rs` | `ip neigh`, TCP, nmap `-sV` |
| Radio | `src/scanner/wifi.rs` | Termux:API, opcional |
| Reglas | `src/rules.rs` | Alertas con cooldown |
| Riesgo | `src/threat.rs` | Puntuación 0–100 |
| Datos | `src/db.rs` | SQLite y migraciones v1–v3 |
| Config | `src/config.rs` | `config.json` |
| Sesión | `src/auth.rs` | scrypt + HMAC |
| Panel | `src/http/` | Rutas que consume `panel/` |
| Avisos | `src/notify.rs` | ntfy, Telegram, Termux |
| Salud | `src/checks.rs` | Checks y backup WAL |

## Ciclo de vida

1. `start_all.sh` / systemd → `wifi-zero`.
2. Si no hay password → el panel redirige a `/setup`.
3. Tras setup (o si ya hay password) el monitor arranca solo.
4. El usuario opera start/stop/config/checks/backup desde el navegador.

## Decisiones

- **Un binario**, sin intérprete en el Pi.
- **Misma base y mismo panel** que la v4, para no romper instalaciones.
- **Migraciones append-only** en `db.rs`.
- Bind por defecto `127.0.0.1`. En `/setup`, un host Linux recomienda `0.0.0.0`.
- Watchdog: systemd en Pi; `scripts/watchdog.sh` si aún usas Termux.
