# Instalación — híbrido Pi/PC + PWA (v5, binario Rust)

El **cerebro** es el binario `wifi-zero` en Linux (Debian / Ubuntu / Raspberry Pi OS).
El **teléfono solo abre el panel** (navegador → PWA).

## Checklist first-run (Pi + teléfono)

| # | Paso | Verificación |
|---|------|----------------|
| 1 | `apt install build-essential nmap iproute2 curl pkg-config` y rustup | `rustc --version`, `nmap -V`, `ip -br addr` |
| 2 | Clonar repo, `cargo build --release` y `export WZ_SESSION_SECRET=…` | `echo "$WZ_SESSION_SECRET" \| wc -c` ~65 |
| 3 | Arrancar (`./start_all.sh` o systemd) | `logs/supervisor.pid` vivo / `systemctl status wifi-zero` |
| 4 | Anotar IP LAN del Pi | p. ej. `192.168.1.50` |
| 5 | En el teléfono: `http://<IP>:8788` → `/setup` | Usuario + contraseña |
| 6 | Bind **`0.0.0.0`** (LAN de confianza) | Panel alcanzable desde el móvil |
| 7 | Instalar PWA («Añadir a pantalla de inicio») | Icono en el launcher |
| 8 | Panel → Sistema → Checks | Interfaz LAN + OUI + panel OK; Wi‑Fi scan = opcional |

---

## 1. Paquetes (Debian / Ubuntu / Raspberry Pi OS)

```sh
sudo apt update
sudo apt install -y build-essential pkg-config nmap iproute2 curl git
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

`nmap` aporta el OUI (`/usr/share/nmap/nmap-mac-prefixes`).

## 2. Clonar, compilar y secreto de sesión

```sh
cd ~
git clone https://github.com/NickPro5677/wifi-zero.git
cd wifi-zero
cargo build --release

mkdir -p ~/.wifi-zero
openssl rand -hex 32 > ~/.wifi-zero/session_secret
chmod 600 ~/.wifi-zero/session_secret
echo 'export WZ_SESSION_SECRET="$(cat ~/.wifi-zero/session_secret)"' >> ~/.bashrc
export WZ_SESSION_SECRET="$(cat ~/.wifi-zero/session_secret)"
export WZ_HOME="$PWD"
```

Sin `WZ_SESSION_SECRET` (o `WZ_SESSION_SECRET_FILE`), cada reinicio invalida el login.

## 3. Arranque manual

```sh
./start_all.sh
# o: ./target/release/wifi-zero
```

Abre en el Pi `http://127.0.0.1:8788` o, desde el teléfono (tras setup con
bind LAN), `http://<IP-del-Pi>:8788`.

## 4. systemd (recomendado en Pi)

Hay una unidad de ejemplo en [`deploy/wifi-zero.service`](../deploy/wifi-zero.service).
Compila antes (`cargo build --release`) para que exista
`/opt/wifi-zero/target/release/wifi-zero`. El secreto va en
`/etc/wifi-zero/session_secret` y el proceso lo lee con
`WZ_SESSION_SECRET_FILE`.

```sh
openssl rand -hex 32 | sudo tee /etc/wifi-zero/session_secret >/dev/null
```

El resto del checklist (usuario de sistema, `systemctl enable`) está comentado
en la propia unidad.


## 5. Teléfono = cliente PWA

1. Conéctate a la **misma Wi‑Fi** que el Pi.
2. Abre `http://<IP-del-Pi>:8788`.
3. Completa `/setup` si es la primera vez (usuario, contraseña, bind LAN).
4. En el navegador: **Añadir a pantalla de inicio** / Instalar app.
5. Opera start/stop, ajustes, hosts y eventos desde la PWA — sin Termux.

### Bind y seguridad

- `127.0.0.1` — solo procesos locales del Pi (seguro; el teléfono no llega).
- `0.0.0.0` — necesario para la PWA en el móvil. HTTP **sin TLS**: el Bearer
  viaja en claro en tu LAN. Solo en red de confianza; ver `docs/SECURITY.md`.

## 6. Escaneo Wi‑Fi cercano (opcional)

En el Pi **no** hace falta Termux:API. El inventario de hosts usa ARP/LAN.
«Escanear cercanas» en Radio solo aplica si aún corres wifi-zero (o las
herramientas) en un teléfono con Termux:API + permisos.

---

## Termux (opcional / legado)

Úsalo solo si quieres el cerebro en el Android. El camino principal es Pi+PWA.
Hay que poder compilar Rust dentro de Termux (`pkg install rust`) o copiar un
binario ya construido para esa arquitectura.

### Paquetes

```sh
pkg update
pkg install rust nmap termux-api termux-services curl
```

Instala la app **Termux:API**. Permisos: ubicación + Wi‑Fi cercanas (Android 13+).

### Arranque

```sh
cd ~/wifi-zero
cargo build --release
# mismo WZ_SESSION_SECRET que arriba
./start_all.sh
# Abre http://127.0.0.1:8788 → /setup
```

### Termux:Boot / Widget

Preferible migrar a systemd en un Pi. Si permaneces en Termux:

`~/.termux/boot/wifi-zero.sh` → `bash scripts/watchdog.sh`.

---

## Notas

- La CI ejecuta `cargo test`.
- La contraseña se cambia en el panel (Ajustes) o en `/setup` la primera vez.
- Checks: `./checks.sh` o panel → Sistema → Checks (Termux:API marcado opcional en Linux).
