"""
watchdog.py — Monitor de seguridad para VPS gestionada
Este script se copia a /opt/watchdog/watchdog.py en cada VPS remota
y corre como servicio systemd 24/7.

Monitorea:
  - Creación y modificación de archivos en rutas críticas
  - Logins SSH exitosos y fallidos
  - Procesos sospechosos
  - Conexiones salientes a IPs desconocidas

Envía alertas por Telegram al canal configurado en .env
"""

import hashlib
import logging
import os
import re
import socket
import subprocess
import time
from datetime import datetime
from pathlib import Path

import psutil
import requests
from dotenv import load_dotenv
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

load_dotenv("/opt/watchdog/.env")

TELEGRAM_TOKEN = os.getenv("TELEGRAM_TOKEN")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")
VPS_IP = os.getenv("VPS_IP", socket.gethostbyname(socket.gethostname()))

# Rutas a vigilar
WATCH_PATHS = [
    "/tmp",
    "/var/tmp",
    "/usr/bin",
    "/usr/sbin",
    "/etc",
    "/root",
    "/home",
]

# Procesos cuya presencia en /tmp es sospechosa
SUSPICIOUS_PROCESS_NAMES = [
    "nc", "ncat", "netcat", "nmap", "masscan",
    "msfconsole", "msfvenom", "hydra", "john",
    "xmrig", "minerd", "cryptonight",
]

# IPs locales / conocidas que no generan alerta en conexiones salientes
KNOWN_IP_PREFIXES = ("10.", "172.16.", "172.17.", "192.168.", "127.")

logging.basicConfig(
    filename="/opt/watchdog/watchdog.log",
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("watchdog")


# ---------------------------------------------------------------------------
# Telegram
# ---------------------------------------------------------------------------

def send_telegram(message: str, parse_mode: str = "HTML"):
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        log.warning("Telegram no configurado — mensaje no enviado")
        return
    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
    try:
        resp = requests.post(url, json={
            "chat_id": TELEGRAM_CHAT_ID,
            "text": message,
            "parse_mode": parse_mode,
        }, timeout=10)
        if not resp.ok:
            log.error(f"Telegram error: {resp.text}")
    except Exception as e:
        log.error(f"Telegram excepción: {e}")


def alert(evento: str, path: str = "", extra: dict = None, severidad: str = "warning"):
    icon = "🚨" if severidad == "critical" else "⚠️"
    sha = _sha256(path) if path and Path(path).is_file() else "N/A"
    size = _human_size(Path(path).stat().st_size) if path and Path(path).is_file() else "N/A"
    owner = _file_owner(path) if path else "N/A"
    ts = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")

    lines = [
        f"{icon} <b>[ALERTA] VPS: {VPS_IP}</b>",
        f"Evento: {evento}",
    ]
    if path:
        lines += [f"Path: <code>{path}</code>",
                  f"SHA256: <code>{sha[:16]}...</code>",
                  f"Tamaño: {size}",
                  f"Owner: {owner}"]
    if extra:
        for k, v in extra.items():
            lines.append(f"{k}: {v}")
    lines.append(f"Timestamp: {ts} UTC")

    msg = "\n".join(lines)
    log.warning(msg.replace("<b>", "").replace("</b>", "")
                   .replace("<code>", "").replace("</code>", ""))
    send_telegram(msg)


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------

def _sha256(path: str) -> str:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return "error"


def _human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}TB"


def _file_owner(path: str) -> str:
    try:
        import pwd
        st = os.stat(path)
        return pwd.getpwuid(st.st_uid).pw_name
    except Exception:
        return "unknown"


# ---------------------------------------------------------------------------
# Monitor de filesystem
# ---------------------------------------------------------------------------

class SecurityEventHandler(FileSystemEventHandler):
    """Detecta creación y modificación de archivos en rutas críticas."""

    # Archivos que ignoramos para no generar ruido
    IGNORE_PATTERNS = re.compile(
        r"(\.swp|\.tmp|~$|/proc/|/sys/|__pycache__|\.pyc$)"
    )

    def _should_ignore(self, path: str) -> bool:
        return bool(self.IGNORE_PATTERNS.search(path))

    def on_created(self, event):
        if event.is_directory or self._should_ignore(event.src_path):
            return
        path = event.src_path
        sev = "critical" if any(
            path.startswith(p) for p in ("/usr/bin", "/usr/sbin", "/etc/cron")
        ) else "warning"
        alert("Archivo creado", path, severidad=sev)

    def on_modified(self, event):
        if event.is_directory or self._should_ignore(event.src_path):
            return
        path = event.src_path
        # Modificación de binarios del sistema es crítica
        if any(path.startswith(p) for p in ("/usr/bin", "/usr/sbin")):
            alert("Binario del sistema modificado", path, severidad="critical")
        elif path.startswith("/etc/"):
            alert("Archivo de configuración modificado", path, severidad="warning")


# ---------------------------------------------------------------------------
# Monitor de logins SSH
# ---------------------------------------------------------------------------

_last_auth_pos = 0

def check_ssh_logins():
    """Lee /var/log/auth.log (o journald) y detecta logins SSH."""
    global _last_auth_pos

    auth_log = Path("/var/log/auth.log")
    if not auth_log.exists():
        return

    try:
        with open(auth_log, "r") as f:
            f.seek(_last_auth_pos)
            lines = f.readlines()
            _last_auth_pos = f.tell()
    except Exception as e:
        log.error(f"Error leyendo auth.log: {e}")
        return

    failed: list[str] = []
    for line in lines:
        if "Accepted publickey" in line or "Accepted password" in line:
            parts = line.split()
            user = next((parts[i+1] for i, p in enumerate(parts) if p == "for"), "?")
            ip = next((parts[i+1] for i, p in enumerate(parts) if p == "from"), "?")
            alert("Login SSH exitoso",
                  extra={"Usuario": user, "IP": ip},
                  severidad="warning")

        elif "Failed password" in line or "Invalid user" in line:
            parts = line.split()
            ip = next((parts[i+1] for i, p in enumerate(parts) if p == "from"), "?")
            failed.append(ip)

    # Alertar solo si hay muchos intentos fallidos seguidos
    if len(failed) >= 5:
        from collections import Counter
        top_ip, count = Counter(failed).most_common(1)[0]
        alert("Múltiples intentos de login fallidos",
              extra={"IP atacante": top_ip, "Intentos": str(count)},
              severidad="critical")


# ---------------------------------------------------------------------------
# Monitor de procesos sospechosos
# ---------------------------------------------------------------------------

_seen_pids: set[int] = set()

def check_suspicious_processes():
    """Detecta procesos sospechosos que no estaban antes."""
    global _seen_pids
    current_pids = set()

    for proc in psutil.process_iter(["pid", "name", "username", "cmdline", "cwd"]):
        try:
            info = proc.info
            pid = info["pid"]
            name = (info["name"] or "").lower()
            current_pids.add(pid)

            if pid in _seen_pids:
                continue

            # Proceso nuevo con nombre sospechoso
            if any(s in name for s in SUSPICIOUS_PROCESS_NAMES):
                alert("Proceso sospechoso detectado",
                      extra={
                          "Proceso": info["name"],
                          "PID": str(pid),
                          "Usuario": info["username"],
                          "Comando": " ".join(info["cmdline"] or [])[:100],
                      },
                      severidad="critical")

            # Script ejecutándose desde /tmp
            cwd = info.get("cwd") or ""
            if cwd in ("/tmp", "/var/tmp"):
                alert("Proceso ejecutándose desde /tmp",
                      extra={
                          "Proceso": info["name"],
                          "PID": str(pid),
                          "Usuario": info["username"],
                      },
                      severidad="critical")

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    _seen_pids = current_pids


# ---------------------------------------------------------------------------
# Monitor de conexiones salientes
# ---------------------------------------------------------------------------

_known_connections: set[str] = set()

def check_outbound_connections():
    """Detecta conexiones salientes a IPs desconocidas."""
    for conn in psutil.net_connections(kind="inet"):
        if conn.status != "ESTABLISHED" or not conn.raddr:
            continue
        remote_ip = conn.raddr.ip
        key = f"{remote_ip}:{conn.raddr.port}"
        if key in _known_connections:
            continue
        if any(remote_ip.startswith(p) for p in KNOWN_IP_PREFIXES):
            _known_connections.add(key)
            continue
        _known_connections.add(key)
        try:
            proc = psutil.Process(conn.pid) if conn.pid else None
            proc_name = proc.name() if proc else "unknown"
        except Exception:
            proc_name = "unknown"
        alert("Conexión saliente a IP externa",
              extra={
                  "IP remota": remote_ip,
                  "Puerto": str(conn.raddr.port),
                  "Proceso": proc_name,
                  "PID": str(conn.pid or "?"),
              },
              severidad="warning")


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

def main():
    log.info(f"Watchdog iniciando en VPS {VPS_IP}")
    send_telegram(f"✅ <b>Watchdog iniciado</b>\nVPS: {VPS_IP}\n"
                  f"Monitoreando: {', '.join(WATCH_PATHS)}")

    observer = Observer()
    handler = SecurityEventHandler()
    for path in WATCH_PATHS:
        if Path(path).exists():
            observer.schedule(handler, path, recursive=True)
            log.info(f"Vigilando: {path}")

    observer.start()

    try:
        while True:
            check_ssh_logins()
            check_suspicious_processes()
            check_outbound_connections()
            time.sleep(30)
    except KeyboardInterrupt:
        log.info("Watchdog detenido manualmente")
    finally:
        observer.stop()
        observer.join()
        send_telegram(f"🔴 <b>Watchdog detenido</b>\nVPS: {VPS_IP}")


if __name__ == "__main__":
    main()
