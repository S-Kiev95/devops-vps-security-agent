"""
watchdog_installer.py — Instala el watchdog de seguridad en una VPS remota
Corre desde el agente, se conecta por SSH y despliega watchdog.py como servicio.

Uso (Claude lo invoca directamente):
    python watchdog_installer.py <ip> [--port 22] [--user deploy]
"""

import argparse
import os
import sys
import time
from pathlib import Path

import paramiko
from dotenv import load_dotenv

load_dotenv()

AGENT_SSH_KEY = os.getenv("AGENT_SSH_KEY_PATH", str(Path.home() / ".ssh" / "agent_key"))
TELEGRAM_TOKEN = os.getenv("TELEGRAM_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")

WATCHDOG_SCRIPT = Path(__file__).parent / "watchdog.py"

SYSTEMD_SERVICE = """\
[Unit]
Description=VPS Security Watchdog
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/watchdog/watchdog.py
WorkingDirectory=/opt/watchdog
Restart=always
RestartSec=10
User=root
StandardOutput=append:/opt/watchdog/watchdog.log
StandardError=append:/opt/watchdog/watchdog.log

[Install]
WantedBy=multi-user.target
"""


# ---------------------------------------------------------------------------
# SSH helper
# ---------------------------------------------------------------------------

def connect(ip: str, port: int, user: str) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(ip, port=port, username=user,
                   key_filename=AGENT_SSH_KEY, timeout=15)
    print(f"[OK] Conectado a {user}@{ip}:{port}")
    return client


def run(client: paramiko.SSHClient, cmd: str, check: bool = True) -> tuple[int, str, str]:
    stdin, stdout, stderr = client.exec_command(cmd, timeout=60)
    out = stdout.read().decode().strip()
    err = stderr.read().decode().strip()
    code = stdout.channel.recv_exit_status()
    if check and code != 0:
        raise RuntimeError(f"Comando falló (exit {code}):\n  CMD: {cmd}\n  ERR: {err}")
    return code, out, err


def upload(sftp: paramiko.SFTPClient, local: str, remote: str):
    sftp.put(local, remote)
    print(f"[OK] Subido {local} → {remote}")


# ---------------------------------------------------------------------------
# Instalación
# ---------------------------------------------------------------------------

def instalar_watchdog(ip: str, port: int = 22, user: str = "deploy"):
    print(f"\n=== Instalando watchdog en {ip} ===\n")

    if not WATCHDOG_SCRIPT.exists():
        print(f"[ERROR] No se encuentra {WATCHDOG_SCRIPT}")
        sys.exit(1)

    client = connect(ip, port, user)
    sftp = client.open_sftp()

    pasos = []

    # 1. Crear directorio
    run(client, "sudo mkdir -p /opt/watchdog && sudo chmod 755 /opt/watchdog")
    pasos.append("Directorio /opt/watchdog creado")

    # 2. Instalar dependencias Python
    print("[...] Instalando dependencias Python (puede tardar ~1 min)...")
    run(client, "sudo pip3 install watchdog psutil python-telegram-bot requests python-dotenv --quiet")
    pasos.append("Dependencias Python instaladas")

    # 3. Subir watchdog.py
    sftp.put(str(WATCHDOG_SCRIPT), "/tmp/watchdog.py")
    run(client, "sudo mv /tmp/watchdog.py /opt/watchdog/watchdog.py && sudo chmod 700 /opt/watchdog/watchdog.py")
    pasos.append("watchdog.py desplegado")

    # 4. Crear .env en la VPS con el token de Telegram
    env_content = (
        f"TELEGRAM_TOKEN={TELEGRAM_TOKEN}\n"
        f"TELEGRAM_CHAT_ID={TELEGRAM_CHAT_ID}\n"
        f"VPS_IP={ip}\n"
    )
    env_remote = "/tmp/watchdog_env"
    sftp.open(env_remote, "w").write(env_content)
    run(client, f"sudo mv {env_remote} /opt/watchdog/.env && sudo chmod 600 /opt/watchdog/.env")
    pasos.append(".env de Telegram configurado")

    # 5. Instalar servicio systemd
    service_remote = "/tmp/watchdog-vps.service"
    sftp.open(service_remote, "w").write(SYSTEMD_SERVICE)
    run(client, f"sudo mv {service_remote} /etc/systemd/system/watchdog-vps.service")
    run(client, "sudo chmod 644 /etc/systemd/system/watchdog-vps.service")
    run(client, "sudo systemctl daemon-reload")
    run(client, "sudo systemctl enable watchdog-vps")
    pasos.append("Servicio systemd instalado y habilitado")

    # 6. Iniciar servicio
    run(client, "sudo systemctl start watchdog-vps")
    time.sleep(3)  # Dar tiempo a que arranque

    # 7. Verificar que está activo
    code, out, _ = run(client, "systemctl is-active watchdog-vps", check=False)
    if out.strip() == "active":
        pasos.append("Servicio watchdog-vps ACTIVO")
        print(f"\n[OK] watchdog-vps está corriendo en {ip}")
    else:
        _, journal, _ = run(client, "journalctl -u watchdog-vps -n 10 --no-pager", check=False)
        print(f"\n[ERROR] El servicio no quedó activo. Logs:\n{journal}")
        sftp.close()
        client.close()
        return False

    sftp.close()
    client.close()

    print("\nPasos completados:")
    for i, paso in enumerate(pasos, 1):
        print(f"  {i}. {paso}")

    return True


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Instala watchdog en VPS remota")
    parser.add_argument("ip", help="IP de la VPS")
    parser.add_argument("--port", type=int, default=22, help="Puerto SSH (default: 22)")
    parser.add_argument("--user", default="deploy", help="Usuario SSH (default: deploy)")
    args = parser.parse_args()

    ok = instalar_watchdog(args.ip, args.port, args.user)

    if ok:
        # Actualizar inventario
        try:
            sys.path.insert(0, str(Path(__file__).parent))
            from inventory import obtener_vps_por_ip, actualizar_watchdog, registrar_evento
            vps = obtener_vps_por_ip(args.ip)
            if vps:
                actualizar_watchdog(vps.id, True)
                registrar_evento(vps.id, "watchdog_instalado", "info",
                                 f"Watchdog instalado y activo en {args.ip}")
                print(f"[OK] Inventario actualizado: watchdog_activo=True")
        except Exception as e:
            print(f"[AVISO] No se pudo actualizar el inventario: {e}")
    else:
        sys.exit(1)
