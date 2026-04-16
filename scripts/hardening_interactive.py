"""
hardening_interactive.py — Hardening automatizado de VPS nueva
Se conecta por SSH con credenciales root iniciales y aplica los 12 pasos
del Módulo 1 del SKILL.md. Requiere confirmación en pasos críticos.

Uso:
    python hardening_interactive.py <ip> [--port 22] [--ssh-port-nuevo 2222]
"""

import argparse
import sys
import time
from pathlib import Path

import paramiko
from dotenv import load_dotenv
import os

load_dotenv()

AGENT_SSH_PUB_KEY = os.getenv("AGENT_SSH_PUB_KEY_PATH",
                               str(Path.home() / ".ssh" / "agent_key.pub"))
TELEGRAM_TOKEN = os.getenv("TELEGRAM_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")


# ---------------------------------------------------------------------------
# SSH helpers
# ---------------------------------------------------------------------------

def connect_password(ip: str, port: int, user: str, password: str) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(ip, port=port, username=user, password=password,
                   timeout=15, look_for_keys=False, allow_agent=False)
    return client


def connect_key(ip: str, port: int, user: str, key_path: str) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(ip, port=port, username=user,
                   key_filename=key_path, timeout=15)
    return client


def run(client: paramiko.SSHClient, cmd: str,
        check: bool = True, timeout: int = 120) -> tuple[int, str, str]:
    stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
    out = stdout.read().decode().strip()
    err = stderr.read().decode().strip()
    code = stdout.channel.recv_exit_status()
    if check and code != 0:
        raise RuntimeError(f"Fallo (exit {code}):\n  CMD: {cmd}\n  ERR: {err or out}")
    return code, out, err


def step(n: int, desc: str):
    print(f"\n{'─'*60}")
    print(f"  PASO {n}: {desc}")
    print(f"{'─'*60}")


def ok(msg: str):
    print(f"  ✓ {msg}")


def confirm(msg: str) -> bool:
    resp = input(f"\n  ⚠️  {msg} [s/N]: ").strip().lower()
    return resp in ("s", "si", "sí", "y", "yes")


# ---------------------------------------------------------------------------
# Hardening
# ---------------------------------------------------------------------------

def hardening(ip: str, root_password: str, ssh_port_actual: int = 22,
              nuevo_ssh_port: int = 22, nuevo_usuario: str = "deploy",
              es_servidor_web: bool = False, habilitar_2fa: bool = True):

    print(f"\n{'='*60}")
    print(f"  HARDENING INTERACTIVO — {ip}")
    print(f"{'='*60}")
    print(f"  Usuario nuevo:    {nuevo_usuario}")
    print(f"  Puerto SSH nuevo: {nuevo_ssh_port}")
    print(f"  Servidor web:     {'Sí' if es_servidor_web else 'No'}")
    print(f"  2FA (TOTP):       {'Sí' if habilitar_2fa else 'No'}")

    if not confirm("¿Proceder con el hardening?"):
        print("Cancelado.")
        sys.exit(0)

    # ── PASO 1: Conectar con root ──────────────────────────────────────────
    step(1, "Conexión SSH inicial con root")
    try:
        client = connect_password(ip, ssh_port_actual, "root", root_password)
        _, out, _ = run(client, "lsb_release -d 2>/dev/null || cat /etc/os-release | head -3")
        ok(f"Conectado. OS: {out.splitlines()[0]}")
    except Exception as e:
        print(f"  ✗ Error de conexión: {e}")
        print("  Verifica IP, contraseña y que el servidor esté accesible.")
        sys.exit(1)

    # ── PASO 2: Crear usuario sudo no-root ────────────────────────────────
    step(2, f"Crear usuario sudo no-root: {nuevo_usuario}")
    run(client, f"id {nuevo_usuario} 2>/dev/null || adduser --disabled-password --gecos '' {nuevo_usuario}")
    run(client, f"usermod -aG sudo {nuevo_usuario}")
    run(client, f"echo '{nuevo_usuario} ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/{nuevo_usuario}")
    run(client, f"chmod 440 /etc/sudoers.d/{nuevo_usuario}")
    _, out, _ = run(client, f"id {nuevo_usuario}")
    ok(f"Usuario creado: {out}")

    # ── PASO 3: Subir clave SSH pública ───────────────────────────────────
    step(3, "Subir clave SSH pública del agente")
    if not Path(AGENT_SSH_PUB_KEY).exists():
        print(f"  ✗ No se encuentra la clave pública en {AGENT_SSH_PUB_KEY}")
        print("  Genera una clave con: ssh-keygen -t ed25519 -f ~/.ssh/agent_key")
        sys.exit(1)

    pub_key = Path(AGENT_SSH_PUB_KEY).read_text().strip()
    run(client, f"mkdir -p /home/{nuevo_usuario}/.ssh && chmod 700 /home/{nuevo_usuario}/.ssh")
    run(client, f"echo '{pub_key}' >> /home/{nuevo_usuario}/.ssh/authorized_keys")
    run(client, f"chmod 600 /home/{nuevo_usuario}/.ssh/authorized_keys")
    run(client, f"chown -R {nuevo_usuario}:{nuevo_usuario} /home/{nuevo_usuario}/.ssh")
    ok("Clave SSH pública instalada")

    # Verificar conexión con clave ANTES de deshabilitar contraseñas
    agent_key = AGENT_SSH_PUB_KEY.replace(".pub", "")
    try:
        test_client = connect_key(ip, ssh_port_actual, nuevo_usuario, agent_key)
        test_client.close()
        ok("Conexión SSH con clave verificada ✓ (seguro continuar)")
    except Exception as e:
        print(f"  ✗ La conexión con clave falló: {e}")
        print("  No es seguro deshabilitar contraseñas. Abortando.")
        client.close()
        sys.exit(1)

    # ── PASO 4: UFW ───────────────────────────────────────────────────────
    step(4, "Configurar UFW (firewall)")
    run(client, "apt-get install -y ufw -q")
    run(client, "ufw --force reset")
    run(client, "ufw default deny incoming")
    run(client, "ufw default allow outgoing")
    run(client, f"ufw allow {nuevo_ssh_port}/tcp comment 'SSH'")
    if es_servidor_web:
        run(client, "ufw allow 80/tcp comment 'HTTP'")
        run(client, "ufw allow 443/tcp comment 'HTTPS'")
        ok("Puertos 80 y 443 abiertos (servidor web)")
    run(client, "ufw --force enable")
    _, out, _ = run(client, "ufw status verbose")
    ok(f"UFW activo:\n{out}")

    # ── PASO 5: Hardening SSH ─────────────────────────────────────────────
    step(5, "Hardening SSH (/etc/ssh/sshd_config)")
    run(client, "cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak")
    ok("Backup creado: /etc/ssh/sshd_config.bak")

    sshd_changes = [
        f"sed -i 's/^#*Port .*/Port {nuevo_ssh_port}/' /etc/ssh/sshd_config",
        "sed -i 's/^#*PermitRootLogin .*/PermitRootLogin no/' /etc/ssh/sshd_config",
        "sed -i 's/^#*PasswordAuthentication .*/PasswordAuthentication no/' /etc/ssh/sshd_config",
        "sed -i 's/^#*PubkeyAuthentication .*/PubkeyAuthentication yes/' /etc/ssh/sshd_config",
        "sed -i 's/^#*X11Forwarding .*/X11Forwarding no/' /etc/ssh/sshd_config",
        "grep -q '^MaxAuthTries' /etc/ssh/sshd_config || echo 'MaxAuthTries 3' >> /etc/ssh/sshd_config",
        "grep -q '^ClientAliveInterval' /etc/ssh/sshd_config || echo 'ClientAliveInterval 300' >> /etc/ssh/sshd_config",
    ]
    for cmd in sshd_changes:
        run(client, cmd)

    # Validar sintaxis antes de reiniciar
    code, out, err = run(client, "sshd -t", check=False)
    if code != 0:
        print(f"  ✗ sshd_config tiene errores: {err}")
        run(client, "cp /etc/ssh/sshd_config.bak /etc/ssh/sshd_config")
        print("  Revertido al backup.")
        client.close()
        sys.exit(1)

    run(client, "systemctl restart sshd")
    ok(f"SSH hardened. Puerto: {nuevo_ssh_port}, PasswordAuth: no, PermitRoot: no")

    # Reconectar si el puerto cambió
    if nuevo_ssh_port != ssh_port_actual:
        time.sleep(2)
        client.close()
        client = connect_key(ip, nuevo_ssh_port, nuevo_usuario, agent_key)
        ok(f"Reconectado por el nuevo puerto {nuevo_ssh_port}")

    # ── PASO 6: fail2ban ──────────────────────────────────────────────────
    step(6, "Instalar y configurar fail2ban")
    run(client, "apt-get install -y fail2ban -q")
    jail_local = (
        "[DEFAULT]\n"
        "bantime  = 1h\n"
        "findtime = 10m\n"
        "maxretry = 5\n"
        "backend  = systemd\n\n"
        "[sshd]\n"
        "enabled  = true\n"
        f"port     = {nuevo_ssh_port}\n"
        "logpath  = %(sshd_log)s\n"
        "maxretry = 3\n"
        "bantime  = 24h\n"
    )
    run(client, f"echo '{jail_local}' > /etc/fail2ban/jail.local")
    run(client, "systemctl enable fail2ban && systemctl restart fail2ban")
    _, out, _ = run(client, "systemctl is-active fail2ban")
    ok(f"fail2ban: {out}")

    # ── PASO 7: unattended-upgrades ───────────────────────────────────────
    step(7, "Instalar unattended-upgrades (parches automáticos)")
    run(client, "apt-get install -y unattended-upgrades apt-listchanges -q")
    run(client, "echo 'APT::Periodic::Update-Package-Lists \"1\";' > /etc/apt/apt.conf.d/20auto-upgrades")
    run(client, "echo 'APT::Periodic::Unattended-Upgrade \"1\";' >> /etc/apt/apt.conf.d/20auto-upgrades")
    ok("unattended-upgrades configurado")

    # ── PASO 8: 2FA con Google Authenticator ─────────────────────────────
    if habilitar_2fa:
        step(8, "Configurar 2FA con Google Authenticator (TOTP)")
        run(client, "apt-get install -y libpam-google-authenticator -q")
        print("""
  ─────────────────────────────────────────────────
  ACCIÓN REQUERIDA — no puedo continuar sin ti:

  1. Abre otra terminal y conectate como el usuario
     nuevo al servidor:

       ssh -p {port} {user}@{ip}

  2. Ejecuta: google-authenticator

  3. Responde 'y' a todas las preguntas

  4. Escanea el QR con Google Authenticator o Authy

  5. Guarda los CÓDIGOS DE EMERGENCIA en un lugar seguro

  6. Cuando termines, vuelve aquí y confirma
  ─────────────────────────────────────────────────
        """.format(port=nuevo_ssh_port, user=nuevo_usuario, ip=ip))

        if not confirm("¿Completaste la configuración de 2FA y guardaste los códigos de emergencia?"):
            print("  2FA omitido por decisión del usuario.")
        else:
            # Configurar PAM y sshd para TOTP
            run(client, "grep -q 'pam_google_authenticator' /etc/pam.d/sshd || "
                        "sed -i '1s/^/auth required pam_google_authenticator.so\\n/' /etc/pam.d/sshd")
            run(client, "sed -i 's/^#*ChallengeResponseAuthentication .*/ChallengeResponseAuthentication yes/' /etc/ssh/sshd_config")
            run(client, "grep -q 'AuthenticationMethods' /etc/ssh/sshd_config || "
                        "echo 'AuthenticationMethods publickey,keyboard-interactive' >> /etc/ssh/sshd_config")
            run(client, "systemctl restart sshd")
            ok("2FA configurado: publickey + TOTP requerido")

    # ── PASO 9: auditd ────────────────────────────────────────────────────
    step(9, "Instalar auditd (auditoría de comandos del sistema)")
    run(client, "apt-get install -y auditd audispd-plugins -q")
    audit_rules = (
        "-w /etc/passwd -p wa -k passwd_changes\n"
        "-w /etc/shadow -p wa -k shadow_changes\n"
        "-w /etc/sudoers -p wa -k sudoers_changes\n"
        "-w /etc/ssh/sshd_config -p wa -k sshd_changes\n"
        "-a always,exit -F arch=b64 -S execve -F euid=0 -k root_commands\n"
        "-w /tmp -p wxa -k tmp_access\n"
    )
    run(client, f"echo '{audit_rules}' > /etc/audit/rules.d/hardening.rules")
    run(client, "systemctl enable auditd && systemctl restart auditd")
    ok("auditd activo con reglas de seguridad")

    # ── PASO 10: Notificaciones Telegram en login SSH ─────────────────────
    step(10, "Configurar notificaciones Telegram en login SSH")
    notify_script = (
        "#!/bin/bash\n"
        "source /etc/ssh-notify.env 2>/dev/null || exit 0\n"
        "IP_ORIGEN=\"${SSH_CLIENT%% *}\"\n"
        "MSG=\"Login SSH en {ip}%0AUsuario: $PAM_USER%0AIP: $IP_ORIGEN%0AHora: $(date '+%Y-%m-%d %H:%M UTC')\"\n"
        "curl -s \"https://api.telegram.org/bot${TELEGRAM_TOKEN}/sendMessage\" \\\n"
        "  -d \"chat_id=${TELEGRAM_CHAT_ID}\" \\\n"
        "  -d \"text=${MSG}\" > /dev/null 2>&1\n"
    ).format(ip=ip)

    run(client, f"echo '{notify_script}' > /usr/local/bin/ssh-notify.sh")
    run(client, "chmod +x /usr/local/bin/ssh-notify.sh")
    notify_env = f"TELEGRAM_TOKEN={TELEGRAM_TOKEN}\nTELEGRAM_CHAT_ID={TELEGRAM_CHAT_ID}\n"
    run(client, f"echo '{notify_env}' > /etc/ssh-notify.env && chmod 600 /etc/ssh-notify.env")
    run(client, "grep -q 'ssh-notify' /etc/pam.d/sshd || "
                "echo 'session optional pam_exec.so /usr/local/bin/ssh-notify.sh' >> /etc/pam.d/sshd")
    ok("Notificaciones Telegram configuradas para cada login SSH")

    # ── PASO 11: Registrar en inventario ──────────────────────────────────
    step(11, "Registrar VPS en inventory.db")
    client.close()
    try:
        sys.path.insert(0, str(Path(__file__).parent))
        from inventory import agregar_vps, actualizar_estado, registrar_evento, obtener_vps_por_ip
        vps = obtener_vps_por_ip(ip)
        if not vps:
            vps = agregar_vps(ip, nuevo_usuario, nuevo_ssh_port)
        actualizar_estado(vps.id, "hardened")
        registrar_evento(vps.id, "hardening_completado", "info",
                         f"Hardening completado. Puerto SSH: {nuevo_ssh_port}. "
                         f"Servidor web: {es_servidor_web}. 2FA: {habilitar_2fa}.")
        ok(f"VPS registrada en inventario con ID {vps.id}, estado 'hardened'")
        vps_id = vps.id
    except Exception as e:
        print(f"  [AVISO] No se pudo actualizar el inventario: {e}")
        vps_id = None

    # ── PASO 12: Instalar watchdog ─────────────────────────────────────────
    step(12, "Instalar watchdog de seguridad")
    if confirm("¿Instalar el watchdog de monitoreo ahora?"):
        from watchdog_installer import instalar_watchdog
        ok_wdg = instalar_watchdog(ip, nuevo_ssh_port, nuevo_usuario)
        if ok_wdg:
            ok("Watchdog instalado y activo")
        else:
            print("  [AVISO] El watchdog falló. Ejecuta watchdog_installer.py manualmente.")
    else:
        print("  Watchdog omitido. Ejecuta después: python watchdog_installer.py " + ip)

    # ── Resumen final ──────────────────────────────────────────────────────
    print(f"\n{'='*60}")
    print(f"  HARDENING COMPLETADO — {ip}")
    print(f"{'='*60}")
    print(f"  ✓ Usuario SSH:        {nuevo_usuario}")
    print(f"  ✓ Puerto SSH:         {nuevo_ssh_port}")
    print(f"  ✓ PasswordAuth:       Deshabilitado")
    print(f"  ✓ PermitRoot:         Deshabilitado")
    print(f"  ✓ UFW:                Activo")
    print(f"  ✓ fail2ban:           Activo (ban 24h tras 3 intentos)")
    print(f"  ✓ unattended-upgrades: Activo")
    print(f"  ✓ 2FA TOTP:           {'Activo' if habilitar_2fa else 'Omitido'}")
    print(f"  ✓ auditd:             Activo")
    print(f"  ✓ Telegram logins:    Activo")
    print(f"\n  Conectar con: ssh -p {nuevo_ssh_port} {nuevo_usuario}@{ip}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Hardening interactivo de VPS nueva")
    parser.add_argument("ip", help="IP del servidor")
    parser.add_argument("--password", required=True, help="Contraseña root inicial")
    parser.add_argument("--port", type=int, default=22, help="Puerto SSH actual (default: 22)")
    parser.add_argument("--ssh-port-nuevo", type=int, default=22,
                        help="Puerto SSH después del hardening (default: 22)")
    parser.add_argument("--usuario", default="deploy", help="Nombre del usuario no-root")
    parser.add_argument("--web", action="store_true", help="Es servidor web (abre 80/443)")
    parser.add_argument("--sin-2fa", action="store_true", help="Omitir configuración de 2FA")
    args = parser.parse_args()

    hardening(
        ip=args.ip,
        root_password=args.password,
        ssh_port_actual=args.port,
        nuevo_ssh_port=args.ssh_port_nuevo,
        nuevo_usuario=args.usuario,
        es_servidor_web=args.web,
        habilitar_2fa=not args.sin_2fa,
    )
