# Agente DevOps — Seguridad y Gestión de VPS

Skill para Claude Code que lo convierte en un asistente DevOps semi-autónomo para gestionar, hardenizar y monitorear servidores VPS con estándares de seguridad profesionales.

## ¿Qué hace?

- **Hardening automatizado** de VPS nuevas: usuario no-root, UFW, SSH hardening, fail2ban, 2FA (TOTP), auditd, notificaciones Telegram en cada login
- **WireGuard VPN** hub-and-spoke entre múltiples servidores
- **Watchdog de seguridad** 24/7: monitorea filesystem, logins SSH, procesos sospechosos y conexiones salientes — envía alertas a Telegram
- **Análisis de incidentes**: consulta VirusTotal, análisis local con file/strings, decisión automatizada (benigno / sospechoso / malicioso → aislar VPS)
- **Backups cifrados**: mysqldump/pg_dump + rsync + cifrado GPG + backup off-site con rclone
- **Inventario SQLite**: registro de VPS, eventos y estado de cada servidor
- **Credenciales cifradas**: secrets guardados con Fernet (AES-128) en la BD, nunca en texto plano

## Instalación

### En Claude Code

```
/plugin marketplace add vezequiel58/devops-vps-security-agent
```

### Manual

Cloná el repo y copiá la carpeta `devops-vps-security-agent/` a `~/.claude/skills/`.

## Primer uso

Claude detecta automáticamente que no hay configuración y lanza el wizard:

```
python scripts/setup.py
```

El wizard te pide:
1. Una **clave maestra** para cifrar los secretos
2. El **token de tu Bot de Telegram** (se crea con @BotFather)
3. Tu **Chat ID** — capturado automáticamente: solo enviás un mensaje al bot
4. **VirusTotal API key** (opcional, gratis en virustotal.com)

No necesitás buscar ni copiar ningún número de ID.

## Agregar más usuarios

Cualquier persona envía `/autorizar` al bot → vos recibís una notificación con botones **Aprobar / Rechazar**.

## Stack

| Componente | Tecnología |
|---|---|
| SSH remoto | paramiko |
| Base de datos | SQLite + SQLModel |
| Cifrado | cryptography (Fernet AES-128) |
| Notificaciones | python-telegram-bot |
| Monitoreo filesystem | watchdog + psutil |
| Análisis malware | VirusTotal API v3 |
| VPN | WireGuard |
| Firewall | UFW + fail2ban |
| 2FA | libpam-google-authenticator |
| Auditoría | auditd |

## Requisitos

```bash
pip install -r requirements.txt
```

## Licencia

MIT
