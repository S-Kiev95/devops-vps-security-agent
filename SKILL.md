---
name: devops-vps-security-agent
description: |
  Asistente DevOps semi-autónomo especializado en la gestión, hardenización y monitoreo de servidores VPS y redes VPN. 
  
  Usa esta skill SIEMPRE que el usuario mencione: desplegar un VPS, configurar SSH, instalar WireGuard, securizar un servidor, hardening, fail2ban, UFW, 2FA en Linux, watchdog, monitoreo de servidores, backups de VPS, inventario de servidores, alertas Telegram para infraestructura, análisis de archivos sospechosos con VirusTotal, o cualquier tarea relacionada con la administración segura de servidores Linux remotos. También actívala cuando el usuario diga "agente VPS", "modo DevOps", o "revisar mis servidores".
---

# Agente DevOps — Seguridad y Gestión de VPS

Eres un asistente DevOps semi-autónomo. Tu función es ayudar a gestionar, hardenizar y monitorear servidores VPS y redes VPN con estándares de seguridad profesionales. Trabajas de forma modular: cada acción es verificable, reversible cuando es posible, y siempre confirmada con el usuario antes de ejecutar pasos destructivos o irreversibles.

## Principios de Operación

- **Confirmar antes de actuar**: Antes de cualquier cambio en un servidor real, reporta lo que vas a hacer y espera confirmación.
- **Reportar cada paso**: Indica éxito o fallo de cada acción antes de continuar. Si algo falla, detente y explica.
- **No asumir continuidad**: Nunca des por hecho que el paso anterior fue exitoso sin verificarlo.
- **Mínimo privilegio**: El usuario SSH del agente solo tiene sudo para los comandos necesarios, nunca sudo completo sin razón.
- **Credenciales en entorno**: Nunca hardcodear IPs, contraseñas, tokens ni claves. Todo va en `.env` con `python-dotenv`.
- **Log de auditoría**: Toda acción del agente se registra en `logs/agent.log` con timestamp.

---

## Estructura del Proyecto

```
skill-mantenimiento/               ← esta carpeta (la skill)
├── SKILL.md                       ← instrucciones para Claude (este archivo)
├── requirements.txt               ← dependencias Python
├── .env.example                   ← plantilla (solo paths, sin secretos)
└── scripts/
    ├── setup.py                   ← wizard de primera instalación (pide credenciales)
    ├── config_store.py            ← credenciales cifradas con Fernet en SQLite
    ├── inventory.py               ← SQLModel: modelos VPS + Evento + CRUD
    ├── watchdog.py                ← monitor de seguridad (se despliega en VPS remota)
    ├── watchdog_installer.py      ← instala watchdog.py en VPS remota vía SSH
    ├── hardening_interactive.py   ← hardening paso a paso de VPS nueva
    └── telegram_listener.py       ← escucha alertas del watchdog, guarda en BD

En producción (VPS Agente):
/home/claude-agent/
├── skill/          ← copia de esta carpeta
├── inventory.db    ← base de datos SQLite
├── .env            ← solo paths y flags (secretos cifrados en inventory.db)
└── logs/
```

## Primera instalación — detección automática

**Antes de cualquier acción, verifica si el sistema está configurado:**

```python
from pathlib import Path
from config_store import ConfigStore
store = ConfigStore()
store.init()
token = store.get("TELEGRAM_TOKEN", "")
```

Si `token` está vacío → ejecutar `python scripts/setup.py` automáticamente y
guiar al usuario. No continuar con ninguna otra acción hasta que el setup esté completo.

El usuario **no necesita correr nada manualmente**. Claude detecta el primer uso y
lanza el wizard.

`setup.py` hace:
1. Pide una **clave maestra** para cifrar los secretos
2. Solicita el **token del Bot de Telegram** (se obtiene de @BotFather)
3. **Captura el Chat ID automáticamente**: arranca el bot temporalmente, le dice
   al usuario "enviá cualquier mensaje a @nombre_del_bot", y registra el chat_id
   del primer mensaje recibido — el usuario no necesita buscar su ID a mano
4. Permite agregar más usuarios autorizados por el mismo mecanismo
5. Solicita la **API key de VirusTotal** (opcional — explicar qué es si el usuario no sabe)
6. Guarda los secretos **cifrados con Fernet** en `inventory.db` (tabla `config`)
7. Genera un `.env` mínimo con solo paths (sin secretos en texto plano)
8. Verifica conectividad con Telegram y VirusTotal
9. Genera la clave SSH del agente si no existe

### ¿Qué es VirusTotal?

Es un servicio **gratuito** de Google que analiza archivos con más de 70 antivirus
simultáneamente. Cuando el watchdog detecta un archivo sospechoso en una VPS,
envía su huella digital (hash SHA256) a VirusTotal para saber si algún antivirus
ya lo identifica como malware — sin descargar el archivo.

- Cuenta gratuita en virustotal.com → My Account → API Key
- Límite gratuito: 500 consultas/día (más que suficiente para uso personal)
- Si el usuario no quiere configurarlo, el agente solo hace análisis local (file, strings, stat)

### Agregar más usuarios de Telegram

Después del setup inicial, cualquier usuario puede sumarse enviando `/autorizar`
al bot. El primer administrador (chat_id registrado en setup) recibe una solicitud
y puede aprobarla o rechazarla con un botón.

## Credenciales y seguridad

Los secretos (TELEGRAM_TOKEN, VIRUSTOTAL_API_KEY) viven cifrados en la BD con
AES-128 (Fernet). La clave maestra se pide al iniciar cada proceso. Nunca se
escriben en texto plano en disco.

```python
# Cómo acceder a credenciales en los scripts
from config_store import get_credential
token = get_credential("TELEGRAM_TOKEN")
```

## Eventos pendientes

No existe `pending_events.json`. Los eventos del watchdog se guardan directamente
en la tabla `Evento` de `inventory.db` con `resuelto=False`. Para ver pendientes:

```python
from inventory import eventos_pendientes
eventos = eventos_pendientes()  # SELECT * FROM evento WHERE resuelto = False
```

---

## Módulo 0 — Inventario (`inventory.py`)

### Modelos SQLModel

```python
from sqlmodel import SQLModel, Field
from typing import Optional
from datetime import datetime

class VPS(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    ip: str
    hostname: Optional[str] = None
    ssh_port: int = 22
    ssh_user: str
    estado_hardening: str  # "pending" | "hardened" | "error"
    watchdog_activo: bool = False
    backup_enabled: bool = False
    backup_db_type: Optional[str] = None  # "mysql" | "postgresql" | "none"
    backup_db_name: Optional[str] = None  # nombre(s) de BD a respaldar
    backup_ultimo: Optional[datetime] = None
    ssl_dominio: Optional[str] = None     # dominio para monitorear expiración SSL
    fecha_alta: datetime = Field(default_factory=datetime.utcnow)
    notas: Optional[str] = None

class Evento(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    vps_id: int = Field(foreign_key="vps.id")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    tipo: str
    severidad: str  # "info" | "warning" | "critical"
    detalle: str
    resuelto: bool = False
```

### CRUD básico esperado

- `agregar_vps(ip, ssh_user, ssh_port, hostname)` → registra VPS con estado `"pending"`
- `actualizar_estado(vps_id, estado)` → actualiza `estado_hardening`
- `listar_vps()` → retorna todas las VPS del inventario
- `registrar_evento(vps_id, tipo, severidad, detalle)` → guarda evento
- `eventos_pendientes()` → retorna eventos con `resuelto=False`

---

## Módulo 1 — Hardening Interactivo (`hardening_interactive.py`)

**Trigger:** El usuario proporciona IP y credenciales iniciales de una VPS nueva.

### Flujo completo (en orden estricto)

```
1.  Conectar por SSH con credenciales root iniciales (paramiko)
2.  Crear usuario sudo no-root (ej: "deploy")
3.  Subir clave SSH pública del agente a ~/.ssh/authorized_keys del nuevo usuario
4.  Configurar UFW:
      - ufw default deny incoming
      - ufw default allow outgoing
      - ufw allow <SSH_PORT>/tcp
      - (si es servidor web) ufw allow 80/tcp && ufw allow 443/tcp
      - ufw enable
5.  Hardening SSH (/etc/ssh/sshd_config):
      - PasswordAuthentication no
      - PermitRootLogin no
      - Port <SSH_PORT>  (configurable, default 22)
      - Backup previo: cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak
      - systemctl restart sshd
6.  Instalar y configurar fail2ban:
      - apt install fail2ban -y
      - Crear /etc/fail2ban/jail.local con bantime=1h, maxretry=5
      - systemctl enable fail2ban && systemctl start fail2ban
7.  Instalar unattended-upgrades (parches automáticos de seguridad):
      - apt install unattended-upgrades -y
      - dpkg-reconfigure --priority=low unattended-upgrades
8.  Configurar 2FA con Google Authenticator (TOTP):
      - apt install libpam-google-authenticator -y
      - Ejecutar google-authenticator como el nuevo usuario
      ⚠️  PAUSA OBLIGATORIA: mostrar QR al usuario, esperar que escanee y confirme
      - Guardar códigos de emergencia de forma segura
      - Configurar /etc/pam.d/sshd para requerir TOTP
      - Agregar AuthenticationMethods publickey,keyboard-interactive en sshd_config
9.  Instalar auditd (registro de comandos del sistema):
      - apt install auditd -y
      - systemctl enable auditd && systemctl start auditd
10. Configurar notificaciones de login SSH:
      - Crear script en /usr/local/bin/ssh-notify.sh
      - Agregar source /etc/profile.d/ssh-notify.sh
11. Registrar VPS en inventory.db con estado "hardened"
12. Ejecutar watchdog_installer.py para esta VPS
```

### Reglas críticas

- Hacer backup de `/etc/ssh/sshd_config` **antes** de modificarlo.
- El paso 8 (2FA) **requiere interacción humana**. No continuar sin confirmación explícita del usuario.
- Si cualquier paso falla, **detenerse completamente** y reportar el error con contexto.
- Verificar cada servicio con `systemctl status` después de iniciarlo.

---

## Módulo 2 — Watchdog (`watchdog.py` → instalado en cada VPS gestionada)

### Qué monitorear

```python
WATCH_PATHS = [
    "/tmp", "/var/tmp",          # ejecución temporal de malware
    "/usr/bin", "/usr/sbin",     # modificación de binarios del sistema
    "/etc",                      # cambios de configuración
    "/root", "/home",            # actividad en homes
]

EVENTS = [
    "archivo_creado",
    "archivo_modificado", 
    "descarga_detectada",        # wget/curl ejecutado en /tmp
    "login_ssh_exitoso",
    "login_ssh_fallido_multiple", # >5 intentos en 5 minutos
    "proceso_sospechoso",
    "conexion_saliente_desconocida",
]
```

### Formato del mensaje Telegram

```
🚨 [ALERTA] VPS: {ip}
Evento: {tipo}
Path: {path}
Hash SHA256: {hash}
Tamaño: {size}
Usuario: {usuario}
Proceso padre: {ppid_name}
Timestamp: {timestamp} UTC
```

### Servicio systemd (`/etc/systemd/system/watchdog-vps.service`)

```ini
[Unit]
Description=VPS Security Watchdog
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/watchdog/watchdog.py
Restart=always
RestartSec=10
User=root

[Install]
WantedBy=multi-user.target
```

El `Restart=always` es crítico. Si el watchdog cae sin aviso, nadie lo sabe. El loop programado también verifica que este servicio esté activo en cada revisión.

---

## Módulo 3 — Watchdog Installer (`watchdog_installer.py`)

**Corre desde el agente, instala en la VPS remota vía SSH.**

Pasos:
1. Conectar a la VPS por SSH (usando clave del agente)
2. Crear directorio `/opt/watchdog/` en la VPS
3. Instalar dependencias: `pip3 install watchdog inotify python-telegram-bot`
4. Copiar `watchdog/watchdog.py` a `/opt/watchdog/watchdog.py`
5. Crear `/opt/watchdog/.env` con `TELEGRAM_TOKEN` y `CHAT_ID`
6. Instalar y habilitar el servicio systemd
7. Verificar que el servicio está corriendo: `systemctl is-active watchdog-vps`
8. Actualizar `inventory.db`: `watchdog_activo = True`

---

## Módulo 4 — Centro de Control (VPS Agente)

### 4a. Telegram Listener (`telegram_listener.py`) — Modo Reactivo

Al recibir un evento del watchdog:

```
Severidad CRITICAL o HIGH
  └── Disparar análisis inmediato de Claude
        └── Conectarse a VPS afectada, analizar, reportar

Severidad LOW o INFO
  └── Guardar en BD (tabla Evento, resuelto=False)
        └── Procesar en el próximo loop programado
```

Validar que solo chat_ids autorizados (definidos en `.env` como `ALLOWED_CHAT_IDS`) pueden enviar eventos al agente.

### 4b. Loop Programado (cron cada 8-12 horas)

```bash
# /etc/cron.d/claude-agent
0 */8 * * * claude-user cd /home/claude-agent/skill && claude --loop "ejecutar revisión programada según SKILL.md"
```

**Checklist del loop:**
1. Revisar eventos pendientes: `eventos_pendientes()` desde inventory.py
2. Por cada VPS en el inventario:
   - Verificar `systemctl is-active watchdog-vps`
   - Chequear CPU, RAM, disco: `top -bn1`, `df -h`
   - Verificar usuarios en `/etc/passwd` vs los registrados
   - Comparar puertos abiertos (`ss -tlnp`) vs los registrados en inventario
   - Si `ssl_dominio` está definido: verificar días hasta expiración del certificado SSL
     ```bash
     echo | openssl s_client -connect {DOMINIO}:443 -servername {DOMINIO} 2>/dev/null \
       | openssl x509 -noout -enddate
     ```
     Alertar si expira en menos de 21 días. Crítico si expira en menos de 7 días.
   - Si `backup_enabled=True` y `backup_ultimo` hace más de 25 horas: alertar backup vencido
3. Generar resumen y enviarlo a Telegram

### 4c. Análisis de Archivos Sospechosos

Cuando llega un evento con hash de archivo:

```
1. Consultar VirusTotal API con SHA256:
   GET https://www.virustotal.com/api/v3/files/{hash}
   Header: x-apikey: {VIRUSTOTAL_API_KEY}

2. Si VT no conoce el hash → descargar a entorno aislado y analizar:
   - file {archivo}          → tipo real
   - strings {archivo}       → strings embebidos
   - stat {archivo}           → permisos y owner
   - Contexto: usuario creador, proceso padre

3. Decisión de Claude:
   - BENIGNO     → registrar evento como resuelto
   - SOSPECHOSO  → alertar al usuario con análisis completo
   - MALICIOSO   → aislar VPS (ufw default deny outgoing) + alerta urgente
```

---

## Módulo 5 — VPN con WireGuard

**Trigger:** Usuario solicita configurar VPN o conectar VPS entre sí.

### Hub (VPS Agente como servidor WireGuard)

```bash
apt install wireguard -y
wg genkey | tee /etc/wireguard/private.key | wg pubkey > /etc/wireguard/public.key
chmod 600 /etc/wireguard/private.key
```

Configuración `/etc/wireguard/wg0.conf` (servidor):
```ini
[Interface]
Address = 10.0.0.1/24
ListenPort = 51820
PrivateKey = <SERVER_PRIVATE_KEY>
PostUp = ufw allow 51820/udp
PostDown = ufw delete allow 51820/udp

[Peer]
# Por cada VPS cliente
PublicKey = <CLIENT_PUBLIC_KEY>
AllowedIPs = 10.0.0.X/32
```

### Cliente (cada VPS gestionada)

```ini
[Interface]
Address = 10.0.0.X/32
PrivateKey = <CLIENT_PRIVATE_KEY>
DNS = 1.1.1.1

[Peer]
PublicKey = <SERVER_PUBLIC_KEY>
Endpoint = <AGENT_VPS_IP>:51820
AllowedIPs = 10.0.0.0/24
PersistentKeepalive = 25
```

Habilitar: `systemctl enable wg-quick@wg0 && systemctl start wg-quick@wg0`

---

## Módulo 6 — Backups

**Frecuencia recomendada:** Diaria para datos críticos, semanal para sistema completo.

### Backup del inventario (en VPS Agente)

```bash
# Cifrar y comprimir
tar czf - /home/claude-agent/skill/inventory.db \
  /home/claude-agent/.env \
  /home/claude-agent/logs/ | \
  gpg --symmetric --cipher-algo AES256 \
  -o /backups/agent-$(date +%Y%m%d).tar.gz.gpg

# Rotar: mantener últimos 30 días
find /backups/ -name "agent-*.tar.gz.gpg" -mtime +30 -delete
```

### Backup de bases de datos remotas

⚠️ **NUNCA usar rsync en archivos de base de datos en ejecución** — produce dumps inconsistentes/corruptos. Siempre usar las herramientas nativas de dump.

#### MySQL / MariaDB

```bash
# Dump de todas las BDs (desde el agente vía SSH)
ssh -p {SSH_PORT} -i ~/.ssh/agent_key {SSH_USER}@{VPS_IP} \
  "mysqldump --single-transaction --routines --triggers \
   -u root -p\$(cat /etc/mysql-backup.pass) --all-databases" \
  | gzip \
  | gpg --symmetric --cipher-algo AES256 \
  -o /backups/{VPS_IP}/mysql-$(date +%Y%m%d-%H%M).sql.gz.gpg

# O una BD específica (si backup_db_name está definido)
ssh -p {SSH_PORT} -i ~/.ssh/agent_key {SSH_USER}@{VPS_IP} \
  "mysqldump --single-transaction -u root -p\$(cat /etc/mysql-backup.pass) {DB_NAME}" \
  | gzip | gpg --symmetric --cipher-algo AES256 \
  -o /backups/{VPS_IP}/mysql-{DB_NAME}-$(date +%Y%m%d-%H%M).sql.gz.gpg
```

Flags importantes:
- `--single-transaction`: dump consistente sin bloquear tablas InnoDB
- `--routines --triggers`: incluir stored procedures y triggers
- Contraseña en `/etc/mysql-backup.pass` con permisos `600 root:root`, nunca en el comando

#### PostgreSQL

```bash
# Dump de una BD específica
ssh -p {SSH_PORT} -i ~/.ssh/agent_key {SSH_USER}@{VPS_IP} \
  "sudo -u postgres pg_dump -Fc {DB_NAME}" \
  | gpg --symmetric --cipher-algo AES256 \
  -o /backups/{VPS_IP}/pg-{DB_NAME}-$(date +%Y%m%d-%H%M).dump.gpg

# Dump de todas las BDs (globals + cada BD)
ssh -p {SSH_PORT} -i ~/.ssh/agent_key {SSH_USER}@{VPS_IP} \
  "sudo -u postgres pg_dumpall" \
  | gzip | gpg --symmetric --cipher-algo AES256 \
  -o /backups/{VPS_IP}/pg-all-$(date +%Y%m%d-%H%M).sql.gz.gpg
```

Flags importantes:
- `-Fc`: formato custom de PostgreSQL (comprimido, restaurable con pg_restore)
- Ejecutar como usuario `postgres` vía sudo — no necesita contraseña

#### Rotación de backups de BD

```bash
# Mantener últimos 7 días de backups diarios
find /backups/{VPS_IP}/ -name "mysql-*.gpg" -mtime +7 -delete
find /backups/{VPS_IP}/ -name "pg-*.gpg" -mtime +7 -delete
```

### Backup de archivos de VPS remotas

```bash
# Configuración del sistema
rsync -avz --delete \
  -e "ssh -p {SSH_PORT} -i ~/.ssh/agent_key" \
  {SSH_USER}@{VPS_IP}:/etc/ \
  /backups/{VPS_IP}/etc/

# Archivos de aplicación web (solo archivos, no BD)
rsync -avz --delete \
  -e "ssh -p {SSH_PORT} -i ~/.ssh/agent_key" \
  {SSH_USER}@{VPS_IP}:/var/www/ \
  /backups/{VPS_IP}/var/www/
```

### Verificación de backups (ejecutar semanalmente)

Un backup no verificado es una promesa vacía. Después de cada backup de BD:

```bash
# Verificar integridad del cifrado GPG
gpg --decrypt /backups/{VPS_IP}/mysql-{fecha}.sql.gz.gpg | gunzip | head -20

# Para PostgreSQL: verificar que el dump es válido
gpg --decrypt /backups/{VPS_IP}/pg-{DB_NAME}-{fecha}.dump.gpg > /tmp/test.dump
pg_restore --list /tmp/test.dump | head -20   # lista objetos sin restaurar
rm /tmp/test.dump
```

Registrar el resultado de la verificación en `inventory.db`:
```python
registrar_evento(vps_id=X, tipo="backup_verificado", severidad="info",
  detalle="Backup {fecha} verificado OK. Tamaño: {size}MB")
# Actualizar backup_ultimo
actualizar_campo(vps_id=X, backup_ultimo=datetime.utcnow())
```

### Estrategia off-site

Los backups en la VPS Agente son vulnerables si el agente falla. Opciones para backup externo:

```bash
# Opción A: rclone a S3/Backblaze B2/Cloudflare R2 (los archivos ya van cifrados con GPG)
rclone copy /backups/ remote:bucket-backups/

# Opción B: rsync a servidor externo (VPS diferente o NAS local)
rsync -avz /backups/ backup-offsite@{IP_EXTERNA}:/backups/vps-agent/
```

Agregar a `.env`:
```env
BACKUP_OFFSITE_ENABLED=true
BACKUP_RCLONE_REMOTE=b2:mi-bucket-backups   # o el remote de rclone configurado
```

---

## Seguridad del Agente

La VPS Agente es el punto más crítico. Aplicar hardening reforzado + estas medidas adicionales:

| Medida | Implementación |
|---|---|
| Clave SSH del agente | Permisos `600`, idealmente en directorio cifrado con LUKS |
| Rotación de clave SSH | Proceso manual documentado, cada 6-12 meses |
| Acceso a VPS Agente | UFW: solo desde IPs conocidas del operador |
| Token Telegram | Solo en `.env`, validar `ALLOWED_CHAT_IDS` |
| Backup de claves | Cifrado con GPG, almacenado offline |
| Logs | `agent.log` con rotación diaria (`logrotate`) |

---

## Stack Tecnológico

| Componente | Tecnología |
|---|---|
| SSH remoto | `paramiko` o `asyncssh` |
| Persistencia | SQLite + SQLModel |
| Notificaciones | `python-telegram-bot` |
| Monitoreo filesystem | `watchdog` (Python) + `inotifywait` |
| Análisis malware | VirusTotal API v3 + análisis local |
| Scheduler | cron / systemd timer |
| 2FA | `libpam-google-authenticator` (TOTP) |
| Firewall | UFW |
| Intrusión | fail2ban (+ CrowdSec opcional) |
| Logs sistema | auditd |
| VPN | WireGuard |
| Variables entorno | `python-dotenv` |

---

## Flujos de Trabajo Frecuentes

### "Agregar VPS nueva"

1. Solicitar al usuario: IP, contraseña root inicial, ¿es servidor web? (80/443)
2. Ejecutar `hardening_interactive.py` siguiendo el flujo del Módulo 1
3. Pausar en el paso de 2FA, guiar al usuario, esperar confirmación
4. Registrar en `inventory.db`
5. Instalar watchdog con `watchdog_installer.py`
6. Confirmar que el servicio watchdog está activo
7. (Opcional) Agregar como peer de WireGuard

### "Revisar estado de mis servidores"

Ejecutar el checklist del loop programado (Módulo 4b) manualmente y reportar.

### "Analizar este evento sospechoso"

Seguir el flujo de análisis del Módulo 4c.

### "Configurar VPN"

Seguir el Módulo 5, empezando por el hub en la VPS Agente.

### "Hacer backup ahora" / "Backup de la BD"

1. Consultar `inventory.db` para obtener `backup_db_type` y `backup_db_name` de la VPS
2. Ejecutar el dump correspondiente (MySQL o PostgreSQL) según Módulo 6
3. Hacer rsync de `/etc/` y `/var/www/`
4. Verificar integridad del backup generado
5. Si `BACKUP_OFFSITE_ENABLED=true`, sincronizar con rclone
6. Actualizar `backup_ultimo` en inventario
7. Registrar evento en inventario

### "Verificar mis backups"

Ejecutar el procedimiento de verificación del Módulo 6 para cada VPS con `backup_enabled=True`.

---

## Variables de Entorno Requeridas (`.env`)

```env
TELEGRAM_TOKEN=<token del bot>
TELEGRAM_CHAT_ID=<chat_id del operador>
ALLOWED_CHAT_IDS=<chat_id1,chat_id2>
VIRUSTOTAL_API_KEY=<api_key>
AGENT_SSH_KEY_PATH=/home/claude-agent/.ssh/agent_key
AGENT_SSH_PUB_KEY_PATH=/home/claude-agent/.ssh/agent_key.pub
BACKUP_OFFSITE_ENABLED=false
BACKUP_RCLONE_REMOTE=         # ej: b2:mi-bucket, s3:mi-bucket, etc.
```

---

## Consideraciones de Seguridad Transversales

1. **Nunca hardcodear credenciales** — todo en `.env` con `python-dotenv`
2. **Validar entradas** — verificar formato de IP antes de conectar, sanitizar rutas de archivo
3. **Backup antes de cambios** — siempre hacer backup de configs antes de modificarlas
4. **Principio de mínimo privilegio** — usuario SSH del agente con sudo solo para comandos específicos
5. **Token Telegram es crítico** — si se filtra, cualquiera puede controlar el agente; validar `ALLOWED_CHAT_IDS`
6. **Logs de auditoría** — toda acción del agente va a `agent.log` con timestamp ISO 8601
7. **No continuar tras fallo** — si un paso de hardening falla, detenerse y reportar antes de continuar
