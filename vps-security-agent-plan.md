# Plan de Desarrollo — Agente de Seguridad y Gestión de VPS

## Visión General

Sistema modular basado en Claude Code que permite gestionar, hardenear y monitorear múltiples VPS de forma semi-autónoma. Una VPS dedicada actúa como centro de control 24/7, con Claude Code como motor de inteligencia.

---

## Arquitectura

```
VPS Agente (24/7, centro de control)
  ├── Claude Code CLI
  ├── skill/                          ← instrucciones y scripts
  │     ├── SKILL.md
  │     ├── hardening_interactive.py  ← onboarding interactivo de nueva VPS
  │     ├── watchdog_installer.py     ← instala watchdog en VPS nueva
  │     └── inventory.db             ← SQLite con SQLModel
  ├── telegram_listener.py            ← modo reactivo a eventos
  ├── cron (scheduled loop)           ← modo programado cada 8-12hs
  └── [futuro] WireGuard hub

Cada VPS gestionada
  └── watchdog.service (systemd, 24/7)
        └── detecta eventos → Telegram Bot → VPS Agente
```

---

## Módulos

### Módulo 0 — SKILL.md (instrucciones para Claude Code)

El archivo central que Claude Code lee para saber cómo operar. Define:
- Qué hacer cuando se agrega una VPS nueva
- Cómo interpretar eventos del watchdog
- Cómo usar los scripts disponibles
- Formato del inventario

Este módulo funciona de forma completamente independiente. No requiere los demás módulos para ser útil.

---

### Módulo 1 — Hardening Interactivo

**Archivo:** `hardening_interactive.py`

**Trigger:** Claude recibe IP y contraseña de una VPS nueva.

**Flujo:**

```
1. Conectar vía SSH con credenciales iniciales (paramiko)
2. Crear usuario sudo no-root
3. Subir clave SSH pública del agente
4. Instalar y configurar UFW
   - Denegar todo por defecto
   - Permitir SSH (puerto configurado)
   - Permitir 80/443 si es servidor web
5. Configurar SSH
   - Deshabilitar autenticación por contraseña
   - Deshabilitar login root
   - Opcionalmente cambiar puerto SSH
6. Instalar fail2ban con config básica
7. Instalar unattended-upgrades (parches de seguridad automáticos)
8. Configurar 2FA con Google Authenticator (TOTP)
   - Instalar libpam-google-authenticator
   - Guiar al usuario para escanear QR y guardar códigos de emergencia
   - Configurar PAM para requerir TOTP en SSH
9. Instalar auditd (registro de comandos del sistema)
10. Configurar notificaciones de login SSH (script + /etc/profile.d/)
11. Registrar VPS en inventory.db con estado "hardened"
12. Llamar a watchdog_installer.py
```

**Dependencias Python:** `paramiko`, `sqlmodel`

**Notas de seguridad:**
- El paso del 2FA requiere interacción humana (escanear QR). Claude guía pero el usuario debe confirmar.
- Registrar la clave SSH pública del agente en `~/.ssh/authorized_keys` del nuevo usuario.
- NO continuar si algún paso falla — reportar error y detenerse.

---

### Módulo 2 — Watchdog (se instala en cada VPS gestionada)

**Archivo:** `watchdog_installer.py` (corre desde el agente, instala en la VPS remota)

**Qué monitorea el watchdog en la VPS remota:**

```python
# Directorios críticos a vigilar
WATCH_PATHS = [
    "/tmp",           # descargas y ejecución temporal de malware
    "/var/tmp",
    "/usr/bin",       # modificación de binarios del sistema
    "/usr/sbin",
    "/etc",           # cambios de configuración
    "/root",          # actividad en home de root
    "/home",          # actividad en homes de usuarios
]

# Eventos a detectar
EVENTS = [
    "archivo creado",
    "archivo modificado",
    "archivo descargado (wget/curl en /tmp)",
    "login SSH exitoso",
    "login SSH fallido (>N intentos)",
    "proceso nuevo con nombre sospechoso",
    "conexión saliente a IP desconocida",
]
```

**Formato del mensaje a Telegram:**

```
🚨 [ALERTA] VPS: 192.168.1.10
Evento: Archivo creado
Path: /tmp/update.sh
Hash: sha256:abc123...
Tamaño: 4.2KB
Usuario: www-data
Proceso padre: curl
Timestamp: 2025-01-15 03:42:11 UTC
```

**Instalación como servicio:**

```ini
# /etc/systemd/system/watchdog-vps.service
[Unit]
Description=VPS Security Watchdog
After=network.target
Restart=always
RestartSec=10
```

El restart automático es crítico — si el watchdog se cae, nadie lo sabe. El loop scheduled también verifica que el servicio esté activo en cada VPS.

---

### Módulo 3 — VPS Agente (centro de control 24/7)

#### 3a. Telegram Listener — Modo Reactivo

**Archivo:** `telegram_listener.py`

Corre como proceso persistente. Al recibir un evento:

```
Evento recibido
  ├── Severidad ALTA (nuevo binario en /usr/bin, login root, etc.)
  │     └── Disparar claude --loop INMEDIATAMENTE
  │           └── Claude analiza, puede conectarse a la VPS afectada
  └── Severidad BAJA/INFO (login normal, archivo en /tmp)
        └── Encolar en pending_events.json para el próximo loop scheduled
```

#### 3b. Loop Scheduled — Modo Programado

**Cron:** cada 8 o 12 horas

```bash
# /etc/cron.d/claude-agent
0 */8 * * * claude-user cd /home/claude-agent/skill && claude --loop "ejecutar revisión programada según SKILL.md"
```

**Qué hace el loop:**
1. Revisar eventos pendientes en Telegram
2. Verificar que el watchdog.service está activo en cada VPS del inventario
3. Chequear recursos básicos (CPU, disco, memoria) en cada VPS
4. Verificar que no hay usuarios nuevos en `/etc/passwd`
5. Verificar puertos abiertos vs los registrados en el inventario
6. Reportar resumen (puede mandarlo a Telegram también)

#### 3c. Análisis de Archivos Sospechosos

Cuando Claude recibe un evento de archivo nuevo/modificado:

```
1. Obtener hash SHA256 del archivo (ya viene en el evento)
2. Consultar VirusTotal API con el hash
3. Si no está en VT → descargar el archivo a entorno aislado y analizar:
   - Tipo real de archivo (file command)
   - Strings embebidos (strings command)
   - Permisos y owner
   - Contexto: ¿quién lo creó? ¿desde qué proceso?
4. Claude evalúa y decide:
   - Benigno → registrar y continuar
   - Sospechoso → alertar al usuario con análisis
   - Malicioso confirmado → aislar VPS (bloquear tráfico saliente con UFW) y alertar
```

---

### Módulo 4 — Inventario

**Tecnología:** SQLite + SQLModel (compatible con async FastAPI si en el futuro se agrega backend)

**Esquema básico:**

```python
class VPS(SQLModel, table=True):
    id: int
    ip: str
    hostname: Optional[str]
    ssh_port: int = 22
    ssh_user: str
    estado_hardening: str  # "pending" | "hardened" | "error"
    watchdog_activo: bool
    fecha_alta: datetime
    notas: Optional[str]

class Evento(SQLModel, table=True):
    id: int
    vps_id: int
    timestamp: datetime
    tipo: str
    severidad: str  # "info" | "warning" | "critical"
    detalle: str
    resuelto: bool
```

---

### Módulo 5 — Seguridad del Agente mismo

La VPS Agente es el punto más crítico del sistema. Requiere hardening reforzado:

- Mismo proceso de hardening que cualquier otra VPS (Módulo 1)
- Adicionalmente:
  - La clave SSH del agente guardada con permisos `600`, idealmente en directorio cifrado
  - Rotación de clave SSH del agente documentada (proceso manual, cada 6-12 meses)
  - Acceso a la VPS Agente solo desde IPs conocidas (UFW rule)
  - El token del Telegram Bot guardado en variable de entorno, nunca en código
  - Backup cifrado del `inventory.db` y las claves

---

## Stack Tecnológico

| Componente | Tecnología |
|---|---|
| Motor de inteligencia | Claude Code CLI |
| SSH remoto | `paramiko` o `asyncssh` |
| Persistencia | SQLite + SQLModel |
| Notificaciones | Telegram Bot API (`python-telegram-bot`) |
| Monitoreo filesystem | `watchdog` (Python) + `inotifywait` |
| Análisis malware | VirusTotal API + análisis local |
| Scheduler | cron / systemd timer |
| 2FA | `libpam-google-authenticator` |
| Firewall | UFW |
| Fail2ban | fail2ban |
| Logs de sistema | auditd |

---

## Fases de Desarrollo

### Fase 1 — Fundación (empezar aquí)
- [ ] Configurar VPS Agente manualmente (hardening básico a mano)
- [ ] Instalar Claude Code en VPS Agente
- [ ] Crear estructura de directorios del skill
- [ ] Escribir SKILL.md inicial
- [ ] Implementar `inventory.py` con SQLModel (CRUD básico)
- [ ] Probar conexión SSH con `paramiko` a una VPS de prueba

### Fase 2 — Hardening Automatizado
- [ ] Implementar `hardening_interactive.py` paso a paso
- [ ] Probar cada paso de forma aislada
- [ ] Integrar guía de 2FA con interacción del usuario
- [ ] Probar flujo completo con una VPS nueva real

### Fase 3 — Watchdog
- [ ] Escribir `watchdog.py` (monitoreo de filesystem y logins)
- [ ] Probar localmente en la VPS Agente
- [ ] Implementar `watchdog_installer.py` (instala remotamente)
- [ ] Configurar Telegram Bot y probar envío de eventos
- [ ] Instalar como systemd service

### Fase 4 — Centro de Control
- [ ] Implementar `telegram_listener.py` (modo reactivo)
- [ ] Configurar cron para loop scheduled
- [ ] Escribir el prompt del loop en SKILL.md (instrucciones de revisión programada)
- [ ] Integrar VirusTotal API para análisis de hashes
- [ ] Probar flujo completo: evento watchdog → Telegram → análisis Claude

### Fase 5 — Pulido y Documentación
- [ ] Documentar proceso de rotación de claves SSH
- [ ] Documentar proceso de backup del inventario
- [ ] Añadir CrowdSec como complemento a fail2ban (opcional)
- [ ] Preparar proceso de instalación de WireGuard hub (futuro Módulo 6)

---

## Estructura de Archivos

```
/home/claude-agent/
├── skill/
│   ├── SKILL.md                    ← instrucciones para Claude Code
│   ├── hardening_interactive.py
│   ├── watchdog_installer.py
│   ├── inventory.py                ← SQLModel models + CRUD
│   └── inventory.db
├── watchdog/
│   └── watchdog.py                 ← script que se copia a cada VPS
├── telegram_listener.py
├── pending_events.json
├── .env                            ← TELEGRAM_TOKEN, VIRUSTOTAL_API_KEY
└── logs/
    └── agent.log
```

---

## Consideraciones de Seguridad Transversales

1. **Nunca hardcodear credenciales** — todo en `.env` con `python-dotenv`
2. **El token de Telegram es crítico** — si se filtra, cualquiera puede mandar comandos al agente. Considerar validar que solo ciertos chat_ids pueden enviar eventos.
3. **Validar entradas al SKILL.md** — cuando Claude recibe una IP, verificar formato antes de conectar
4. **Logs de auditoría** — toda acción del agente se registra en `agent.log` con timestamp
5. **Principio de mínimo privilegio** — el usuario SSH que usa el agente tiene sudo solo para los comandos necesarios, no sudo completo
6. **Backup antes de cambios** — `hardening_interactive.py` hace backup de `/etc/ssh/sshd_config` antes de modificarlo

---

## Notas para Claude Code

Cuando se use este skill, Claude Code debe:

- Leer este documento completo antes de tomar cualquier acción
- Confirmar con el usuario antes de ejecutar pasos destructivos o irreversibles
- Reportar el resultado de cada paso (éxito/fallo) antes de continuar
- Si un paso falla, detenerse y explicar el error antes de continuar
- Nunca asumir que una VPS está lista para el siguiente paso sin verificar el anterior
