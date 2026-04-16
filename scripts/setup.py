"""
setup.py — Asistente de configuración inicial del Agente DevOps

El usuario NO necesita correr esto manualmente. Claude lo detecta y lo lanza
automáticamente cuando la BD no está configurada.

Flujo:
  1. Pide clave maestra
  2. Pide token del Bot de Telegram
  3. Arranca el bot temporalmente y captura el chat_id del primer mensaje
     (el usuario no necesita saber su chat_id — solo envía un mensaje al bot)
  4. Permite agregar más usuarios autorizados
  5. Explica VirusTotal y pide la API key (opcional)
  6. Genera clave SSH del agente si no existe
  7. Verifica todo y guarda en BD cifrada
"""

import asyncio
import getpass
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))


def header(title: str):
    print(f"\n{'═'*60}")
    print(f"  {title}")
    print(f"{'═'*60}")


def ok(msg: str):    print(f"  ✓ {msg}")
def info(msg: str):  print(f"  → {msg}")
def warn(msg: str):  print(f"  ⚠  {msg}")
def err(msg: str):   print(f"  ✗ {msg}")


# ---------------------------------------------------------------------------
# Verificar token de Telegram
# ---------------------------------------------------------------------------

def verify_token(token: str) -> str | None:
    """Devuelve el @username del bot si el token es válido, None si no."""
    import requests
    try:
        resp = requests.get(
            f"https://api.telegram.org/bot{token}/getMe", timeout=10
        )
        if resp.ok:
            return resp.json()["result"]["username"]
    except Exception:
        pass
    return None


# ---------------------------------------------------------------------------
# Captura automática del chat_id vía bot temporal
# ---------------------------------------------------------------------------

async def _wait_for_first_message(token: str, timeout_seconds: int = 120) -> dict | None:
    """
    Arranca un bot temporal y espera hasta recibir un mensaje.
    Devuelve {"chat_id": int, "username": str, "nombre": str} o None si timeout.
    """
    from telegram import Update
    from telegram.ext import Application, MessageHandler, filters, ContextTypes

    result = {}
    event = asyncio.Event()

    async def capture(update: Update, context: ContextTypes.DEFAULT_TYPE):
        user = update.effective_user
        chat = update.effective_chat
        result["chat_id"] = chat.id
        result["username"] = user.username or ""
        result["nombre"] = user.full_name or ""
        await update.message.reply_text(
            f"✅ ¡Hola {user.first_name}!\n"
            f"Tu Chat ID ({chat.id}) fue registrado.\n"
            f"Configuración en progreso..."
        )
        event.set()

    app = Application.builder().token(token).build()
    app.add_handler(MessageHandler(filters.ALL, capture))

    async with app:
        await app.start()
        await app.updater.start_polling(drop_pending_updates=True)

        try:
            await asyncio.wait_for(event.wait(), timeout=timeout_seconds)
        except asyncio.TimeoutError:
            pass
        finally:
            await app.updater.stop()
            await app.stop()

    return result if result else None


def capture_chat_id(token: str, bot_username: str) -> dict | None:
    print()
    info(f"Abrí Telegram y enviá CUALQUIER mensaje a @{bot_username}")
    info("Esperando mensaje (2 minutos máximo)...")
    print()
    result = asyncio.run(_wait_for_first_message(token))
    return result


# ---------------------------------------------------------------------------
# Captura de usuarios adicionales
# ---------------------------------------------------------------------------

async def _wait_for_messages(token: str, count: int, timeout: int = 120) -> list[dict]:
    """Espera hasta `count` mensajes de usuarios distintos."""
    from telegram import Update
    from telegram.ext import Application, MessageHandler, filters, ContextTypes

    results = []
    seen_chats: set[int] = set()
    done = asyncio.Event()

    async def capture(update: Update, context: ContextTypes.DEFAULT_TYPE):
        user = update.effective_user
        chat = update.effective_chat
        if chat.id in seen_chats:
            await update.message.reply_text("Ya te registré, gracias.")
            return
        seen_chats.add(chat.id)
        results.append({
            "chat_id": chat.id,
            "username": user.username or "",
            "nombre": user.full_name or "",
        })
        await update.message.reply_text(
            f"✅ {user.first_name}, tu solicitud fue recibida. "
            f"El administrador la está revisando..."
        )
        if len(results) >= count:
            done.set()

    app = Application.builder().token(token).build()
    app.add_handler(MessageHandler(filters.ALL, capture))

    async with app:
        await app.start()
        await app.updater.start_polling(drop_pending_updates=True)
        try:
            await asyncio.wait_for(done.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            pass
        finally:
            await app.updater.stop()
            await app.stop()

    return results


def capturar_usuarios_adicionales(token: str, bot_username: str) -> list[dict]:
    print()
    cuantos = input("  ¿Cuántos usuarios adicionales querés agregar? [0]: ").strip()
    if not cuantos or cuantos == "0":
        return []

    try:
        n = int(cuantos)
    except ValueError:
        return []

    info(f"Pediles a {n} persona(s) que envíen CUALQUIER mensaje a @{bot_username}")
    info(f"Esperando {n} mensaje(s) (2 minutos)...")
    print()

    nuevos = asyncio.run(_wait_for_messages(token, n))

    for u in nuevos:
        nombre = u["nombre"]
        uname = f"@{u['username']}" if u["username"] else "sin username"
        ok(f"Capturado: {nombre} ({uname}) — Chat ID: {u['chat_id']}")

    return nuevos


# ---------------------------------------------------------------------------
# VirusTotal
# ---------------------------------------------------------------------------

def setup_virustotal() -> str:
    header("VirusTotal (análisis de malware)")
    print("""
  VirusTotal es un servicio GRATUITO de Google que analiza archivos
  con más de 70 antivirus a la vez.

  Cuando el watchdog detecta un archivo sospechoso en tu VPS, el
  agente envía su huella digital (hash SHA256) a VirusTotal para
  saber si algún antivirus ya lo conoce como malware.

  → No es obligatorio. Sin API key, el agente hace análisis local
    (file, strings, stat) pero no consulta la base de datos global.

  Para obtener una API key gratuita (500 consultas/día):
    1. Ir a https://www.virustotal.com
    2. Crear cuenta gratuita
    3. My Account → API Key
""")

    resp = input("  ¿Querés configurar VirusTotal ahora? [s/N]: ").strip().lower()
    if resp not in ("s", "si", "sí", "y", "yes"):
        info("VirusTotal omitido. Podés configurarlo después re-ejecutando setup.py")
        return ""

    api_key = getpass.getpass("  API Key de VirusTotal: ").strip()
    if not api_key:
        return ""

    # Verificar
    import requests
    try:
        resp = requests.get(
            "https://www.virustotal.com/api/v3/users/me",
            headers={"x-apikey": api_key},
            timeout=10,
        )
        if resp.ok:
            quota = (resp.json()
                     .get("data", {})
                     .get("attributes", {})
                     .get("quotas", {})
                     .get("api_requests_daily", {})
                     .get("allowed", "?"))
            ok(f"API key válida — cuota diaria: {quota} consultas")
            return api_key
        else:
            warn("API key inválida. Podés configurarla después.")
            return ""
    except Exception as e:
        warn(f"No se pudo verificar ({e}). Guardando igual.")
        return api_key


# ---------------------------------------------------------------------------
# Clave SSH
# ---------------------------------------------------------------------------

def setup_ssh_key(key_path: str) -> str:
    key = Path(key_path)
    if key.exists():
        ok(f"Clave SSH encontrada: {key_path}")
        return key_path

    warn(f"No se encontró clave SSH en {key_path}")
    resp = input("  ¿Generar una nueva clave ed25519 para el agente? [S/n]: ").strip().lower()
    if resp in ("", "s", "si", "sí", "y", "yes"):
        key.parent.mkdir(parents=True, exist_ok=True)
        os.system(f'ssh-keygen -t ed25519 -f "{key_path}" -N "" -C "devops-agent"')
        os.chmod(key_path, 0o600)
        ok(f"Clave generada: {key_path}")
        pub_content = Path(key_path + ".pub").read_text().strip()
        print(f"\n  Clave pública (copiala a las VPS que vayas a gestionar):\n")
        print(f"  {pub_content}\n")
    return key_path


# ---------------------------------------------------------------------------
# Setup principal
# ---------------------------------------------------------------------------

def run_setup():
    header("Configuración inicial — Agente DevOps VPS")
    print("""
  Este asistente configura el agente en unos pocos pasos.
  Los secretos quedan cifrados en la base de datos — ningún
  token o contraseña se guarda en texto plano en disco.
""")

    # ── Clave maestra ─────────────────────────────────────────────────────
    header("Paso 1 — Clave maestra")
    info("Elegí una contraseña para cifrar tus credenciales.")
    info("La necesitarás cada vez que el agente inicie.")
    warn("Si la olvidás, deberás re-ejecutar este setup.")
    print()

    while True:
        master = getpass.getpass("  Clave maestra (mín. 8 caracteres): ").strip()
        if len(master) < 8:
            err("Muy corta. Mínimo 8 caracteres.")
            continue
        confirm = getpass.getpass("  Confirmar: ").strip()
        if master != confirm:
            err("Las claves no coinciden.")
            continue
        break

    from config_store import ConfigStore
    store = ConfigStore(master_key=master)
    store.init()
    ok("Base de datos inicializada con cifrado AES-128")

    # ── Token de Telegram ─────────────────────────────────────────────────
    header("Paso 2 — Bot de Telegram")
    info("Creá un bot en Telegram hablando con @BotFather:")
    info("  1. Abrí Telegram → buscá @BotFather")
    info("  2. Enviá /newbot")
    info("  3. Seguí las instrucciones y copiá el token que te da")
    print()

    bot_username = None
    while True:
        token = getpass.getpass("  Token del bot: ").strip()
        if not token:
            continue
        bot_username = verify_token(token)
        if bot_username:
            ok(f"Bot válido: @{bot_username}")
            break
        else:
            err("Token inválido o sin conexión. Intentá de nuevo.")

    store.set_secret("TELEGRAM_TOKEN", token)

    # ── Chat ID automático ────────────────────────────────────────────────
    header("Paso 3 — Tu cuenta de Telegram")
    info(f"Abrí Telegram y enviá CUALQUIER mensaje a @{bot_username}")
    info("El bot capturará tu Chat ID automáticamente.")
    print()

    admin = capture_chat_id(token, bot_username)
    if not admin:
        err("No recibí ningún mensaje en 2 minutos.")
        err("Verificá que el bot esté activo y volvé a correr setup.py")
        sys.exit(1)

    ok(f"Administrador registrado: {admin['nombre']} "
       f"({'@' + admin['username'] if admin['username'] else 'sin @username'})")
    ok(f"Chat ID: {admin['chat_id']}")

    store.set("TELEGRAM_CHAT_ID", str(admin["chat_id"]))
    allowed_ids = [str(admin["chat_id"])]

    # ── Usuarios adicionales ──────────────────────────────────────────────
    header("Paso 4 — Usuarios adicionales (opcional)")
    info("Podés autorizar más personas ahora, o hacerlo después con /autorizar en el bot.")

    extras = capturar_usuarios_adicionales(token, bot_username)
    for u in extras:
        allowed_ids.append(str(u["chat_id"]))

    store.set("ALLOWED_CHAT_IDS", ",".join(allowed_ids))
    ok(f"Usuarios autorizados: {len(allowed_ids)}")

    # ── VirusTotal ────────────────────────────────────────────────────────
    vt_key = setup_virustotal()
    if vt_key:
        store.set_secret("VIRUSTOTAL_API_KEY", vt_key)

    # ── Clave SSH ─────────────────────────────────────────────────────────
    header("Paso 5 — Clave SSH del agente")
    default_key = str(Path.home() / ".ssh" / "agent_key")
    custom = input(f"  Ruta de la clave SSH [{default_key}]: ").strip()
    key_path = custom or default_key
    key_path = setup_ssh_key(key_path)

    store.set("AGENT_SSH_KEY_PATH", key_path)
    store.set("AGENT_SSH_PUB_KEY_PATH", key_path + ".pub")

    # ── .env mínimo ───────────────────────────────────────────────────────
    env_path = Path(__file__).parent.parent / ".env"
    env_content = (
        f"# Generado por setup.py — NO contiene secretos\n"
        f"# Los secretos están cifrados en inventory.db\n"
        f"INVENTORY_DB_PATH={store.db_path}\n"
        f"AGENT_SSH_KEY_PATH={key_path}\n"
        f"AGENT_SSH_PUB_KEY_PATH={key_path}.pub\n"
    )
    env_path.write_text(env_content, encoding="utf-8")
    try:
        os.chmod(env_path, 0o600)
    except Exception:
        pass

    # ── Inicializar tablas de inventario ──────────────────────────────────
    from inventory import init_db
    init_db()

    # ── Resultado ─────────────────────────────────────────────────────────
    header("¡Configuración completada!")
    ok(f"Bot de Telegram:      @{bot_username}")
    ok(f"Administrador:        {admin['nombre']} (ID: {admin['chat_id']})")
    ok(f"Usuarios autorizados: {len(allowed_ids)}")
    ok(f"VirusTotal:           {'configurado' if vt_key else 'omitido (análisis local)'}")
    ok(f"Clave SSH agente:     {key_path}")
    ok(f"Base de datos:        {store.db_path}")
    print()
    info("Para iniciar el agente:")
    info("  python scripts/telegram_listener.py")
    print()
    info("Para hardenizar tu primera VPS:")
    info("  python scripts/hardening_interactive.py <IP> --password <PASS>")
    print()


# ---------------------------------------------------------------------------
# Verificar si el setup es necesario (usado por Claude)
# ---------------------------------------------------------------------------

def necesita_setup() -> bool:
    """Retorna True si el agente no está configurado todavía."""
    try:
        from config_store import ConfigStore
        store = ConfigStore()  # sin master_key, solo consulta no-cifrados
        store.init()
        # Si no hay token guardado (ni cifrado ni plano), hay que hacer setup
        with store._conn() as conn:
            row = conn.execute(
                "SELECT 1 FROM config WHERE key = 'TELEGRAM_TOKEN' LIMIT 1"
            ).fetchone()
        return row is None
    except Exception:
        return True


if __name__ == "__main__":
    # Si ya hay configuración, confirmar antes de sobreescribir
    if not necesita_setup():
        resp = input("\n⚠️  El agente ya está configurado. ¿Re-configurar? [s/N]: ").strip().lower()
        if resp not in ("s", "si", "sí", "y", "yes"):
            print("Cancelado.")
            sys.exit(0)

    run_setup()
