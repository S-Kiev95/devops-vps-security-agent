"""
telegram_listener.py — Centro de control: escucha alertas del watchdog vía Telegram
Corre 24/7 en la VPS Agente como proceso persistente o servicio systemd.

Los eventos se guardan directamente en inventory.db (tabla Evento).
No existe pending_events.json — la BD es la única fuente de verdad.

Uso:
    python telegram_listener.py [--master-key CLAVE]

Si --master-key no se pasa, se pedirá por stdin al iniciar.
"""

import argparse
import logging
import os
import re
import signal
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from dotenv import load_dotenv
from telegram import Update
from telegram.ext import Application, CommandHandler, MessageHandler, filters, ContextTypes

load_dotenv()

logging.basicConfig(
    filename="logs/telegram_listener.log",
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("telegram_listener")

_app = None


# ---------------------------------------------------------------------------
# Credenciales desde BD cifrada (con fallback a .env)
# ---------------------------------------------------------------------------

def init_credentials(master_key: str):
    from config_store import ConfigStore
    store = ConfigStore(master_key=master_key)
    store.init()
    if not store.verify_master_key():
        print("[ERROR] Clave maestra incorrecta")
        sys.exit(1)
    ConfigStore.set_instance(store)
    return store


def get_cred(key: str) -> str:
    from config_store import get_credential
    return get_credential(key)


# ---------------------------------------------------------------------------
# Parser de mensajes del watchdog
# ---------------------------------------------------------------------------

def parse_watchdog_message(text: str) -> dict | None:
    """
    Extrae campos del formato estándar del watchdog:
      🚨 [ALERTA] VPS: 1.2.3.4
      Evento: Archivo creado
      Path: /tmp/update.sh
      ...
    Retorna dict con los campos, o None si no parece un mensaje del watchdog.
    """
    event = {}

    ip_match = re.search(r"VPS:\s*([0-9a-fA-F.:]+)", text)
    tipo_match = re.search(r"Evento:\s*(.+)", text)

    if not ip_match or not tipo_match:
        return None  # No es un mensaje del watchdog

    event["vps_ip"] = ip_match.group(1)
    event["tipo"] = tipo_match.group(1).strip()

    path_match = re.search(r"Path:\s*(.+)", text)
    if path_match:
        event["path"] = path_match.group(1).strip()

    sha_match = re.search(r"SHA256:\s*([a-fA-F0-9:]+)", text)
    if sha_match:
        event["sha256"] = sha_match.group(1).replace("sha256:", "").strip()

    ts_match = re.search(r"Timestamp:\s*(.+)", text)
    if ts_match:
        event["timestamp_watchdog"] = ts_match.group(1).strip()

    # Determinar severidad según el contenido
    palabras_criticas = [
        "/usr/bin", "/usr/sbin", "/etc/passwd", "/etc/shadow",
        "binario", "múltiples intentos", "proceso sospechoso",
        "conexión saliente", "root",
    ]
    event["severidad"] = (
        "critical" if any(p in text.lower() for p in palabras_criticas)
        else "warning"
    )

    event["detalle"] = text[:500]  # guardar el texto original completo (truncado)
    return event


def guardar_evento_en_bd(evento: dict):
    """Persiste el evento en inventory.db (tabla Evento)."""
    try:
        from inventory import obtener_vps_por_ip, agregar_vps, registrar_evento

        # Obtener o crear la VPS en el inventario
        vps = obtener_vps_por_ip(evento["vps_ip"])
        if not vps:
            # VPS desconocida — registrarla como pendiente de hardening
            vps = agregar_vps(
                ip=evento["vps_ip"],
                ssh_user="unknown",
                hostname=f"auto-{evento['vps_ip']}",
            )
            log.warning(f"VPS {evento['vps_ip']} no estaba en el inventario — agregada automáticamente")

        registrar_evento(
            vps_id=vps.id,
            tipo=evento["tipo"],
            severidad=evento["severidad"],
            detalle=evento["detalle"],
        )
        log.info(f"Evento guardado en BD: VPS {evento['vps_ip']} — {evento['tipo']} [{evento['severidad']}]")
    except Exception as e:
        log.error(f"Error guardando evento en BD: {e}")


# ---------------------------------------------------------------------------
# Handlers de Telegram
# ---------------------------------------------------------------------------

async def handle_message(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not update.message or not update.message.text:
        return

    chat_id = update.effective_chat.id
    text = update.message.text

    # Validar chat autorizado
    allowed_raw = get_cred("ALLOWED_CHAT_IDS")
    allowed = set(int(x.strip()) for x in allowed_raw.split(",") if x.strip())
    if allowed and chat_id not in allowed:
        log.warning(f"Mensaje rechazado de chat_id no autorizado: {chat_id}")
        await update.message.reply_text("⛔ Chat no autorizado.")
        return

    evento = parse_watchdog_message(text)
    if not evento:
        # Mensaje genérico del operador — loguear pero no hacer nada especial
        log.info(f"Mensaje de chat {chat_id}: {text[:80]}")
        await update.message.reply_text(
            "Mensaje recibido. Para ver eventos pendientes: /pendientes"
        )
        return

    guardar_evento_en_bd(evento)

    icon = "🔴" if evento["severidad"] == "critical" else "🟡"
    await update.message.reply_text(
        f"{icon} Alerta registrada en base de datos.\n"
        f"VPS: {evento['vps_ip']}\n"
        f"Tipo: {evento['tipo']}\n"
        f"Severidad: {evento['severidad'].upper()}\n"
        f"Claude la analizará en el próximo ciclo."
    )


async def handle_start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    from inventory import eventos_pendientes
    chat_id = update.effective_chat.id
    pendientes = eventos_pendientes()
    await update.message.reply_text(
        f"👋 Agente DevOps activo.\n"
        f"Tu Chat ID: {chat_id}\n"
        f"Eventos pendientes en BD: {len(pendientes)}\n\n"
        f"Comandos disponibles:\n"
        f"/pendientes — ver eventos sin resolver\n"
        f"/vps — listar servidores\n"
        f"/autorizar — solicitar acceso (para nuevos usuarios)"
    )


# ---------------------------------------------------------------------------
# Solicitudes de autorización de nuevos usuarios
# ---------------------------------------------------------------------------

# Solicitudes pendientes de aprobación: {chat_id: {"nombre": ..., "username": ...}}
_pending_auth: dict[int, dict] = {}


async def handle_autorizar(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """
    Cualquier usuario puede enviar /autorizar al bot.
    Se notifica al administrador con botones Aprobar / Rechazar.
    """
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup

    user = update.effective_user
    chat_id = update.effective_chat.id

    # Verificar si ya está autorizado
    allowed_raw = get_cred("ALLOWED_CHAT_IDS")
    allowed = set(int(x.strip()) for x in allowed_raw.split(",") if x.strip())
    if chat_id in allowed:
        await update.message.reply_text("✅ Ya tenés acceso al agente.")
        return

    # Guardar solicitud pendiente
    _pending_auth[chat_id] = {
        "nombre": user.full_name or "",
        "username": user.username or "",
    }

    await update.message.reply_text(
        "📨 Solicitud enviada al administrador. Te avisamos cuando sea aprobada."
    )

    # Notificar al administrador con botones
    admin_id = int(get_cred("TELEGRAM_CHAT_ID") or 0)
    if not admin_id:
        return

    uname = f"@{user.username}" if user.username else "sin @username"
    keyboard = InlineKeyboardMarkup([
        [
            InlineKeyboardButton("✅ Aprobar", callback_data=f"auth_ok:{chat_id}"),
            InlineKeyboardButton("❌ Rechazar", callback_data=f"auth_no:{chat_id}"),
        ]
    ])
    await context.bot.send_message(
        chat_id=admin_id,
        text=(
            f"🔔 Solicitud de acceso\n\n"
            f"Nombre: {user.full_name}\n"
            f"Usuario: {uname}\n"
            f"Chat ID: {chat_id}"
        ),
        reply_markup=keyboard,
    )
    log.info(f"Solicitud de autorización de {user.full_name} ({chat_id})")


async def handle_auth_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Procesa la respuesta del administrador (botones Aprobar/Rechazar)."""
    query = update.callback_query
    await query.answer()

    admin_id = update.effective_user.id
    expected_admin = int(get_cred("TELEGRAM_CHAT_ID") or 0)
    if admin_id != expected_admin:
        await query.edit_message_text("⛔ Solo el administrador puede aprobar accesos.")
        return

    action, target_id_str = query.data.split(":", 1)
    target_id = int(target_id_str)
    user_info = _pending_auth.pop(target_id, {})
    nombre = user_info.get("nombre", str(target_id))

    if action == "auth_ok":
        # Agregar a ALLOWED_CHAT_IDS
        allowed_raw = get_cred("ALLOWED_CHAT_IDS")
        ids = [x.strip() for x in allowed_raw.split(",") if x.strip()]
        if str(target_id) not in ids:
            ids.append(str(target_id))
            from config_store import ConfigStore
            store = ConfigStore.get_instance()
            store.set("ALLOWED_CHAT_IDS", ",".join(ids))
            log.info(f"Usuario {nombre} ({target_id}) autorizado por admin {admin_id}")

        await query.edit_message_text(f"✅ {nombre} fue autorizado.")
        await context.bot.send_message(
            chat_id=target_id,
            text="✅ Tu acceso fue aprobado. Ya podés usar el agente.\n\n"
                 "Comandos: /pendientes /vps"
        )
    else:
        await query.edit_message_text(f"❌ Solicitud de {nombre} rechazada.")
        await context.bot.send_message(
            chat_id=target_id,
            text="❌ Tu solicitud de acceso fue rechazada."
        )
        log.info(f"Usuario {nombre} ({target_id}) rechazado por admin {admin_id}")


async def handle_pendientes(update: Update, context: ContextTypes.DEFAULT_TYPE):
    from inventory import eventos_pendientes
    chat_id = update.effective_chat.id

    allowed_raw = get_cred("ALLOWED_CHAT_IDS")
    allowed = set(int(x.strip()) for x in allowed_raw.split(",") if x.strip())
    if allowed and chat_id not in allowed:
        await update.message.reply_text("⛔ No autorizado.")
        return

    eventos = eventos_pendientes()
    if not eventos:
        await update.message.reply_text("✅ No hay eventos pendientes.")
        return

    lines = [f"📋 {len(eventos)} evento(s) pendiente(s):\n"]
    for e in eventos[:10]:  # máximo 10 en un mensaje
        icon = "🔴" if e.severidad == "critical" else "🟡"
        lines.append(
            f"{icon} [{e.severidad.upper()}] VPS {e.vps_id}\n"
            f"   {e.tipo}\n"
            f"   {e.timestamp.strftime('%Y-%m-%d %H:%M UTC')}\n"
        )
    if len(eventos) > 10:
        lines.append(f"... y {len(eventos) - 10} más.")

    await update.message.reply_text("\n".join(lines))


async def handle_vps(update: Update, context: ContextTypes.DEFAULT_TYPE):
    from inventory import listar_vps
    chat_id = update.effective_chat.id

    allowed_raw = get_cred("ALLOWED_CHAT_IDS")
    allowed = set(int(x.strip()) for x in allowed_raw.split(",") if x.strip())
    if allowed and chat_id not in allowed:
        await update.message.reply_text("⛔ No autorizado.")
        return

    vpss = listar_vps()
    if not vpss:
        await update.message.reply_text("No hay VPS registradas.")
        return

    lines = [f"🖥️ {len(vpss)} VPS registradas:\n"]
    for v in vpss:
        wdg = "✓" if v.watchdog_activo else "✗"
        lines.append(
            f"• {v.ip} ({v.hostname or 'sin nombre'})\n"
            f"  Estado: {v.estado_hardening} | Watchdog: {wdg}"
        )
    await update.message.reply_text("\n".join(lines))


# ---------------------------------------------------------------------------
# Graceful shutdown
# ---------------------------------------------------------------------------

def handle_signal(sig, frame):
    log.info("Señal de apagado recibida")
    if _app:
        _app.stop()
    sys.exit(0)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(master_key: str = ""):
    global _app

    Path("logs").mkdir(exist_ok=True)

    if not master_key:
        import getpass
        master_key = getpass.getpass("[AgenteDVPS] Clave maestra: ").strip()

    init_credentials(master_key)

    token = get_cred("TELEGRAM_TOKEN")
    if not token:
        print("[ERROR] TELEGRAM_TOKEN no encontrado. Ejecuta python scripts/setup.py primero.")
        sys.exit(1)

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    app = Application.builder().token(token).build()
    _app = app

    from telegram.ext import CallbackQueryHandler
    app.add_handler(CommandHandler("start", handle_start))
    app.add_handler(CommandHandler("autorizar", handle_autorizar))
    app.add_handler(CommandHandler("pendientes", handle_pendientes))
    app.add_handler(CommandHandler("vps", handle_vps))
    app.add_handler(CallbackQueryHandler(handle_auth_callback, pattern=r"^auth_"))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_message))

    from inventory import eventos_pendientes
    pendientes = len(eventos_pendientes())

    log.info("Telegram listener iniciado")
    print("[OK] Telegram listener escuchando...")
    print(f"      Eventos pendientes en BD: {pendientes}")
    print("      Comandos: /pendientes /vps")
    print("      Ctrl+C para detener\n")

    app.run_polling(drop_pending_updates=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Telegram listener del agente DevOps")
    parser.add_argument("--master-key", default="", help="Clave maestra (si no se pasa, se pide por stdin)")
    args = parser.parse_args()
    main(master_key=args.master_key)
