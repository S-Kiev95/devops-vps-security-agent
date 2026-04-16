"""
inventory.py — Base de datos del agente DevOps
SQLite + SQLModel: modelos y operaciones CRUD

Los eventos pendientes viven aquí (tabla Evento con resuelto=False).
No existe pending_events.json — la BD es la única fuente de verdad.

Uso:
    python inventory.py                    # inicializar BD
    python inventory.py listar             # listar todas las VPS
    python inventory.py agregar <ip>       # agregar VPS interactivamente
    python inventory.py eventos            # mostrar eventos pendientes
"""

import os
import sys
from datetime import datetime
from typing import Optional

from dotenv import load_dotenv
from sqlmodel import Field, Session, SQLModel, create_engine, select

load_dotenv()

DB_PATH = os.getenv("INVENTORY_DB_PATH", "inventory.db")
engine = create_engine(f"sqlite:///{DB_PATH}", echo=False)


# ---------------------------------------------------------------------------
# Modelos
# ---------------------------------------------------------------------------

class VPS(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    ip: str
    hostname: Optional[str] = None
    ssh_port: int = 22
    ssh_user: str
    estado_hardening: str = "pending"  # "pending" | "hardened" | "error"
    watchdog_activo: bool = False
    backup_enabled: bool = False
    backup_db_type: Optional[str] = None   # "mysql" | "postgresql" | None
    backup_db_name: Optional[str] = None   # nombre(s) de BD a respaldar
    backup_ultimo: Optional[datetime] = None
    ssl_dominio: Optional[str] = None      # dominio para monitorear expiración SSL
    fecha_alta: datetime = Field(default_factory=datetime.utcnow)
    notas: Optional[str] = None


class Evento(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    vps_id: int = Field(foreign_key="vps.id")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    tipo: str
    severidad: str = "info"   # "info" | "warning" | "critical"
    detalle: str
    resuelto: bool = False


# ---------------------------------------------------------------------------
# Inicialización
# ---------------------------------------------------------------------------

def init_db():
    SQLModel.metadata.create_all(engine)
    print(f"[OK] Base de datos inicializada en {DB_PATH}")


# ---------------------------------------------------------------------------
# CRUD — VPS
# ---------------------------------------------------------------------------

def agregar_vps(ip: str, ssh_user: str, ssh_port: int = 22,
                hostname: Optional[str] = None) -> VPS:
    with Session(engine) as session:
        vps = VPS(ip=ip, ssh_user=ssh_user, ssh_port=ssh_port, hostname=hostname)
        session.add(vps)
        session.commit()
        session.refresh(vps)
        print(f"[OK] VPS {ip} agregada con ID {vps.id}")
        return vps


def listar_vps() -> list[VPS]:
    with Session(engine) as session:
        return session.exec(select(VPS)).all()


def obtener_vps(vps_id: int) -> Optional[VPS]:
    with Session(engine) as session:
        return session.get(VPS, vps_id)


def obtener_vps_por_ip(ip: str) -> Optional[VPS]:
    with Session(engine) as session:
        return session.exec(select(VPS).where(VPS.ip == ip)).first()


def actualizar_estado(vps_id: int, estado: str):
    with Session(engine) as session:
        vps = session.get(VPS, vps_id)
        if not vps:
            raise ValueError(f"VPS {vps_id} no encontrada")
        vps.estado_hardening = estado
        session.add(vps)
        session.commit()
        print(f"[OK] VPS {vps_id} → estado '{estado}'")


def actualizar_watchdog(vps_id: int, activo: bool):
    with Session(engine) as session:
        vps = session.get(VPS, vps_id)
        if not vps:
            raise ValueError(f"VPS {vps_id} no encontrada")
        vps.watchdog_activo = activo
        session.add(vps)
        session.commit()


def actualizar_backup_ultimo(vps_id: int):
    with Session(engine) as session:
        vps = session.get(VPS, vps_id)
        if not vps:
            raise ValueError(f"VPS {vps_id} no encontrada")
        vps.backup_ultimo = datetime.utcnow()
        session.add(vps)
        session.commit()


# ---------------------------------------------------------------------------
# CRUD — Eventos
# ---------------------------------------------------------------------------

def registrar_evento(vps_id: int, tipo: str, severidad: str,
                     detalle: str) -> Evento:
    with Session(engine) as session:
        evento = Evento(vps_id=vps_id, tipo=tipo,
                        severidad=severidad, detalle=detalle)
        session.add(evento)
        session.commit()
        session.refresh(evento)
        return evento


def eventos_pendientes() -> list[Evento]:
    with Session(engine) as session:
        return session.exec(
            select(Evento).where(Evento.resuelto == False)
            .order_by(Evento.timestamp)
        ).all()


def resolver_evento(evento_id: int):
    with Session(engine) as session:
        evento = session.get(Evento, evento_id)
        if not evento:
            raise ValueError(f"Evento {evento_id} no encontrado")
        evento.resuelto = True
        session.add(evento)
        session.commit()


def eventos_por_vps(vps_id: int, solo_pendientes: bool = False) -> list[Evento]:
    with Session(engine) as session:
        q = select(Evento).where(Evento.vps_id == vps_id)
        if solo_pendientes:
            q = q.where(Evento.resuelto == False)
        return session.exec(q.order_by(Evento.timestamp.desc())).all()


# ---------------------------------------------------------------------------
# CLI básico
# ---------------------------------------------------------------------------

def _imprimir_tabla_vps(vpss: list[VPS]):
    if not vpss:
        print("No hay VPS registradas.")
        return
    print(f"\n{'ID':<4} {'IP':<18} {'Hostname':<20} {'Puerto':<7} {'Usuario':<12} "
          f"{'Hardening':<10} {'Watchdog':<9} {'Backup':<7}")
    print("-" * 95)
    for v in vpss:
        print(f"{v.id:<4} {v.ip:<18} {(v.hostname or '-'):<20} {v.ssh_port:<7} "
              f"{v.ssh_user:<12} {v.estado_hardening:<10} "
              f"{'Si' if v.watchdog_activo else 'No':<9} "
              f"{'Si' if v.backup_enabled else 'No':<7}")


if __name__ == "__main__":
    init_db()

    if len(sys.argv) < 2:
        print("\nUso: python inventory.py [listar|agregar|eventos]")
        sys.exit(0)

    cmd = sys.argv[1]

    if cmd == "listar":
        _imprimir_tabla_vps(listar_vps())

    elif cmd == "agregar":
        ip = input("IP del servidor: ").strip()
        usuario = input("Usuario SSH (ej: deploy): ").strip() or "deploy"
        puerto = int(input("Puerto SSH [22]: ").strip() or "22")
        hostname = input("Hostname (opcional): ").strip() or None
        agregar_vps(ip, usuario, puerto, hostname)

    elif cmd == "eventos":
        pendientes = eventos_pendientes()
        if not pendientes:
            print("No hay eventos pendientes.")
        else:
            print(f"\n{len(pendientes)} evento(s) pendiente(s):\n")
            for e in pendientes:
                print(f"  [{e.severidad.upper()}] VPS {e.vps_id} — {e.tipo}")
                print(f"  {e.detalle}")
                print(f"  {e.timestamp.strftime('%Y-%m-%d %H:%M UTC')}\n")
