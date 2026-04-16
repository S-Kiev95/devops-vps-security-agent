"""
config_store.py — Almacenamiento cifrado de credenciales en SQLite
Usa Fernet (AES-128-CBC + HMAC-SHA256) de la librería `cryptography`.

La clave de cifrado se deriva de la contraseña maestra con PBKDF2 (100k iteraciones).
El salt se genera aleatoriamente y se guarda junto al valor cifrado.

Uso:
    store = ConfigStore(master_key="mi_contraseña")
    store.init()
    store.set_secret("TELEGRAM_TOKEN", "1234:ABC...")
    token = store.get_secret("TELEGRAM_TOKEN")
    store.set("BACKUP_DIR", "/backups")          # sin cifrar
    backup_dir = store.get("BACKUP_DIR")
"""

import base64
import os
import sqlite3
from pathlib import Path

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes


DB_DEFAULT = Path(__file__).parent.parent / "inventory.db"


class ConfigStore:
    """
    Tabla `config` en la misma BD SQLite del inventario.
    Columnas: key (TEXT PK), value (TEXT), encrypted (INTEGER 0/1), salt (BLOB)
    """

    def __init__(self, master_key: str = "",
                 db_path: str | Path | None = None):
        self.db_path = str(db_path or os.getenv("INVENTORY_DB_PATH", str(DB_DEFAULT)))
        self._master_key = master_key
        self._fernet: Fernet | None = None
        if master_key:
            self._fernet = self._make_fernet(master_key)

    # ------------------------------------------------------------------
    # Cifrado
    # ------------------------------------------------------------------

    @staticmethod
    def _derive_key(password: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100_000,
        )
        key_bytes = kdf.derive(password.encode("utf-8"))
        return base64.urlsafe_b64encode(key_bytes)

    def _make_fernet(self, password: str, salt: bytes | None = None) -> Fernet:
        if salt is None:
            salt = os.urandom(16)
        key = self._derive_key(password, salt)
        return Fernet(key)

    def _encrypt(self, value: str) -> tuple[bytes, bytes]:
        """Devuelve (ciphertext, salt)."""
        salt = os.urandom(16)
        fernet = self._make_fernet(self._master_key, salt)
        cipher = fernet.encrypt(value.encode("utf-8"))
        return cipher, salt

    def _decrypt(self, cipher: bytes, salt: bytes) -> str:
        fernet = self._make_fernet(self._master_key, salt)
        return fernet.decrypt(cipher).decode("utf-8")

    # ------------------------------------------------------------------
    # BD
    # ------------------------------------------------------------------

    def _conn(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def init(self):
        """Crea la tabla config si no existe."""
        with self._conn() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS config (
                    key       TEXT PRIMARY KEY,
                    value     TEXT,
                    encrypted INTEGER NOT NULL DEFAULT 0,
                    salt      BLOB
                )
            """)
            conn.commit()

    # ------------------------------------------------------------------
    # Operaciones
    # ------------------------------------------------------------------

    def set(self, key: str, value: str):
        """Guarda un valor en texto plano (paths, flags, etc.)."""
        with self._conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO config (key, value, encrypted, salt) VALUES (?, ?, 0, NULL)",
                (key, value)
            )
            conn.commit()

    def set_secret(self, key: str, value: str):
        """Guarda un valor cifrado con Fernet."""
        if not self._fernet:
            raise RuntimeError("ConfigStore instanciado sin master_key — no puede cifrar")
        cipher, salt = self._encrypt(value)
        with self._conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO config (key, value, encrypted, salt) VALUES (?, ?, 1, ?)",
                (key, cipher.decode("latin-1"), salt)
            )
            conn.commit()

    def get(self, key: str, default: str = "") -> str:
        """Obtiene un valor (plano o descifrado según corresponda)."""
        with self._conn() as conn:
            row = conn.execute(
                "SELECT value, encrypted, salt FROM config WHERE key = ?", (key,)
            ).fetchone()
        if row is None:
            return default
        value, encrypted, salt = row
        if encrypted:
            if not self._master_key:
                raise RuntimeError(f"La clave '{key}' está cifrada pero no hay master_key")
            return self._decrypt(value.encode("latin-1"), salt)
        return value or default

    def get_secret(self, key: str, default: str = "") -> str:
        return self.get(key, default)

    def delete(self, key: str):
        with self._conn() as conn:
            conn.execute("DELETE FROM config WHERE key = ?", (key,))
            conn.commit()

    def list_keys(self) -> list[tuple[str, bool]]:
        """Retorna lista de (key, is_encrypted) — sin exponer valores."""
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT key, encrypted FROM config ORDER BY key"
            ).fetchall()
        return [(row[0], bool(row[1])) for row in rows]

    def verify_master_key(self) -> bool:
        """Verifica que la clave maestra puede descifrar al menos un secreto."""
        with self._conn() as conn:
            row = conn.execute(
                "SELECT value, salt FROM config WHERE encrypted = 1 LIMIT 1"
            ).fetchone()
        if row is None:
            return True  # No hay secretos, cualquier clave es válida
        try:
            self._decrypt(row[0].encode("latin-1"), row[1])
            return True
        except Exception:
            return False

    # ------------------------------------------------------------------
    # Acceso global (singleton por sesión)
    # ------------------------------------------------------------------

    _instance: "ConfigStore | None" = None

    @classmethod
    def get_instance(cls) -> "ConfigStore":
        """
        Retorna la instancia activa. Se inicializa una vez por sesión.
        Si no existe, pide la clave maestra por stdin.
        """
        if cls._instance is None:
            import getpass
            master = getpass.getpass("[AgenteDVPS] Clave maestra: ").strip()
            store = cls(master_key=master)
            store.init()
            if not store.verify_master_key():
                raise ValueError("Clave maestra incorrecta")
            cls._instance = store
        return cls._instance

    @classmethod
    def set_instance(cls, store: "ConfigStore"):
        cls._instance = store


# ---------------------------------------------------------------------------
# Helper: obtener credencial desde BD (con fallback a .env para compatibilidad)
# ---------------------------------------------------------------------------

def get_credential(key: str, default: str = "") -> str:
    """
    Intenta obtener la credencial desde la BD cifrada.
    Si falla (BD no inicializada, sin clave maestra), cae a os.getenv().
    """
    try:
        store = ConfigStore.get_instance()
        value = store.get(key, "")
        if value:
            return value
    except Exception:
        pass
    return os.getenv(key, default)
