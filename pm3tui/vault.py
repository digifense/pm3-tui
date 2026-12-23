"""Secure local storage ("vault") for scanned cards.

Security model
--------------
* Card records are serialised to JSON and encrypted at rest with **Fernet**
  (AES-128-CBC + HMAC-SHA256, from the ``cryptography`` package).
* The encryption key is derived from a master passphrase via **scrypt**
  (N=2**14, r=8, p=1) with a per-vault random salt stored alongside.
* Alternatively the key can live in the freedesktop **keyring** (libsecret /
  KeePassXC on Arch) so no passphrase is needed at every start.
* A short, machine-local *hint* digest lets us verify the passphrase without
  storing anything reversible.
* Vault file permissions are forced to 0600; directory to 0700.
* Decryption failures never raise to callers - they return an empty vault and
  log the event (tamper/corruption resilience).

The vault holds: UID, tag type, dump bytes (hex), recovered keys, notes and
timestamps.  It is intentionally dependency-light and offline-only.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import stat
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Final

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

log: logging.Logger = logging.getLogger(__name__)

_SCRYPT_N: Final[int] = 2**14
_SCRYPT_R: Final[int] = 8
_SCRYPT_P: Final[int] = 1
_KEY_LEN: Final[int] = 32
_MAGIC: Final[str] = "PM3TUIVAULT1"


class VaultError(Exception):
    """Raised for user-facing vault operation failures."""


class VaultLockedError(VaultError):
    """Raised when an operation requires the vault to be unlocked."""


@dataclass(slots=True)
class CardRecord:
    """One scanned card entry."""

    id: str
    name: str
    uid: str = ""
    tag_type: str = ""
    dump_hex: str = ""
    keys: dict[str, str] = field(default_factory=dict)
    notes: str = ""
    created: str = ""
    updated: str = ""
    raw_output: str = ""       # last device output captured for this scan

    @staticmethod
    def new_id() -> str:
        return f"{int(time.time())}-{secrets.token_hex(4)}"

    def touch(self) -> None:
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        if not self.created:
            self.created = now
        self.updated = now


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    """Derive a 32-byte Fernet-safe key from the passphrase."""
    kdf = Scrypt(salt=salt, length=_KEY_LEN, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
    raw = kdf.derive(passphrase.encode("utf-8"))
    return base64.urlsafe_b64encode(raw)


def _keyring_service() -> str:
    return "pm3tui-vault"


class CardVault:
    """Encrypted card store backed by a single JSON file."""

    def __init__(self, path: Path | None = None) -> None:
        self.path: Path = path or (Path.home() / ".local" / "share" / "pm3tui" / "cards.vault")
        self._meta_path: Path = self.path.with_suffix(".meta")
        self._records: list[CardRecord] = []
        self._unlocked: bool = False
        self._fernet: Fernet | None = None
        self.load_metadata()

    # ------------------------------------------------------------------ state
    @property
    def locked(self) -> bool:
        return not self._unlocked

    @property
    def initialised(self) -> bool:
        return self._meta_path.is_file()

    @property
    def records(self) -> list[CardRecord]:
        if self._unlocked:
            return self._records
        return []

    # ------------------------------------------------------------------- meta
    def load_metadata(self) -> dict[str, Any]:
        try:
            if self._meta_path.is_file():
                return json.loads(self._meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            log.error("Vault metadata unreadable (%s); treating as new vault", exc)
        return {}

    def _write_meta(self, meta: dict[str, Any]) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(self.path.parent, stat.S_IRWXU)
            tmp = self._meta_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(meta, indent=1), encoding="utf-8")
            os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
            tmp.replace(self._meta_path)
        except OSError as exc:
            raise VaultError(f"Cannot write vault metadata: {exc}") from exc

    # ------------------------------------------------------------ init/unlock
    def initialise(self, passphrase: str) -> None:
        """Create a brand-new vault protected by *passphrase*."""
        if len(passphrase) < 8:
            raise VaultError("Master passphrase must be at least 8 characters.")
        if self.initialised:
            raise VaultError("Vault already exists.")
        salt = secrets.token_bytes(16)
        key = _derive_key(passphrase, salt)
        verifier = hmac.new(key, _MAGIC.encode(), hashlib.sha256).hexdigest()
        self._write_meta(
            {
                "version": 1,
                "kdf": "scrypt",
                "n": _SCRYPT_N,
                "r": _SCRYPT_R,
                "p": _SCRYPT_P,
                "salt": base64.b64encode(salt).decode(),
                "verifier": verifier,
                "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
            }
        )
        self._fernet = Fernet(key)
        self._records = []
        self._unlocked = True
        self._save()
        log.info("New encrypted vault created at %s", self.path)

    def unlock(self, passphrase: str) -> bool:
        """Unlock with passphrase. Returns True on success."""
        meta = self.load_metadata()
        if not meta:
            raise VaultError("No vault exists yet - create one first.")
        try:
            salt = base64.b64decode(meta["salt"])
            key = _derive_key(passphrase, salt)
        except (KeyError, ValueError, TypeError) as exc:
            raise VaultError(f"Vault metadata invalid: {exc}") from exc
        expected = meta.get("verifier", "")
        got = hmac.new(key, _MAGIC.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, got):
            log.warning("Failed vault unlock attempt")
            return False
        self._fernet = Fernet(key)
        self._unlocked = True
        self._load_records()
        log.info("Vault unlocked (%d records)", len(self._records))
        return True

    # ------------------------------------------------------------- keyring --
    def save_key_to_keyring(self, passphrase: str) -> bool:
        """Store the derived key in the freedesktop keyring (best effort)."""
        try:
            import keyring  # local import: optional dependency

            meta = self.load_metadata()
            salt = base64.b64decode(meta["salt"])
            key = _derive_key(passphrase, salt)
            keyring.set_password(_keyring_service(), str(self.path), key.decode())
            log.info("Vault key stored in system keyring")
            return True
        except Exception as exc:  # noqa: BLE001 - keyring may be absent
            log.warning("Keyring unavailable: %s", exc)
            return False

    def unlock_from_keyring(self) -> bool:
        try:
            import keyring  # local import: optional dependency

            stored = keyring.get_password(_keyring_service(), str(self.path))
            if not stored:
                return False
            self._fernet = Fernet(stored.encode())
            self._unlocked = True
            self._load_records()
            log.info("Vault unlocked via system keyring")
            return True
        except Exception as exc:  # noqa: BLE001
            log.warning("Keyring unlock failed: %s", exc)
            return False

    # ------------------------------------------------------------------ lock
    def lock(self) -> None:
        """Wipe key material from memory."""
        self._fernet = None
        self._records = []
        self._unlocked = False
        log.info("Vault locked")

    # ------------------------------------------------------------------- I/O
    def _load_records(self) -> None:
        assert self._fernet is not None
        if not self.path.is_file():
            self._records = []
            return
        try:
            token = self.path.read_bytes().strip()
            plain = self._fernet.decrypt(token)
            data = json.loads(plain.decode("utf-8"))
            items = data.get("cards", [])
            out: list[CardRecord] = []
            for item in items:
                try:
                    out.append(CardRecord(**item))
                except TypeError:
                    log.warning("Skipping malformed vault record")
            self._records = out
        except InvalidToken:
            log.error("Vault decrypt failed - wrong key or tampered file")
            self._records = []
        except (OSError, json.JSONDecodeError) as exc:
            log.error("Vault read error: %s", exc)
            self._records = []

    def _save(self) -> None:
        if self._fernet is None:
            raise VaultLockedError("Vault is locked")
        try:
            payload = json.dumps(
                {"cards": [asdict(r) for r in self._records]}, ensure_ascii=False
            ).encode("utf-8")
            token = self._fernet.encrypt(payload)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_bytes(token)
            os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
            tmp.replace(self.path)
            log.debug("Vault saved: %d records", len(self._records))
        except OSError as exc:
            raise VaultError(f"Cannot write vault: {exc}") from exc
        except Exception as exc:  # noqa: BLE001
            raise VaultError(f"Vault save failed: {exc}") from exc

    # --------------------------------------------------------------- records
    def add(self, record: CardRecord) -> CardRecord:
        if self.locked:
            raise VaultLockedError("Vault is locked")
        record.touch()
        self._records.insert(0, record)
        self._save()
        log.info("Card added to vault: %s (uid=%s)", record.name, record.uid)
        return record

    def update(self, record: CardRecord) -> None:
        if self.locked:
            raise VaultLockedError("Vault is locked")
        for i, existing in enumerate(self._records):
            if existing.id == record.id:
                record.touch()
                self._records[i] = record
                self._save()
                return
        raise VaultError(f"No such record: {record.id}")

    def delete(self, record_id: str) -> bool:
        if self.locked:
            raise VaultLockedError("Vault is locked")
        before = len(self._records)
        self._records = [r for r in self._records if r.id != record_id]
        changed = len(self._records) != before
        if changed:
            self._save()
            log.info("Deleted vault record %s", record_id)
        return changed

    def get(self, record_id: str) -> CardRecord | None:
        return next((r for r in self._records if r.id == record_id), None)

    def search(self, needle: str) -> list[CardRecord]:
        lowered = needle.strip().lower()
        if not lowered:
            return list(self._records)
        return [
            r
            for r in self._records
            if lowered in (r.name.lower() + r.uid.lower() + r.tag_type.lower() + r.notes.lower())
        ]

    def export_decrypted(self, dest: Path) -> Path:
        """Write a plaintext JSON export (caller responsible for its safety)."""
        if self.locked:
            raise VaultLockedError("Vault is locked")
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(dest.parent, stat.S_IRWXU)
            payload = json.dumps(
                {"cards": [asdict(r) for r in self._records]}, indent=2
            )
            dest.write_text(payload, encoding="utf-8")
            os.chmod(dest, stat.S_IRUSR | stat.S_IWUSR)
            log.info("Exported %d records to %s", len(self._records), dest)
            return dest
        except OSError as exc:
            raise VaultError(f"Export failed: {exc}") from exc

    def change_passphrase(self, old: str, new: str) -> bool:
        """Re-key the vault with a new passphrase."""
        meta = self.load_metadata()
        if not meta:
            raise VaultError("No vault exists.")
        if not self.unlock(old):
            return False
        if len(new) < 8:
            raise VaultError("New passphrase must be at least 8 characters.")
        salt = secrets.token_bytes(16)
        key = _derive_key(new, salt)
        self._fernet = Fernet(key)
        verifier = hmac.new(key, _MAGIC.encode(), hashlib.sha256).hexdigest()
        meta.update({"salt": base64.b64encode(salt).decode(), "verifier": verifier})
        self._write_meta(meta)
        self._save()
        log.info("Vault passphrase changed")
        return True
