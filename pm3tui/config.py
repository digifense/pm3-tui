"""Application configuration and logging setup for pm3tui.

Configuration is stored as JSON at ``~/.config/pm3tui/config.json`` with file
permissions restricted to the owner (0600).  All errors are caught and logged;
a corrupted config file never crashes the app - it falls back to defaults.
"""

from __future__ import annotations

import json
import logging
import os
import stat
import sys
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, Final

log: logging.Logger = logging.getLogger(__name__)

APP_NAME: Final[str] = "pm3tui"

# ---------------------------------------------------------------------------
# Well-known locations
# ---------------------------------------------------------------------------


def config_dir() -> Path:
    """Return the per-user config directory (XDG-aware)."""
    base = os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config"))
    path = Path(base) / APP_NAME
    try:
        path.mkdir(parents=True, exist_ok=True)
        _restrict_dir(path)
    except OSError as exc:  # pragma: no cover - filesystem dependent
        log.warning("Could not create config dir %s: %s", path, exc)
    return path


def data_dir() -> Path:
    """Return the per-user data directory (holds the encrypted vault)."""
    base = os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local" / "share"))
    path = Path(base) / APP_NAME
    try:
        path.mkdir(parents=True, exist_ok=True)
        _restrict_dir(path)
    except OSError as exc:  # pragma: no cover
        log.warning("Could not create data dir %s: %s", path, exc)
    return path


def log_dir() -> Path:
    """Return the per-user log directory."""
    base = os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local" / "state"))
    path = Path(base) / APP_NAME / "log"
    try:
        path.mkdir(parents=True, exist_ok=True)
        _restrict_dir(path)
    except OSError as exc:  # pragma: no cover
        log.warning("Could not create log dir %s: %s", path, exc)
    return path


def _restrict_dir(path: Path) -> None:
    """Best-effort chmod of a directory to 0700."""
    try:
        os.chmod(path, stat.S_IRWXU)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Settings dataclass
# ---------------------------------------------------------------------------

_DEFAULT_PM3_PATHS: Final[tuple[str, ...]] = (
    "/usr/local/bin/proxmark3",       # make install default (Arch AUR too)
    "/usr/bin/proxmark3",             # pacman package layout
    "/opt/proxmark3/client/proxmark3",
)


def detect_pm3_binary() -> str:
    """Try to auto-detect the proxmark3 client binary path."""
    from shutil import which

    found = which("proxmark3")
    if found:
        return found
    for candidate in _DEFAULT_PM3_PATHS:
        if Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    return ""


@dataclass
class Settings:
    """User-tunable settings, persisted as JSON."""

    # Connection
    pm3_path: str = field(default_factory=detect_pm3_binary)
    port: str = "auto"            # "auto" -> autodetect, or e.g. /dev/ttyACM0
    auto_detect_port: bool = True
    command_timeout_sec: float = 120.0

    # Vault / security
    vault_password_env: str = "PM3TUI_VAULT_PASSWORD"
    use_keyring: bool = True          # try freedesktop keyring first
    auto_lock_minutes: int = 15       # 0 disables in-memory wiping timer

    # MCP server
    mcp_enabled: bool = False
    mcp_host: str = "127.0.0.1"       # keep local by default!
    mcp_port: int = 8765
    mcp_token: str = ""               # bearer token required to connect

    # UI
    theme: str = "dracula"
    show_intro: bool = True
    max_log_lines: int = 5000

    # Command catalogue cache
    command_cache_hours: int = 24

    def save(self, path: Path | None = None) -> bool:
        """Persist settings to disk with restrictive permissions."""
        target = path or (config_dir() / "config.json")
        try:
            payload = json.dumps(asdict(self), indent=2)
            tmp = target.with_suffix(".json.tmp")
            tmp.write_text(payload, encoding="utf-8")
            os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
            tmp.replace(target)
            log.debug("Settings saved to %s", target)
            return True
        except (OSError, TypeError, ValueError) as exc:
            log.error("Failed to save settings: %s", exc)
            return False

    @classmethod
    def load(cls, path: Path | None = None) -> "Settings":
        """Load settings, ignoring unknown/invalid keys instead of failing."""
        target = path or (config_dir() / "config.json")
        settings = cls()
        if not target.is_file():
            settings.save(target)
            return settings
        try:
            raw: dict[str, Any] = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            log.error("Corrupt config %s (%s); using defaults", target, exc)
            return settings
        known = {f.name: f for f in fields(cls)}
        for key, value in raw.items():
            fs = known.get(key)
            if fs is None:
                continue
            try:
                setattr(settings, key, _coerce(value, fs.type))
            except (TypeError, ValueError) as exc:
                log.warning("Ignoring bad setting %r: %s", key, exc)
        return settings


def _coerce(value: Any, type_name: Any) -> Any:
    """Coerce a JSON value into the annotated scalar type of a field."""
    name = str(type_name)
    if "bool" in name:
        return bool(value)
    if "int" in name:
        return int(value)
    if "float" in name:
        return float(value)
    return str(value)


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

_LOG_FORMAT: Final[str] = "%(asctime)s %(levelname)-8s %(name)s: %(message)s"


def setup_logging(level: int = logging.INFO) -> Path:
    """Configure rotating file + (debug only) stderr logging.

    Returns the path of the active log file.  Never raises.
    """
    try:
        from logging.handlers import RotatingFileHandler

        path = log_dir() / "pm3tui.log"
        handler: logging.Handler = RotatingFileHandler(
            path, maxBytes=512_000, backupCount=3, encoding="utf-8"
        )
        handler.setFormatter(logging.Formatter(_LOG_FORMAT))
        root = logging.getLogger()
        root.setLevel(level)
        # avoid duplicate handlers when re-initialised (tests / reloads)
        if not any(isinstance(h, RotatingFileHandler) for h in root.handlers):
            root.addHandler(handler)
        if level <= logging.DEBUG:
            stream = logging.StreamHandler(sys.stderr)
            stream.setFormatter(logging.Formatter(_LOG_FORMAT))
            root.addHandler(stream)
        # quiet noisy third-party loggers
        for noisy in ("httpx", "uvicorn.access", "urllib3"):
            logging.getLogger(noisy).setLevel(logging.WARNING)
        return path
    except Exception:  # noqa: BLE001 - logging must never bring the app down
        logging.basicConfig(level=level)
        log.exception("Falling back to basic console logging")
        return Path("<stderr>")


# ---------------------------------------------------------------------------
# Config manager (Settings wrapper with safe persistence)
# ---------------------------------------------------------------------------


class ConfigManager:
    """Loads/saves :class:`Settings` and exposes the active config path."""

    def __init__(self, path: Path | None = None) -> None:
        self.path: Path = path or (config_dir() / "config.json")
        self.data: Settings = Settings.load(self.path)

    def save(self) -> bool:
        return self.data.save(self.path)

    def reload(self) -> Settings:
        self.data = Settings.load(self.path)
        return self.data
