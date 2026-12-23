"""Bridge to the installed proxmark3 client binary.

The RRF client supports one-shot execution: ``proxmark3 [port] -c "<command>"``
which prints output and exits.  Long-running commands (simulators, sniffers)
keep the process alive; we stream their stdout into the UI and can abort them
by terminating the process group.

All subprocess handling is wrapped so that *no* OS-level failure ever escapes
as an unhandled exception - callers receive a :class:`RunResult` instead.
"""

from __future__ import annotations

import asyncio
import glob
import logging
import os
import re
import shlex
import signal
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Final, Sequence

log: logging.Logger = logging.getLogger(__name__)

# Patterns in pm3 client output that indicate something went wrong.
_ERROR_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"\bERROR\b", re.IGNORECASE),
    re.compile(r"^\s*\*\*\*", re.IGNORECASE),
    re.compile(r"no tag was found", re.IGNORECASE),
    re.compile(r"timeout", re.IGNORECASE),
    re.compile(r"could not (?:open|connect|find)", re.IGNORECASE),
    re.compile(r"permission denied", re.IGNORECASE),
    re.compile(r"device not (?:found|responding)", re.IGNORECASE),
)

_ANSI_RE: Final[re.Pattern[str]] = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

#: Common serial candidates on Arch Linux for the Proxmark3 Easy.
_PORT_GLOBS: Final[tuple[str, ...]] = (
    "/dev/ttyACM*",
    "/dev/ttyUSB*",
    "/dev/serial/by-id/*Proxmark3*",
    "/dev/serial/by-id/*proxmark*",
)


def sanitize(text: str) -> str:
    """Strip ANSI escape sequences and carriage returns from client output."""
    try:
        text = _ANSI_RE.sub("", text)
        return text.replace("\r\n", "\n").replace("\r", "\n")
    except Exception:  # noqa: BLE001
        log.exception("sanitize() failed")
        return text


def looks_like_error(line: str) -> bool:
    """Heuristic: does this output line signal an error condition?"""
    return any(p.search(line) for p in _ERROR_PATTERNS)


@dataclass(slots=True)
class RunResult:
    """Outcome of a proxmark3 command execution."""

    command: str
    exit_code: int | None = None
    output: str = ""
    elapsed: float = 0.0
    cancelled: bool = False
    timed_out: bool = False
    error: str = ""            # transport/setup error (binary missing etc.)

    @property
    def ok(self) -> bool:
        return not self.error and (self.exit_code == 0 or self.cancelled)

    @property
    def has_runtime_error(self) -> bool:
        return any(looks_like_error(l) for l in self.output.splitlines())


@dataclass
class RunningProcess:
    """Handle for a long-running pm3 client invocation."""

    proc: asyncio.subprocess.Process
    command: str
    started: float = field(default_factory=time.monotonic)
    lines: list[str] = field(default_factory=list)

    async def stop(self) -> None:
        """Terminate the whole process group gracefully, then kill."""
        try:
            pid = self.proc.pid
            if pid is None:
                return
            try:
                os.killpg(pid, signal.SIGTERM)
            except ProcessLookupError:
                return
            try:
                await asyncio.wait_for(self.proc.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                try:
                    os.killpg(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                await self.proc.wait()
            log.info("Stopped running command: %s", self.command)
        except Exception:  # noqa: BLE001
            log.exception("Failed to stop process cleanly")


class ProxmarkDevice:
    """Async wrapper around the proxmark3 client binary."""

    def __init__(
        self,
        binary: str,
        port: str = "auto",
        timeout: float = 120.0,
    ) -> None:
        self.binary: str = binary
        self.port: str = port
        self.timeout: float = timeout
        self._current: RunningProcess | None = None
        self._lock: asyncio.Lock = asyncio.Lock()

    # -- discovery -----------------------------------------------------------
    @staticmethod
    def detect_ports() -> list[str]:
        """Return candidate serial devices for a plugged-in proxmark3."""
        found: list[str] = []
        for pattern in _PORT_GLOBS:
            for path in sorted(glob.glob(pattern)):
                real = str(Path(path).resolve()) if "by-id" in pattern else path
                if os.access(real, os.R_OK | os.W_OK) and real not in found:
                    found.append(real)
        return found

    def resolved_port(self) -> str:
        """Resolve 'auto' to a concrete device path when exactly one exists."""
        if self.port and self.port.lower() != "auto":
            return self.port
        ports = self.detect_ports()
        return ports[0] if len(ports) == 1 else ""

    def binary_ok(self) -> bool:
        return bool(self.binary) and Path(self.binary).is_file() and os.access(
            self.binary, os.X_OK
        )

    # -- argument building -----------------------------------------------------
    def build_args(self, command: str) -> list[str]:
        args: list[str] = [self.binary]
        port = self.resolved_port()
        if port:
            args.append(port)
        args.extend(["-c", command])
        return args

    # -- one-shot execution ----------------------------------------------------
    async def run(
        self,
        command: str,
        timeout: float | None = None,
        on_line: Callable[[str], None] | None = None,
    ) -> RunResult:
        """Execute a single pm3 command and capture its output.

        Never raises; failures are reported inside the returned RunResult.
        ``on_line`` may be supplied to stream output live (called from the
        event loop thread).
        """
        command = command.strip()
        if not command:
            return RunResult(command=command, error="Empty command")
        if not self.binary_ok():
            msg = f"proxmark3 binary not found at {self.binary!r}"
            log.error(msg)
            return RunResult(command=command, error=msg)

        async with self._lock:
            start = time.monotonic()
            result = RunResult(command=command)
            proc: asyncio.subprocess.Process | None = None
            try:
                args = self.build_args(command)
                log.info("RUN: %s", " ".join(shlex.quote(a) for a in args))
                proc = await asyncio.create_subprocess_exec(
                    *args,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT,
                    stdin=asyncio.subprocess.DEVNULL,
                    start_new_session=True,   # own process group -> clean kill
                )
                self._current = RunningProcess(proc=proc, command=command)
                collected: list[str] = []
                assert proc.stdout is not None
                while True:
                    try:
                        raw = await asyncio.wait_for(
                            proc.stdout.readline(),
                            timeout=self.timeout if timeout is None else timeout,
                        )
                    except asyncio.TimeoutError:
                        result.timed_out = True
                        collected.append(f"!! timed out after {self.timeout:.0f}s")
                        await self.abort_current()
                        break
                    if not raw:
                        break
                    line = sanitize(raw.decode("utf-8", errors="replace").rstrip())
                    collected.append(line)
                    if on_line is not None:
                        try:
                            on_line(line)
                        except Exception:  # noqa: BLE001 - UI callback must not kill reader
                            log.exception("on_line callback raised")
                try:
                    result.exit_code = await asyncio.wait_for(proc.wait(), timeout=5.0)
                except asyncio.TimeoutError:
                    await self.abort_current()
                    result.exit_code = proc.returncode
                result.output = "\n".join(collected)
            except FileNotFoundError:
                result.error = f"Binary not executable: {self.binary}"
                log.exception("pm3 binary vanished mid-run")
            except PermissionError:
                result.error = (
                    f"Permission denied running {self.binary}. "
                    "Add yourself to the 'uucp' group and re-login."
                )
                log.exception("Permission error running pm3")
            except OSError as exc:
                result.error = f"OS error launching pm3 client: {exc}"
                log.exception("OSError launching pm3 client")
            except Exception as exc:  # noqa: BLE001 - last-resort safety net
                result.error = f"Unexpected device error: {exc}"
                log.exception("Unexpected error in ProxmarkDevice.run")
            finally:
                self._current = None
                result.elapsed = time.monotonic() - start
            return result

    # -- long-running control ---------------------------------------------------
    @property
    def busy(self) -> bool:
        return self._current is not None

    @property
    def current_command(self) -> str:
        return self._current.command if self._current else ""

    async def abort_current(self) -> bool:
        """Abort the currently running command (e.g. simulator/sniffer)."""
        if self._current is None:
            return False
        await self._current.stop()
        return True

    # -- convenience probes ------------------------------------------------------
    async def ping(self) -> RunResult:
        return await self.run("hw ping", timeout=10.0)

    async def fetch_help(self) -> RunResult:
        return await self.run("help", timeout=30.0)


# ---------------------------------------------------------------------------
# Output parsing helpers (tag metadata extraction for the vault)
# ---------------------------------------------------------------------------

_UID_RES: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"UID\s*\(.*?\)\s*:\s*([0-9A-Fa-f]{4,16})", re.IGNORECASE),
    re.compile(r"uid[:\s]+([0-9A-Fa-f]{4,16})"),
    re.compile(r"ATQA\s*:\s*[0-9A-Fa-f]+\s+SAK\s*:\s*[0-9A-Fa-f]+\s+UID\s*:\s*([0-9A-Fa-f]{4,16})", re.IGNORECASE),
)
_TAGTYPE_RE: Final[re.Pattern[str]] = re.compile(
    r"(MIFARE\s+(?:Classic|Plus|UL|NTAG)[^\n\r]*|UCODE[^\n\r]*|DESFire[^\n\r]*|FeliCa[^\n\r]*|iCLASS[^\n\r]*|EM41(0[025]|x)[^\n\r]*|T55xx|ISO\s?14443[- ]?[AB]|ISO\s?15693|LEGIC[^\n\r]*)",
    re.IGNORECASE,
)
_KEY_RE: Final[re.Pattern[str]] = re.compile(
    r"key\s*([AB])\s*(?:\[|:)?\s*(\w{2}[\s:]?)?([0-9A-Fa-f]{12})", re.IGNORECASE
)
_SECTOR_RE: Final[re.Pattern[str]] = re.compile(
    r"sector\s*(\d{1,2})\b.*?(\w+)\b", re.IGNORECASE
)


def extract_uid(output: str) -> str:
    """Best-effort UID extraction from reader/dump output."""
    for rx in _UID_RES:
        m = rx.search(output)
        if m:
            return m.group(1).upper().replace(" ", "")
    return ""


def extract_tag_type(output: str) -> str:
    """Best-effort tag-type extraction."""
    m = _TAGTYPE_RE.search(output)
    return m.group(1).strip() if m else ""


def extract_keys(output: str) -> dict[str, str]:
    """Extract recovered MIFARE keys as {'<sector><A|B>': key-hex}."""
    keys: dict[str, str] = {}
    try:
        for m in _KEY_RE.finditer(output):
            ab, sector, key = m.group(1).upper(), m.group(2) or "", m.group(3).upper()
            keys[f"{sector}{ab}".strip()] = key
    except Exception:  # noqa: BLE001
        log.exception("Key extraction failed")
    return keys


def split_commands(text: str) -> Sequence[str]:
    """Split multi-line input into individual pm3 command strings."""
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
