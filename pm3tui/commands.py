"""Command catalogue for the proxmark3 client.

Strategy (in order of preference):

1. **Live discovery** - run ``proxmark3 <port> help`` once and parse the real
   output so the TUI always matches the *installed* client version.
2. **Disk cache** - the parsed live catalogue is cached as JSON.
3. **Static fallback** - a comprehensive built-in catalogue covering the full
   RfidResearchGroup command set (core / hw / trace / list / analyse / data /
   script / lf / hf / mf / mfdes / felica) so the UI works before first
   connection.

Every command carries a *danger level*.  High-danger commands (writes, wipes,
fuses, firmware flashes, clones to physical tags) require explicit confirmation
in the UI and are refused by the MCP server unless the caller opts in with
``allow_dangerous=True``.
"""

from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Final, Literal, Sequence

log: logging.Logger = logging.getLogger(__name__)

DangerLevel = Literal["low", "medium", "high"]

# ---------------------------------------------------------------------------
# Danger classification
# ---------------------------------------------------------------------------

#: Sub-verbs that mutate tag/device state -> high danger.
_WRITE_VERBS: Final[frozenset[str]] = frozenset(
    {
        "write", "writeraw", "writenested", "wipe", "format", "restore",
        "upgrade", "flash", "fuse", "lock", "lockdown", "kill", "clone",
        "setuid", "csetuid", "setpwd", "changepwd", "chgpasswd", "setkey",
        "setdesc", "setcounter", "settagid", "lifewrite", "writetransport",
        "increase", "decrease", "transfer", "store", "commit", "rollback",
        "credit", "debit", "limitedcredit", "limiteddebit", "chpk",
        "createapp", "deleteapp", "createfile", "deletefile", "writefile",
        "changeksettings", "changefilesettings", "removedefaultkey",
        "setprofile", "changecpuhash", "bruteforce", "protect", "config",
        "configure", "setup", "recovery", "sim", "simulate", "spawn",
        "empty", "mp", "gen", "forge", "forgedump", "swap",
        "unlock", "restdef", "clean", "mirror", "switchuser", "reload",
        "eml", "save", "load", "cp", "udload", "shift", "trim",
        "crop", "setsamples", "setbits", "memsave", "rawsave", "download",
        "encrypt", "decrypt", "dumpkeys", "managekeys", "crack",
        "chkkeys", "nested", "hardnested", "darkside", "autopwn",
        "afterburner", "snapshot", "snapshot2graph", "xmodem", "update",
        "shutdown", "standalone", "halt", "incdec", "auth", "apdu", "raw",
    }
)

#: Commands whose only effect is reading/decoding - force low danger.
_READ_ONLY_EXACT: Final[frozenset[str]] = frozenset(
    {
        "help", "hw version", "hw ping", "hw status", "hw info", "hw tune",
        "hw chipinfo", "hw burntest", "hw usbinfo", "hw help", "list protocols",
        "list glossary", "lf search", "lf detect", "lf read", "lf snoop",
        "hf search", "hf snoop", "hf sniff", "hf report", "lf report",
        "core comment", "core which", "core generate", "core stackusage",
        "trace view", "trace list", "trace find", "trace assist",
        "data print", "data graph", "data demod", "data ask2man",
        "data man2ask", "data fsk2psk", "data psk2fsk", "data bin2hex",
        "data hex2bin", "data hex2py", "data crc", "data fastcrc",
        "script help", "script lint", "analyse ns-nrz", "analyse ns-man",
        "analyse ns-dpr", "core revoke", "reader", "read", "scan", "watch",
        "sniff", "detect", "search", "version", "ping", "status", "snap",
        "keycache", "info",
    }
)


def classify_danger(name: str) -> DangerLevel:
    """Classify a (possibly partial) command name into a danger level."""
    lowered = " ".join(name.strip().lower().split())
    if not lowered or lowered in _READ_ONLY_EXACT:
        return "low"
    tokens = lowered.split()
    last = tokens[-1]
    # Pure-informational sub-commands stay low.
    if last in {
        "help", "list", "info", "reader", "read", "readword", "readsvc",
        "scan", "watch", "snoop", "view", "detect", "search", "version",
        "ping", "status", "snap", "keycache", "getfiles", "getappdetails",
        "getversion", "getlc", "getconfig", "getisoapp", "signature",
        "serialno", "cc", "ndef", "balance", "free", "keysettings", "value",
        "record", "cycle", "ppce", "chk", "chkpwd", "authenticate", "poll",
        "request", "searchservice", "searchsystem", "eval", "size", "cfg",
        "trace", "screen", "find", "assist", "decoder", "verify", "which",
        "comment", "generate", "stackusage", "tune", "chipinfo", "burntest",
        "usbinfo", "protocols", "glossary", "air", "bitclock", "cmd", "crc",
        "emv", "graph", "lfrigid", "movement", "nfc", "swipe", "swis",
        "tlv", "tunefsk", "tuneask", "uraw", "usap", "wiegand", "report",
        "selftest", "calibrate", "lint",
    }:
        return "low"
    # Reading dumps bring keys along -> medium.
    if last in {"dump", "storage", "download"}:
        return "medium"
    if any(tok in _WRITE_VERBS for tok in tokens[1:]):
        return "high"
    if lowered.startswith("hw ") or lowered.startswith("core send"):
        return "medium"
    return "low"


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Pm3Command:
    """One proxmark3 client command with usage metadata."""

    name: str                       # e.g. "hf 14a reader"
    description: str = ""           # one-line summary
    usage: str = ""                 # syntax line
    section: str = "general"        # help section it appeared under
    danger: DangerLevel = "low"
    args: tuple[str, ...] = field(default_factory=tuple)

    @property
    def category(self) -> str:
        """Coarse grouping used by the sidebar tree."""
        head = self.name.split(maxsplit=1)[0].lower()
        mapping = {
            "lf": "Low Frequency (LF)",
            "hf": "High Frequency (HF)",
            "mf": "MIFARE Classic",
            "mfdes": "MIFARE DESFire",
            "felica": "FeliCa / NFC-F",
            "trace": "Trace / Sniffing",
            "data": "Data Manipulation",
            "list": "List / Decoders",
            "hw": "Hardware / Device",
            "core": "Core / Session",
            "script": "Lua Scripting",
            "analyse": "Signal Analysis",
            "help": "General",
            "logout": "General",
        }
        return mapping.get(head, "General")


# ---------------------------------------------------------------------------
# Live help parsing
# ---------------------------------------------------------------------------

_CMD_LINE_RE = re.compile(
    r"^\s+(?P<name>[A-Za-z][A-Za-z0-9_\-]*(?:\s+[A-Za-z0-9_\-]+){0,3})"
    r"\s{2,}(?P<desc>\S.*)$"
)
_SECTION_HINTS: Final[tuple[str, ...]] = (
    "general", "hardware", "low freq", "lowfrequency", "high freq",
    "highfrequency", "mifare", "felica", "desfire", "iclass", "trace",
    "data", "script", "analyse", "core", "session", "crypto",
)


def parse_help(text: str) -> list[Pm3Command]:
    """Parse raw ``help`` output from the pm3 client into commands.

    The parser is intentionally forgiving: unknown formats are skipped, never
    fatal.  Returns an empty list when nothing could be parsed.
    """
    found: dict[str, Pm3Command] = {}
    section = "general"
    try:
        for raw_line in text.splitlines():
            line = raw_line.rstrip()
            stripped = line.strip()
            if not stripped or stripped.startswith(("=", "-", "#")):
                continue
            low = stripped.lower()
            # Section headers: short lines without leading whitespace that
            # mention a known topic keyword.
            if not line[:1].isspace() and len(stripped) < 60:
                if any(hint in low for hint in _SECTION_HINTS):
                    section = low
                    continue
            m = _CMD_LINE_RE.match(line)
            if not m:
                continue
            name = re.sub(r"\s+", " ", m.group("name")).strip().lower()
            desc = m.group("desc").strip()
            if name in {"usage", "syntax", "example", "examples", "note", "notes"}:
                continue
            if len(name) > 40 or not re.match(r"^[a-z]", name):
                continue
            if name in found:
                continue
            found[name] = Pm3Command(
                name=name,
                description=desc[:180],
                section=section,
                danger=classify_danger(name),
            )
    except Exception:  # noqa: BLE001 - parser must never crash the app
        log.exception("Unexpected error while parsing help output")
    log.info("parse_help: extracted %d commands from live help text", len(found))
    return sorted(found.values(), key=lambda c: c.name)


# ---------------------------------------------------------------------------
# Static fallback catalogue (mirrors the RRF proxmark3 client ~v4.x)
# ---------------------------------------------------------------------------

_RAW: Final[tuple[tuple[str, str, str], ...]] = (
    # ---- General / core ----------------------------------------------------
    ("help", "Show all commands or help for a specific command", "help [<command>]"),
    ("logout", "Quit the client", "logout"),
    ("core comment", "Print text to console and session log", "core comment <text>"),
    ("core generate", "Generate random number(s)", "core generate [size]"),
    ("core which", "Report which command handles input", "core which <cmd>"),
    ("core verify", "Verify CRC of loaded trace data", "core verify"),
    ("core replay", "Replay trace data to antenna", "core replay [-t type]"),
    ("core list", "List loaded trace/session data", "core list"),
    ("core save", "Save current trace buffer", "core save"),
    ("core load", "Load trace buffer", "core load"),
    ("core send", "Send raw USB command to device", "core send <cmd> [args]"),
    ("core update", "Update device firmware (dfu mode)", "core update <firmware.bin>"),
    ("core revoke", "Abort currently running device command", "core revoke"),
    ("core shutdown", "Shutdown the device", "core shutdown"),
    ("core settings", "Show/set device & client settings", "core settings [options]"),
    ("core sample", "Download samples from device", "core sample [num]"),
    ("core sampler", "Start/stop continuous sampling", "core sampler [start|stop]"),
    ("core stackusage", "Show device stack usage", "core stackusage"),
    ("core elite", "Compute Elite/legic keys", "core elite"),
    # ---- Hardware ----------------------------------------------------------
    ("hw version", "Show firmware versions", "hw version"),
    ("hw ping", "Ping the device", "hw ping"),
    ("hw status", "Device status (clock, uptime, stats)", "hw status"),
    ("hw info", "Full hardware information", "hw info"),
    ("hw tune", "Measure antenna voltages", "hw tune [-c]"),
    ("hw chipinfo", "Show ARM chip ID", "hw chipinfo"),
    ("hw burntest", "RAM/CPU burn test", "hw burntest"),
    ("hw debug", "Toggle debug mode", "hw debug [on|off]"),
    ("hw help", "Hardware help", "hw help"),
    ("hw usbinfo", "USB speed info", "hw usbinfo"),
    ("hw standalone", "List/run standalone programs", "hw standalone [list|code]"),
    ("hw storage dump", "Dump emulator storage", "hw storage dump"),
    ("hw storage restore", "Restore emulator storage", "hw storage restore <file>"),
    ("hw storage wipe", "Wipe emulator storage", "hw storage wipe"),
    ("hw fpgaclk", "Configure FPGA clock", "hw fpgaclk [freq]"),
    ("hw afterburner", "Afterburner (NOVRAM) attack", "hw afterburner"),
    ("hw xmodem", "XModem file transfer", "hw xmodem <file>"),
    # ---- Trace -------------------------------------------------------------
    ("trace assist", "Assist decoding trace files", "trace assist [-t type]"),
    ("trace clone", "Clone from trace file", "trace clone [-t type] <file>"),
    ("trace cp", "Copy trace buffer", "trace cp <file>"),
    ("trace empty", "Empty trace buffer", "trace empty"),
    ("trace help", "Trace help", "trace help"),
    ("trace load", "Load trace file", "trace load <file>"),
    ("trace save", "Save trace file", "trace save <file>"),
    ("trace screen", "Screen trace", "trace screen [-t type]"),
    ("trace udload", "Upload trace to device", "trace udload <file>"),
    ("trace usave", "Save trace from device", "trace usave <file>"),
    ("trace view", "View trace file", "trace view [-t type] <file>"),
    ("trace list", "List traces", "trace list"),
    ("trace find", "Find pattern in trace", "trace find <hex>"),
    ("trace trigger", "Set trace trigger", "trace trigger [options]"),
    ("trace rawview", "Raw waveform view", "trace rawview <file>"),
    ("trace decoder", "Run decoders on trace", "trace decoder [-t type]"),
    # ---- List / analysers ---------------------------------------------------
    ("list air", "List decoded air frames", "list air"),
    ("list bitclock", "Estimate bitclock", "list bitclock"),
    ("list cmd", "List recent device commands", "list cmd"),
    ("list crc", "Check CRCs in trace", "list crc"),
    ("list emv", "List EMV TLV records", "list emv"),
    ("list glossary", "RFID glossary", "list glossary"),
    ("list graph", "Graph trace buffer", "list graph"),
    ("list lfrigid", "List LF rigid encodings", "list lfrigid"),
    ("list movement", "Movement detection", "list movement"),
    ("list nfc", "List NDEF/NFC records", "list nfc"),
    ("list protocols", "List supported protocols", "list protocols"),
    ("list search", "Search trace buffer", "list search <hex>"),
    ("list swipe", "Swipe analyser", "list swipe"),
    ("list swis", "SWIS analyser", "list swis"),
    ("list tlv", "Generic TLV parser", "list tlv"),
    ("list trace", "List trace buffer", "list trace"),
    ("list tunefsk", "FSK tuning helper", "list tunefsk"),
    ("list tuneask", "ASK tuning helper", "list tuneask"),
    ("list uraw", "Toggle raw USB printing", "list uraw [on|off]"),
    ("list usap", "USAP analyser", "list usap"),
    ("list wiegand", "Wiegand format analyser", "list wiegand"),
    ("analyse ns-nrz", "NRZ signal analysis", "analyse ns-nrz"),
    ("analyse ns-man", "Manchester signal analysis", "analyse ns-man"),
    ("analyse ns-dpr", "Bi-phase signal analysis", "analyse ns-dpr"),
    # ---- Data --------------------------------------------------------------
    ("data ask2man", "Convert ASK to Manchester", "data ask2man [-b] [-p]"),
    ("data bin2hex", "Binary file to hex dump", "data bin2hex <file>"),
    ("data bytesamples", "Show byte samples", "data bytesamples"),
    ("data clone", "Prepare clone data", "data clone"),
    ("data demod", "Demodulate graph buffer", "data demod <encoding>"),
    ("data eeprom", "EEPROM helpers", "data eeprom"),
    ("data encode", "Encode bits to waveform", "data encode <type>"),
    ("data fsk2psk", "FSK to PSK convert", "data fsk2psk"),
    ("data fsk2psk1", "FSK to PSK1 convert", "data fsk2psk1"),
    ("data graph", "Graph data buffer", "data graph <type>"),
    ("data hex2bin", "Hex to binary file", "data hex2bin <file>"),
    ("data hex2py", "Hex to python array", "data hex2py"),
    ("data man2ask", "Manchester to ASK", "data man2ask"),
    ("data memsave", "Save device memory", "data memsave"),
    ("data psk2fsk", "PSK to FSK convert", "data psk2fsk"),
    ("data psk2fsk1", "PSK1 to FSK convert", "data psk2fsk1"),
    ("data rawsave", "Save raw waveform", "data rawsave"),
    ("data setbits", "Set bit buffer", "data setbits <bits>"),
    ("data setsamples", "Set sample buffer", "data setsamples"),
    ("data sim", "Simulate data buffer", "data sim <type>"),
    ("data tone", "Generate tone", "data tone"),
    ("data trim", "Trim buffer noise", "data trim"),
    ("data ask2fsk", "ASK to FSK convert", "data ask2fsk"),
    ("data bittobyte", "Bits to bytes", "data bittobyte"),
    ("data bytebit", "Byte/bit helpers", "data bytebit"),
    ("data crc", "Compute CRC variants", "data crc <algo> <hex>"),
    ("data crack", "Crypto-1 cracker", "data crack"),
    ("data crop", "Crop buffer window", "data crop <start> <end>"),
    ("data difgraph", "Difference graph", "data difgraph"),
    ("data download", "Download buffer to host", "data download"),
    ("data epc", "EPC conversion utilities", "data epc"),
    ("data fastcrc", "Fast CRC calculator", "data fastcrc"),
    ("data gifimage", "Export graph as GIF", "data gifimage"),
    ("data i2c", "I2C helpers", "data i2c"),
    ("data largeprint", "Large font print", "data largeprint"),
    ("data load", "Load data from file", "data load <file>"),
    ("data mod2graph", "Modulation to graph", "data mod2graph"),
    ("data print", "Print data buffer", "data print [size]"),
    ("data raw2image", "Raw samples to image", "data raw2image"),
    ("data raw2image2", "Raw samples to image v2", "data raw2image2"),
    ("data repack", "Repack Gen2 frames", "data repack"),
    ("data save", "Save data buffer", "data save <file>"),
    ("data shift", "Shift buffer", "data shift <n>"),
    ("data smatrix", "State matrix display", "data smatrix"),
    ("data xor", "XOR buffers", "data xor"),
    ("data ascii", "ASCII helpers", "data ascii"),
    ("data bitgraph", "Bitstream graph", "data bitgraph"),
    ("data snapshot", "Capture trace snapshot", "data snapshot"),
    ("data snapshot2graph", "Snapshot to graph", "data snapshot2graph"),
    # ---- Script ------------------------------------------------------------
    ("script run", "Run Lua script", "script run <file> [args]"),
    ("script lint", "Lint Lua script", "script lint <file>"),
    ("script help", "Lua API help", "script help"),
    # ---- LF ----------------------------------------------------------------
    ("lf search", "Identify LF tag/signal", "lf search [-u] [-s]"),
    ("lf detect", "Detect LF field", "lf detect [ms]"),
    ("lf read", "Read LF tag", "lf read"),
    ("lf sim", "Simulate LF from buffer", "lf sim [options]"),
    ("lf snoop", "Sniff LF traffic", "lf snoop"),
    ("lf spawn", "Spawn LF task", "lf spawn"),
    ("lf config", "LF configuration", "lf config [options]"),
    ("lf report", "LF field report", "lf report"),
    ("lf t55xx read", "Read T55xx block", "lf t55xx read <block> [pwd]"),
    ("lf t55xx write", "Write T55xx block", "lf t55xx write <block> <data> [pwd]"),
    ("lf t55xx detect", "Detect T55xx modulation", "lf t55xx detect"),
    ("lf t55xx config", "Configure T55xx", "lf t55xx config [options]"),
    ("lf t55xx dump", "Dump T55xx", "lf t55xx dump [pwd]"),
    ("lf t55xx restore", "Restore T55xx", "lf t55xx restore <file>"),
    ("lf t55xx wipe", "Wipe T55xx", "lf t55xx wipe"),
    ("lf t55xx trace", "Trace T55xx blocks", "lf t55xx trace"),
    ("lf t55xx reset", "Reset T55xx", "lf t55xx reset"),
    ("lf t55xx chk", "Check T55xx config words", "lf t55xx chk"),
    ("lf t55xx bruteforce", "Bruteforce T55xx password", "lf t55xx bruteforce <start> <end>"),
    ("lf t55xx wake", "Wake T55xx", "lf t55xx wake"),
    ("lf em 410x read", "Read EM410x ID", "lf em 410x read"),
    ("lf em 410x scan", "Scan for EM410x", "lf em 410x scan"),
    ("lf em 410x clone", "Clone EM410x to T55xx", "lf em 410x clone --id <uid>"),
    ("lf em 410x write", "Write EM410x to T55xx", "lf em 410x write --id <uid>"),
    ("lf em 410x dump", "Dump EM410x/T55xx", "lf em 410x dump"),
    ("lf em 410x watch", "Watch EM410x reader", "lf em 410x watch"),
    ("lf em 410x sniff", "Sniff EM410x traffic", "lf em 410x sniff"),
    ("lf em 410x simulator", "Simulate EM410x", "lf em 410x simulator --id <uid>"),
    ("lf em 4169 read", "Read EM4169", "lf em 4169 read"),
    ("lf em 4169 write", "Write EM4169", "lf em 4169 write"),
    ("lf em 4169 dump", "Dump EM4169", "lf em 4169 dump"),
    ("lf em 4169 info", "EM4169 info", "lf em 4169 info"),
    ("lf em 4169 config", "EM4169 config", "lf em 4169 config"),
    ("lf em 4169 wipe", "Wipe EM4169", "lf em 4169 wipe"),
    ("lf em 4169 sim", "Simulate EM4169", "lf em 4169 sim"),
    ("lf em 4x05 read", "Read EM4305/4469", "lf em 4x05 read"),
    ("lf em 4x05 dump", "Dump EM4x05", "lf em 4x05 dump"),
    ("lf em 4x05 info", "EM4x05 info", "lf em 4x05 info"),
    ("lf em 4x05 write", "Write EM4x05 word", "lf em 4x05 write <word> <data>"),
    ("lf em 4x05 readword", "Read EM4x05 word", "lf em 4x05 readword <addr>"),
    ("lf em 4x05 writeword", "Write EM4x05 word", "lf em 4x05 writeword <addr> <data>"),
    ("lf em 4x05 wipe", "Wipe EM4x05", "lf em 4x05 wipe"),
    ("lf em 4x05 protect", "Set EM4x05 sector protection", "lf em 4x05 protect"),
    ("lf pcf7936 read", "Read PCF7936", "lf pcf7936 read"),
    ("lf pcf7936 write", "Write PCF7936", "lf pcf7936 write"),
    ("lf pcf7936 dump", "Dump PCF7936", "lf pcf7936 dump"),
    ("lf pcf7936 info", "PCF7936 info", "lf pcf7936 info"),
    ("lf pcf7936 config", "PCF7936 config", "lf pcf7936 config"),
    ("lf pcf7936 sim", "Simulate PCF7936", "lf pcf7936 sim"),
    ("lf hid read", "Read HID Prox", "lf hid read"),
    ("lf hid clone", "Clone HID to T55xx", "lf hid clone <hex>"),
    ("lf hid writeraw", "Write raw HID bits", "lf hid writeraw <bits>"),
    ("lf hid sim", "Simulate HID", "lf hid sim -w <fmt> --code <code>"),
    ("lf indala read", "Read Indala", "lf indala read"),
    ("lf indala clone", "Clone Indala", "lf indala clone <hex>"),
    ("lf indala sim", "Simulate Indala", "lf indala sim"),
    ("lf ioProx read", "Read IO Prox", "lf ioProx read"),
    ("lf ioProx clone", "Clone IO Prox", "lf ioProx clone <hex>"),
    ("lf ioProx sim", "Simulate IO Prox", "lf ioProx sim"),
    ("lf pyramoid read", "Read Pyramid", "lf pyramoid read"),
    ("lf pyramoid clone", "Clone Pyramid", "lf pyramoid clone <hex>"),
    ("lf pyramoid sim", "Simulate Pyramid", "lf pyramoid sim"),
    ("lf kalstad read", "Read Kalstad", "lf kalstad read"),
    ("lf kalstad clone", "Clone Kalstad", "lf kalstad clone <hex>"),
    ("lf kalstad sim", "Simulate Kalstad", "lf kalstad sim"),
    ("lf jablotron read", "Read Jablotron", "lf jablotron read"),
    ("lf jablotron clone", "Clone Jablotron", "lf jablotron clone <hex>"),
    ("lf jablotron sim", "Simulate Jablotron", "lf jablotron sim"),
    ("lf pac read", "Read PAC/Stratacard", "lf pac read"),
    ("lf pac sim", "Simulate PAC", "lf pac sim"),
    ("lf visa read", "Read Visa2000", "lf visa read"),
    ("lf visa clone", "Clone Visa2000", "lf visa clone <hex>"),
    ("lf visa sim", "Simulate Visa2000", "lf visa sim"),
    ("lf viking read", "Read Viking", "lf viking read"),
    ("lf viking clone", "Clone Viking", "lf viking clone <hex>"),
    ("lf viking sim", "Simulate Viking", "lf viking sim"),
    ("lf fdx read", "Read FDX-B animal tag", "lf fdx read"),
    ("lf fdx clone", "Clone FDX-B", "lf fdx clone"),
    ("lf fdx sim", "Simulate FDX-B", "lf fdx sim"),
    ("lf gamma read", "Read Gamma", "lf gamma read"),
    ("lf gamma sim", "Simulate Gamma", "lf gamma sim"),
    ("lf ti read", "Read TI tag", "lf ti read"),
    ("lf ti write", "Write TI tag", "lf ti write"),
    ("lf ti dump", "Dump TI tag", "lf ti dump"),
    ("lf cotag read", "Read COTAG", "lf cotag read"),
    ("lf pretto read", "Read Pretto", "lf pretto read"),
    ("lf prelude read", "Read Prelude", "lf prelude read"),
    ("lf prelude clone", "Clone Prelude", "lf prelude clone <hex>"),
    ("lf prelude sim", "Simulate Prelude", "lf prelude sim"),
    ("lf nexwatch read", "Read Nexwatch", "lf nexwatch read"),
    ("lf nexwatch clone", "Clone Nexwatch", "lf nexwatch clone <hex>"),
    ("lf nexwatch sim", "Simulate Nexwatch", "lf nexwatch sim"),
    ("lf plexus read", "Read Plexus", "lf plexus read"),
    ("lf plexus clone", "Clone Plexus", "lf plexus clone <hex>"),
    ("lf plexus sim", "Simulate Plexus", "lf plexus sim"),
    ("lf securakey read", "Read SecuriKey", "lf securakey read"),
    ("lf securakey clone", "Clone SecuriKey", "lf securakey clone <hex>"),
    ("lf securakey sim", "Simulate SecuriKey", "lf securakey sim"),
    ("lf trove read", "Read Trove", "lf trove read"),
    ("lf trove sim", "Simulate Trove", "lf trove sim"),
    ("lf awid read", "Read AWID", "lf awid read"),
    ("lf awid clone", "Clone AWID", "lf awid clone <hex>"),
    ("lf awid sim", "Simulate AWID", "lf awid sim"),
    ("lf cachex read", "Read Cachex", "lf cachex read"),
    ("lf cachex clone", "Clone Cachex", "lf cachex clone <hex>"),
    ("lf cachex sim", "Simulate Cachex", "lf cachex sim"),
    ("lf motorola read", "Read Motorola", "lf motorola read"),
    ("lf motorola clone", "Clone Motorola", "lf motorola clone <hex>"),
    ("lf motorola sim", "Simulate Motorola", "lf motorola sim"),
    ("lf paj read", "Read Paj", "lf paj read"),
    ("lf paj clone", "Clone Paj", "lf paj clone <hex>"),
    ("lf paj sim", "Simulate Paj", "lf paj sim"),
    ("lf gallagher read", "Read Gallagher", "lf gallagher read"),
    ("lf gallagher clone", "Clone Gallagher", "lf gallagher clone <hex>"),
    ("lf gallagher sim", "Simulate Gallagher", "lf gallagher sim"),
    ("lf datamax read", "Read Datamax", "lf datamax read"),
    ("lf datamax clone", "Clone Datamax", "lf datamax clone <hex>"),
    ("lf datamax sim", "Simulate Datamax", "lf datamax sim"),
    # ---- HF ----------------------------------------------------------------
    ("hf search", "Identify HF tag", "hf search"),
    ("hf read", "Read HF tag", "hf read"),
    ("hf write", "Write HF tag", "hf write"),
    ("hf sim", "Simulate HF from buffer", "hf sim"),
    ("hf snoop", "Sniff HF traffic", "hf snoop"),
    ("hf sniff", "Continuous HF sniff", "hf sniff"),
    ("hf list", "List HF trace", "hf list <protocol>"),
    ("hf report", "HF field report", "hf report"),
    ("hf 14a configure", "Configure ISO14443-3A", "hf 14a configure [options]"),
    ("hf 14a reader", "Detect & decode ISO14443A tag", "hf 14a reader [a|b]"),
    ("hf 14a read", "Read MIFARE Classic blocks", "hf 14a read"),
    ("hf 14a dump", "Dump MIFARE Classic", "hf 14a dump"),
    ("hf 14a restore", "Restore dump to magic tag", "hf 14a restore <file>"),
    ("hf 14a raw", "Send raw ISO14443A bits", "hf 14a raw [-c] [-p] <hex>"),
    ("hf 14a apdu", "Send ISO7816-4 APDU", "hf 14a apdu <hex>"),
    ("hf 14a select", "Select AID", "hf 14a select <aid-hex>"),
    ("hf 14a sim", "Simulate ISO14443A tag", "hf 14a sim <uid>"),
    ("hf 14a setuid", "Set UID (magic generation tag)", "hf 14a setuid <uid-hex>"),
    ("hf 14a csetuid", "Set UID via Chinese backdoor", "hf 14a csetuid <uid>"),
    ("hf 14a chk", "Check key candidates", "hf 14a chk -f <keys>"),
    ("hf 14a data", "Transfer block data", "hf 14a data <mode>"),
    ("hf 14a info", "ISO14443A tag info", "hf 14a info"),
    ("hf 14a gen", "Generate emulator data", "hf 14a gen"),
    ("hf 14a sniff", "Sniff ISO14443A", "hf 14a sniff"),
    ("hf 14a eval", "Evaluate ISO14443A timing", "hf 14a eval"),
    ("hf 14b reader", "Detect ISO14443B tag", "hf 14b reader"),
    ("hf 14b raw", "Send raw ISO14443B bits", "hf 14b raw <hex>"),
    ("hf 14b sim", "Simulate ISO14443B", "hf 14b sim"),
    ("hf 14b config", "ISO14443B config", "hf 14b config"),
    ("hf 14b info", "ISO14443B info", "hf 14b info"),
    ("hf legic reader", "Read Legic MIFARE", "hf legic reader"),
    ("hf legic read", "Read Legic memory", "hf legic read <addr> <len>"),
    ("hf legic write", "Write Legic memory", "hf legic write <addr> <data>"),
    ("hf legic dump", "Dump Legic tag", "hf legic dump"),
    ("hf legic restore", "Restore Legic dump", "hf legic restore <file>"),
    ("hf legic sim", "Simulate Legic", "hf legic sim"),
    ("hf legic info", "Legic info", "hf legic info"),
    ("hf legic raw", "Raw Legic command", "hf legic raw <hex>"),
    ("hf legic cfg", "Legic config", "hf legic cfg"),
    ("hf legic size", "Legic memory size", "hf legic size"),
    ("hf felica reader", "Read FeliCa tag", "hf felica reader"),
    ("hf felica raw", "Raw FeliCa command", "hf felica raw <hex>"),
    ("hf felica sim", "Simulate FeliCa", "hf felica sim"),
    ("hf felica snoop", "Sniff FeliCa", "hf felica snoop"),
    ("hf felica reload", "Reload FeliCa emulator", "hf felica reload"),
    ("hf felica dump", "Dump FeliCa services", "hf felica dump"),
    ("hf felica list", "List FeliCa trace", "hf felica list"),
    ("hf felica info", "FeliCa info", "hf felica info"),
    ("hf iclass reader", "Read iCLASS tag", "hf iclass reader"),
    ("hf iclass read", "Read iCLASS page", "hf iclass read <page> <key>"),
    ("hf iclass write", "Write iCLASS page", "hf iclass write <page> <data>"),
    ("hf iclass dump", "Dump iCLASS", "hf iclass dump"),
    ("hf iclass restore", "Restore iCLASS dump", "hf iclass restore <file>"),
    ("hf iclass clone", "Clone iCLASS", "hf iclass clone"),
    ("hf iclass sim", "Simulate iCLASS", "hf iclass sim"),
    ("hf iclass chk", "Check iCLASS keys", "hf iclass chk"),
    ("hf iclass elite", "iCLASS elite key derivation", "hf iclass elite"),
    ("hf iclass loclass", "LoClass attack suite", "hf iclass loclass"),
    ("hf iclass managekeys", "Manage iCLASS key file", "hf iclass managekeys"),
    ("hf iclass info", "iCLASS info", "hf iclass info"),
    ("hf iclass auxauth", "Auxiliary authentication", "hf iclass auxauth"),
    ("hf iclass config", "iCLASS config", "hf iclass config"),
    ("hf iclass encrypt", "Encrypt iCLASS data", "hf iclass encrypt"),
    ("hf iclass decrypt", "Decrypt iCLASS data", "hf iclass decrypt"),
    ("hf iclass selftest", "iCLASS self-test", "hf iclass selftest"),
    ("hf iclass calibrate", "Calibrate iCLASS timings", "hf iclass calibrate"),
    ("hf iclass fuse", "Fuse iCLASS config bits", "hf iclass fuse"),
    ("hf iclass recover", "Recover corrupted iCLASS dump", "hf iclass recover"),
    ("hf iclass dumpkeys", "Dump iCLASS keys", "hf iclass dumpkeys"),
    ("hf iclass setkey", "Set iCLASS key", "hf iclass setkey"),
    ("hf epa cnonce", "ePassport get challenge nonce", "hf epa cnonce"),
    ("hf epa finonce", "ePassport finish nonce", "hf epa finonce"),
    ("hf epa mutualauth", "ePassport mutual authentication", "hf epa mutualauth"),
    ("hf epa generalauth", "ePassport general authentication", "hf epa generalauth"),
    ("hf epa readbinary", "Read ePassport EF binary", "hf epa readbinary <offset> <len>"),
    ("hf epa challenges", "ePassport challenge tests", "hf epa challenges"),
    ("hf epa info", "ePassport info", "hf epa info"),
    ("hf csnp reader", "Read CIS (China ID) tag", "hf csnp reader"),
    ("hf csnp dump", "Dump CIS tag", "hf csnp dump"),
    ("hf csnp info", "CIS info", "hf csnp info"),
    ("hf csnp raw", "Raw CIS command", "hf csnp raw <hex>"),
    ("hf csnp sim", "Simulate CIS", "hf csnp sim"),
    ("hf csnp chk", "CIS key check", "hf csnp chk"),
    ("hf csnp gen", "Generate CIS emulator", "hf csnp gen"),
    ("hf 15 reader", "Read ISO15693 tag", "hf 15 reader"),
    ("hf 15 read", "Read ISO15693 block", "hf 15 read <block>"),
    ("hf 15 write", "Write ISO15693 block", "hf 15 write <block> <data>"),
    ("hf 15 dump", "Dump ISO15693", "hf 15 dump"),
    ("hf 15 restore", "Restore ISO15693 dump", "hf 15 restore <file>"),
    ("hf 15 sim", "Simulate ISO15693", "hf 15 sim"),
    ("hf 15 info", "ISO15693 info", "hf 15 info"),
    ("hf 15 raw", "Raw ISO15693 command", "hf 15 raw <hex>"),
    ("hf 15 config", "ISO15693 config", "hf 15 config"),
    ("hf 15 select", "Select ISO15693", "hf 15 select"),
    ("hf 15 reset", "Reset ISO15693", "hf 15 reset"),
    ("hf iso15693 reader", "Read ISO15693 (alias)", "hf iso15693 reader"),
    ("hf iso15693 dump", "Dump ISO15693 (alias)", "hf iso15693 dump"),
    ("hf ntag reader", "Read NTAG/Ultralight", "hf ntag reader"),
    ("hf ntag dump", "Dump NTAG", "hf ntag dump"),
    ("hf ntag save", "Save NTAG dump", "hf ntag save <file>"),
    ("hf ntag restore", "Restore NTAG dump", "hf ntag restore <file>"),
    ("hf ntag write", "Write NTAG page", "hf ntag write <page> <hex4>"),
    ("hf ntag chkpwd", "Check NTAG password", "hf ntag chkpwd <pwd>"),
    ("hf ntag pwd", "Authenticate NTAG password", "hf ntag pwd <pwd>"),
    ("hf ntag changepwd", "Change NTAG password", "hf ntag changepwd <old> <new>"),
    ("hf ntag lockdown", "NTAG PWD/PACK lockdown", "hf ntag lockdown"),
    ("hf ntag serialno", "NTAG serial number", "hf ntag serialno"),
    ("hf ntag getlc", "Get NTAG lifecycle", "hf ntag getlc"),
    ("hf ntag info", "NTAG info", "hf ntag info"),
    ("hf ntag raw", "Raw NTAG command", "hf ntag raw <hex>"),
    ("hf ntag format", "Format NTAG", "hf ntag format"),
    ("hf ntag authenticate", "NTAG authenticate", "hf ntag authenticate"),
    ("hf ntag getversion", "NTAG GET_VERSION", "hf ntag getversion"),
    ("hf ntag setuid", "Set NTAG UID (magic)", "hf ntag setuid <uid>"),
    ("hf ntag csetuid", "Magic backdoor setuid", "hf ntag csetuid <uid>"),
    ("hf ntag acl", "NTAG ACL helpers", "hf ntag acl"),
    ("hf ntag counter", "NTAG counter", "hf ntag counter"),
    ("hf ntag signature", "NTAG ECDSA signature", "hf ntag signature"),
    ("hf ntag mirror", "NTAG mirror page", "hf ntag mirror"),
    ("hf ntag switchuser", "Switch user memory window", "hf ntag switchuser"),
    ("hf ntag cc", "Read capability container", "hf ntag cc"),
    ("hf ntag ndef", "Decode NDEF", "hf ntag ndef"),
    ("hf ntag clean", "Clean NTAG", "hf ntag clean"),
    ("hf mydem reader", "Read MY-MINI/MY-DEM", "hf mydem reader"),
    ("hf mydem read", "Read MY-DEM block", "hf mydem read <block>"),
    ("hf mydem write", "Write MY-DEM block", "hf mydem write <block> <data>"),
    ("hf mydem dump", "Dump MY-DEM", "hf mydem dump"),
    ("hf mydem info", "MY-DEM info", "hf mydem info"),
    ("hf zos reader", "Read ZOS transit tag", "hf zos reader"),
    ("hf zos sim", "Simulate ZOS", "hf zos sim"),
    ("hf zos info", "ZOS info", "hf zos info"),
    ("hf st26sn reader", "Read ST26SN-DUAL interface", "hf st26sn reader"),
    ("hf cipufidaux", "CPU card FIDO helper", "hf cipufidaux"),
    ("hf i14443cr", "ISO14443-4 CR helper", "hf i14443cr"),
    ("hf eml_read", "Read EML emulator file", "hf eml_read <file>"),
    ("hf eml_write", "Write EML emulator file", "hf eml_write <file>"),
    # ---- MIFARE umbrella -----------------------------------------------------
    ("mf key", "Manage MIFARE key dictionaries", "mf key [add|list|wipe|search]"),
    ("mf autopwn", "Automated MIFARE Classic recovery", "mf autopwn [-s uid] [-k key]"),
    ("mf snap", "Grab all readable blocks quickly", "mf snap"),
    ("mf nested", "Nested key recovery attack", "mf nested"),
    ("mf hardnested", "Hardnested key recovery attack", "mf hardnested"),
    ("mf darkside", "Darkside static-nonce attack", "mf darkside"),
    ("mf forgedump", "Forge a MIFARE dump", "mf forgedump"),
    ("mf chkkeys", "Check dictionary keys vs sectors", "mf chkkeys"),
    ("mf setdir", "Set key directory", "mf setdir <path>"),
    ("mf list", "List keys in memory", "mf list"),
    ("mf keycache", "Show recovered key cache", "mf keycache"),
    ("mf swap", "Swap two blocks", "mf swap"),
    ("mf unlock", "Unlock sector trailer", "mf unlock"),
    ("mf gen", "Generate emulator data", "mf gen"),
    ("mf eml", "EML <-> bin converters", "mf eml"),
    ("mf bin", "Bin file helpers", "mf bin"),
    ("mf save", "Save dump", "mf save <file>"),
    ("mf load", "Load dump", "mf load <file>"),
    ("mf info", "MIFARE info", "mf info"),
    ("mf restdef", "Restore factory defaults", "mf restdef"),
    ("mf value", "Value block helpers", "mf value"),
    ("mf incdec", "Increment/decrement value", "mf incdec"),
    ("mf transfer", "Transfer value", "mf transfer"),
    ("mf store", "Store value", "mf store"),
    ("mf halt", "Halt tag", "mf halt"),
    ("mf auth", "Authenticate sector", "mf auth <A|B> <sector> <key>"),
    ("mf reader", "MIFARE reader mode", "mf reader"),
    ("mf sim", "MIFARE simulation", "mf sim"),
    ("mf snoop", "MIFARE sniffer", "mf snoop"),
    ("mf sniff", "MIFARE sniff mode", "mf sniff"),
    ("mf dump", "MIFARE dump", "mf dump"),
    ("mf restore", "MIFARE restore", "mf restore"),
    ("mf wipe", "MIFARE wipe", "mf wipe"),
    ("mf format", "MIFARE format", "mf format"),
    ("mf clone", "MIFARE clone", "mf clone"),
    ("mf raw", "Raw MIFARE command", "mf raw <hex>"),
    ("mf recover", "MIFARE recovery", "mf recover"),
    ("mf brute", "MIFARE brute force", "mf brute"),
    # ---- DESFire (mfdes) ------------------------------------------------------
    ("mfdes reader", "Read DESFire tag", "mfdes reader"),
    ("mfdes info", "DESFire info", "mfdes info"),
    ("mfdes format", "Format DESFire", "mfdes format"),
    ("mfdes dump", "Dump DESFire", "mfdes dump"),
    ("mfdes restore", "Restore DESFire", "mfdes restore <file>"),
    ("mfdes createapp", "Create application", "mfdes createapp <aid> <keyno>"),
    ("mfdes deleteapp", "Delete application", "mfdes deleteapp <aid>"),
    ("mfdes createfile", "Create file", "mfdes createfile <aid> <fid>"),
    ("mfdes deletefile", "Delete file", "mfdes deletefile <aid> <fid>"),
    ("mfdes readfile", "Read file", "mfdes readfile <aid> <fid>"),
    ("mfdes writefile", "Write file", "mfdes writefile <aid> <fid> <hex>"),
    ("mfdes changeksettings", "Change key settings", "mfdes changeksettings"),
    ("mfdes getfiles", "List files", "mfdes getfiles <aid>"),
    ("mfdes getappdetails", "Application details", "mfdes getappdetails <aid>"),
    ("mfdes changefilesettings", "Change file settings", "mfdes changefilesettings"),
    ("mfdes credit", "Credit value file", "mfdes credit <aid> <fid> <amount>"),
    ("mfdes debit", "Debit value file", "mfdes debit <aid> <fid> <amount>"),
    ("mfdes limitedcredit", "Limited credit", "mfdes limitedcredit"),
    ("mfdes limiteddebit", "Limited debit", "mfdes limiteddebit"),
    ("mfdes transfer", "Transfer transaction", "mfdes transfer"),
    ("mfdes commit", "Commit transaction", "mfdes commit"),
    ("mfdes rollback", "Rollback transaction", "mfdes rollback"),
    ("mfdes chpk", "Change key", "mfdes chpk <keyno> <newkey>"),
    ("mfdes raw", "Raw DESFire command", "mfdes raw <hex>"),
    ("mfdes auth", "Authenticate", "mfdes auth <keyno> <key>"),
    ("mfdes chk", "Check keys", "mfdes chk"),
    ("mfdes gen", "Generate emulator", "mfdes gen"),
    ("mfdes sim", "Simulate DESFire", "mfdes sim"),
    ("mfdes snoop", "Sniff DESFire", "mfdes snoop"),
    ("mfdes list", "List DESFire trace", "mfdes list"),
    ("mfdes reload", "Reload emulator", "mfdes reload"),
    ("mfdes wipe", "Wipe DESFire", "mfdes wipe"),
    ("mfdes crack", "Crack DESFire keys", "mfdes crack"),
    ("mfdes brutesearch", "Brute-force search", "mfdes brutesearch"),
    ("mfdes managekeys", "Manage key file", "mfdes managekeys"),
    ("mfdes getversion", "Get version", "mfdes getversion"),
    ("mfdes free", "Free memory info", "mfdes free"),
    ("mfdes storage", "Storage info", "mfdes storage"),
    ("mfdes keysettings", "Key settings", "mfdes keysettings"),
    ("mfdes removedefaultkey", "Remove default key", "mfdes removedefaultkey"),
    ("mfdes setprofile", "Set profile", "mfdes setprofile"),
    ("mfdes changecpuhash", "Change CPU hash", "mfdes changecpuhash"),
    ("mfdes getisoapp", "Get ISO app", "mfdes getisoapp"),
    ("mfdes ppce", "PPCE helpers", "mfdes ppce"),
    ("mfdes cycle", "Cycle settings", "mfdes cycle"),
    ("mfdes help", "DESFire help", "mfdes help"),
    # ---- FeliCa umbrella -------------------------------------------------------
    ("felica reader", "Read FeliCa (alias)", "felica reader"),
    ("felica dump", "Dump FeliCa (alias)", "felica dump"),
    ("felica raw", "Raw FeliCa (alias)", "felica raw <hex>"),
    ("felica sim", "Simulate FeliCa (alias)", "felica sim"),
    ("felica snoop", "Sniff FeliCa (alias)", "felica snoop"),
    ("felica reload", "Reload FeliCa emulator", "felica reload"),
    ("felica list", "List FeliCa trace", "felica list"),
    ("felica info", "FeliCa info", "felica info"),
    ("felica authenticate", "FeliCa authentication", "felica authenticate"),
    ("felica readsvc", "Read service", "felica readsvc"),
    ("felica writesvc", "Write service", "felica writesvc"),
    ("felica poll", "Poll FeliCa", "felica poll"),
    ("felica request", "Request system code", "felica request"),
    ("felica searchservice", "Search services", "felica searchservice"),
    ("felica searchsystem", "Search systems", "felica searchsystem"),
    ("felica setup", "Setup emulator", "felica setup"),
    ("felica crack", "Crack FeliCa keys", "felica crack"),
    ("felica chk", "Check FeliCa keys", "felica chk"),
    ("felica gen", "Generate emulator", "felica gen"),
    ("felica save", "Save FeliCa dump", "felica save"),
    ("felica load", "Load FeliCa dump", "felica load"),
    ("felica wipe", "Wipe FeliCa emulator", "felica wipe"),
    ("felica restore", "Restore FeliCa emulator", "felica restore"),
)


def static_catalogue() -> list[Pm3Command]:
    """Build the built-in fallback command catalogue (deduplicated)."""
    cmds: list[Pm3Command] = []
    seen: set[str] = set()
    for name, desc, usage in _RAW:
        if name in seen:
            continue
        seen.add(name)
        cmds.append(
            Pm3Command(
                name=name,
                description=desc,
                usage=usage,
                section=name.split(maxsplit=1)[0].lower(),
                danger=classify_danger(name),
            )
        )
    return sorted(cmds, key=lambda c: c.name)


# ---------------------------------------------------------------------------
# Catalogue provider
# ---------------------------------------------------------------------------

_CACHE_FILE_NAME: Final[str] = "commands.json"


class CommandCatalogue:
    """Provides the command list: live-discovered, cached, or static."""

    def __init__(self, cache_dir: Path | None = None) -> None:
        self._commands: list[Pm3Command] = []
        self._source: str = "static"
        self._cache_path: Path = cache_dir or Path.home() / ".cache" / "pm3tui"
        try:
            self._cache_path.mkdir(parents=True, exist_ok=True)
        except OSError:
            self._cache_path = Path.cwd()

    # -- accessors -----------------------------------------------------------
    @property
    def commands(self) -> list[Pm3Command]:
        if not self._commands:
            self.reload()
        return self._commands

    @property
    def source(self) -> str:
        return self._source

    def reload(self) -> None:
        """Load disk cache, falling back to the static catalogue."""
        loaded = self._load_cache()
        if loaded:
            self._commands = loaded
            self._source = "cache"
            log.debug("Loaded %d cached commands", len(loaded))
            return
        self._commands = static_catalogue()
        self._source = "static"

    def update_from_help(self, help_text: str) -> int:
        """Ingest live ``help`` output; merge over static so nothing is lost."""
        try:
            live = parse_help(help_text)
        except Exception:  # noqa: BLE001
            log.exception("Failed to parse live help output")
            return 0
        if not live:
            log.warning("Live help produced no commands; keeping existing list")
            return 0
        merged: dict[str, Pm3Command] = {c.name: c for c in static_catalogue()}
        for cmd in live:
            base = merged.get(cmd.name)
            if base is not None:
                cmd.usage = cmd.usage or base.usage
                cmd.description = cmd.description or base.description
            merged[cmd.name] = cmd
        self._commands = sorted(merged.values(), key=lambda c: c.name)
        self._source = "live"
        self._save_cache()
        log.info("Command catalogue refreshed from client: %d commands", len(self._commands))
        return len(self._commands)

    def categories(self) -> dict[str, list[Pm3Command]]:
        """Group commands by coarse category, sorted."""
        groups: dict[str, list[Pm3Command]] = {}
        for cmd in self.commands:
            groups.setdefault(cmd.category, []).append(cmd)
        return dict(sorted(groups.items()))

    def search(self, needle: str, limit: int = 200) -> list[Pm3Command]:
        """Ranked substring search across names and descriptions."""
        needle = needle.strip().lower()
        if not needle:
            return self.commands[:limit]
        scored: list[tuple[int, Pm3Command]] = []
        for cmd in self.commands:
            score = 0
            name = cmd.name.lower()
            if name == needle:
                score += 100
            elif name.startswith(needle):
                score += 50
            elif needle in name:
                score += 20
            if needle in cmd.description.lower():
                score += 5
            if score:
                scored.append((score, cmd))
        scored.sort(key=lambda t: (-t[0], t[1].name))
        return [c for _, c in scored[:limit]]

    def find(self, name: str) -> Pm3Command | None:
        """Exact match lookup."""
        lowered = " ".join(name.strip().lower().split())
        for cmd in self.commands:
            if cmd.name.lower() == lowered:
                return cmd
        return None

    # -- cache ---------------------------------------------------------------
    def _cache_file(self) -> Path:
        return self._cache_path / _CACHE_FILE_NAME

    def _load_cache(self) -> list[Pm3Command]:
        path = self._cache_file()
        if not path.is_file():
            return []
        try:
            raw: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
            items: Sequence[Any] = raw.get("commands", [])
            out: list[Pm3Command] = []
            for item in items:
                if not isinstance(item, dict):
                    continue
                try:
                    out.append(Pm3Command(**item))
                except TypeError:
                    continue
            return out
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            log.warning("Could not load command cache: %s", exc)
            return []

    def _save_cache(self) -> None:
        try:
            payload = {
                "updated": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "commands": [asdict(c) for c in self._commands],
            }
            self._cache_file().write_text(
                json.dumps(payload, indent=1), encoding="utf-8"
            )
        except OSError as exc:
            log.warning("Could not save command cache: %s", exc)


def is_dangerous(command: str) -> bool:
    """True when the command line contains a mutating verb (high danger)."""
    return classify_danger(command) == "high"
