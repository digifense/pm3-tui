"""pm3tui - a lightweight Textual TUI for the Proxmark3 Easy.

Tabs
----
* **Console**  - free-form command console (multi-line batch, history file)
* **Commands** - full searchable catalogue of every proxmark3 command with
  danger classification and confirmation gates for mutating commands
* **Scan**     - guided tag scanning; results can be stored to the vault
* **Vault**    - encrypted card store management
* **Settings** - device path/port, timeouts, MCP server toggle & token

The app never blocks the UI: all device work runs in asyncio tasks and output
streams into the console widget line-by-line.
"""

from __future__ import annotations

import logging
import shlex
from dataclasses import asdict
from pathlib import Path
from typing import Final

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.reactive import reactive
from textual.timer import Timer
from textual.widgets import (
    Button,
    Checkbox,
    Footer,
    Header,
    Input,
    Label,
    Static,
    TabbedContent,
    TabPane,
)

from .commands import CommandCatalogue, Pm3Command, classify_danger
from .config import ConfigManager
from .device import ProxmarkDevice, RunResult, extract_tag_type, extract_uid
from .dialogs import (
    CardEditScreen,
    ConfirmScreen,
    PassphraseSetScreen,
    PromptScreen,
)
from .mcp_server import McpServerManager
from .vault import CardRecord, CardVault, VaultError, VaultLockedError
from .widgets import CommandBrowser, CommandRunner, OutputLog, StatusBar, VaultTable

log: logging.Logger = logging.getLogger(__name__)

WELCOME: Final[str] = (
    "pm3tui ready. Pick a tab, or press Ctrl+K for the command palette. "
    "Connect the Proxmark3 and use 'hw ping' / Scan."
)


class Pm3TuiApp(App[None]):
    """Main application."""

    TITLE: str = "Proxmark3 Easy TUI"
    CSS_PATH: str = "app.tcss"

    BINDINGS: Final[list[Binding]] = [
        Binding("ctrl+k", "command_palette", "Palette", show=True),
        Binding("ctrl+l", "clear_console", "Clear log"),
        Binding("ctrl+c", "abort_or_quit", "Abort/Quit", priority=True),
        Binding("ctrl+s", "save_scan", "Save scan to vault"),
        Binding("f5", "refresh_commands", "Refresh catalogue"),
        Binding("f9", "toggle_mcp", "Toggle MCP"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.config: ConfigManager = ConfigManager()
        self.device: ProxmarkDevice = ProxmarkDevice(
            binary=self.config.data.pm3_binary,
            port=self.config.data.pm3_port,
            timeout=self.config.data.command_timeout,
        )
        self.catalogue: CommandCatalogue = CommandCatalogue()
        self.vault: CardVault = CardVault(Path(self.config.data.vault_path))
        self.mcp: McpServerManager = McpServerManager(self)
        self._last_scan_output: str = ""
        self._status_timer: Timer | None = None

    # ------------------------------------------------------------------ UI
    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with TabbedContent(initial="tab-console"):
            with TabPane("Console", id="tab-console"):
                with Vertical():
                    yield OutputLog(id="console")
                    with Horizontal(id="console-row"):
                        yield Input(placeholder="proxmark3 command… (Enter to run)", id="console-input")
                        yield Button("Run", id="console-run", variant="success")
            with TabPane("Commands", id="tab-commands"):
                with Horizontal():
                    with Vertical(id="cmd-left"):
                        yield Input(placeholder="filter commands…", id="cmd-filter")
                        yield CommandBrowser(self.catalogue, id="cmd-browser")
                    with Vertical(id="cmd-right"):
                        yield CommandRunner(id="cmd-runner")
                        yield OutputLog(id="cmd-log")
            with TabPane("Scan", id="tab-scan"):
                with Vertical():
                    yield Static(Text("Guided scans", style="bold"))
                    with Horizontal(id="scan-buttons"):
                        yield Button("HF search", id="scan-hf", variant="primary")
                        yield Button("LF search", id="scan-lf", variant="primary")
                        yield Button("MIFARE read", id="scan-mf", variant="warning")
                        yield Button("NTAG dump", id="scan-ntag", variant="warning")
                        yield Button("DESFire info", id="scan-desfire", variant="warning")
                        yield Button("FeliCa reader", id="scan-felica", variant="warning")
                        yield Button("Detect port", id="scan-detect", variant="default")
                    yield OutputLog(id="scan-log")
            with TabPane("Vault", id="tab-vault"):
                with Vertical():
                    with Horizontal(id="vault-bar"):
                        yield Button("Unlock", id="v-unlock", variant="primary")
                        yield Button("Lock", id="v-lock", variant="default")
                        yield Button("New card", id="v-new", variant="success")
                        yield Button("Export JSON", id="v-export", variant="warning")
                        yield Button("Change passphrase", id="v-chpp", variant="default")
                        yield Input(placeholder="search cards…", id="v-search")
                    yield VaultTable(id="v-table")
            with TabPane("Settings", id="tab-settings"):
                yield self._compose_settings()
        yield StatusBar(id="statusbar")
        yield Footer()

    @staticmethod
    def _compose_settings() -> ComposeResult:
        yield Vertical(
            Horizontal(Label("proxmark3 binary:"), Input(id="s-binary")),
            Horizontal(
                Label("Serial port:"), Input(id="s-port"), Button("Detect", id="s-detect")
            ),
            Horizontal(Label("Timeout (s):"), Input(id="s-timeout")),
            Vertical(
                Static(Text("MCP server (for AI agents)", style="bold cyan")),
                Checkbox("Enable MCP server", id="s-mcp-enabled"),
                Label("Host:"), Input(id="s-mcp-host"),
                Label("Port:"), Input(id="s-mcp-port"),
                Label("Bearer token (auth required):"),
                Input(id="s-mcp-token"),
                Checkbox("Allow dangerous/mutating commands via MCP", id="s-mcp-danger"),
                id="s-mcp-box",
            ),
            Horizontal(Button("Save settings", id="s-save", variant="success"),
                       Static("", id="s-status")),
            id="settings-form",
        )

    def on_mount(self) -> None:
        try:
            log.info("pm3tui starting (config=%s)", self.config.path)
            # populate settings widgets from live config
            d = self.config.data
            self.query_one("#s-binary", Input).value = d.pm3_binary
            self.query_one("#s-port", Input).value = d.pm3_port
            self.query_one("#s-timeout", Input).value = str(d.command_timeout)
            self.query_one("#s-mcp-enabled", Checkbox).value = d.mcp_enabled
            self.query_one("#s-mcp-host", Input).value = d.mcp_host
            self.query_one("#s-mcp-port", Input).value = str(d.mcp_port)
            self.query_one("#s-mcp-token", Input).value = d.mcp_token or "(auto-generated when enabled)"
            self.query_one("#s-mcp-danger", Checkbox).value = d.mcp_allow_dangerous
            console = self.query_one("#console", OutputLog)
            console.append(WELCOME)
            if self.vault.initialised and not self.vault.unlock_from_keyring():
                console.append("Vault present but locked - unlock it in the Vault tab.")
            elif not self.vault.initialised:
                console.append("No vault yet. Create one from the Vault tab (Unlock → Create).")
            self.refresh_vault_table()
            self.update_status()
            self._status_timer = self.set_interval(2.0, self.update_status)
            if self.config.data.mcp_enabled:
                self.apply_mcp()
            self.ping_device(silent=True)
        except Exception:  # noqa: BLE001
            log.exception("Startup failed")
            self.notify("Startup error - see log file", severity="error")

    def on_unmount(self) -> None:
        try:
            if self._status_timer:
                self._status_timer.stop()
            self.mcp.stop()
        except Exception:
            log.exception("Shutdown cleanup failed")

    # ---------------------------------------------------------------- status
    def update_status(self) -> None:
        try:
            bar = self.query_one("#statusbar", StatusBar)
            port = self.device.resolved_port()
            bar.device = port or "not detected"
            bar.busy = f"busy: {self.device.current_command}" if self.device.busy else ""
            bar.vault = ("none" if not self.vault.initialised
                         else "unlocked" if not self.vault.locked else "locked")
            bar.mcp = f"http://{self.config.data.mcp_host}:{self.config.data.mcp_port}" if self.mcp.running else "off"
            bar.catalogue = f"{len(self.catalogue.commands)} cmds ({self.catalogue.source})"
        except Exception:
            log.debug("status update race during shutdown", exc_info=True)

    # ------------------------------------------------------------ console
    @on(Input.Submitted, "#console-input")
    @on(Button.Pressed, "#console-run")
    def _console_submit(self) -> None:
        try:
            inp = self.query_one("#console-input", Input)
            cmd = inp.value.strip()
            inp.value = ""
        except Exception:
            return
        if cmd:
            self.run_command(cmd)

    def run_command(self, command: str) -> None:
        """Entry point for any user-initiated command (with danger gating)."""
        console = self.query_one("#console", OutputLog)
        console.append(f"$ {command}")
        level = classify_danger(command)
        if level == "high":
            self.confirm_and_run(command)
        else:
            self.execute(command)

    def confirm_and_run(self, command: str) -> None:
        def done(ok: bool | None) -> None:
            if ok:
                self.execute(command)
            else:
                self._append_all(f"(cancelled) {command}")

        self.push_screen(ConfirmScreen(command, "This writes to tags/device."), done)

    @work(exclusive=True, thread=False)
    async def execute(self, command: str) -> None:
        scan_log = self.query_one("#scan-log", OutputLog)
        cmd_log = self.query_one("#cmd-log", OutputLog)

        def stream(line: str) -> None:
            for widget in (scan_log, cmd_log):
                try:
                    widget.append(line)
                except Exception:  # noqa: BLE001
                    log.debug("stream append skipped", exc_info=True)

        result = await self.device.run(command, on_line=stream)
        self._finish(result)

    def _finish(self, result: RunResult) -> None:
        try:
            if result.error:
                self._append_all(f"!! {result.error}")
            elif result.timed_out:
                self._append_all("!! command timed out")
            self._append_all(f"-- done rc={result.exit_code} in {result.elapsed:.1f}s --")
            self._last_scan_output = result.output
            self.update_status()
            # Live catalogue refresh when the user ran a help command.
            first_token = result.command.split(maxsplit=1)[0].lower() if result.command else ""
            if first_token == "help" and result.output:
                n = self.catalogue.update_from_help(result.output)
                if n:
                    self._append_all(f"(catalogue refreshed from client: {n} commands)")
                    try:
                        self.query_one(CommandBrowser).refresh_list()
                    except Exception:  # noqa: BLE001
                        log.debug("browser refresh skipped", exc_info=True)
        except Exception:
            log.exception("_finish handling failed")

    def _append_all(self, text: str) -> None:
        for wid in ("#console", "#cmd-log", "#scan-log"):
            try:
                self.query_one(wid, OutputLog).append(text)
            except Exception:
                pass

    # ------------------------------------------------------------ commands tab
    @on(CommandBrowser.Selected)
    def _browser_selected(self, message: CommandBrowser.Selected) -> None:
        try:
            self.query_one(CommandRunner).show(message.command)
        except Exception:
            log.exception("show command detail failed")

    @on(Input.Changed, "#cmd-filter")
    def _filter_changed(self, event: Input.Changed) -> None:
        try:
            self.query_one(CommandBrowser).refresh_list(event.value)
        except Exception:
            log.exception("filter failed")

    @on(CommandRunner.RunRequested)
    def _runner_run(self, message: CommandRunner.RunRequested) -> None:
        self.switch_tab("tab-console")
        self.run_command(message.command)

    @on(CommandRunner.AbortRequested)
    def _runner_abort(self, message: CommandRunner.AbortRequested) -> None:
        self.abort_device()

    def action_refresh_commands(self) -> None:
        self.execute("help")

    # ---------------------------------------------------------------- scan
    @on(Button.Pressed, "#scan-hf")
    def _scan_hf(self) -> None:
        self.switch_tab("tab-scan")
        self.run_command("hf search")

    @on(Button.Pressed, "#scan-lf")
    def _scan_lf(self) -> None:
        self.switch_tab("tab-scan")
        self.run_command("lf search")

    @on(Button.Pressed, "#scan-mf")
    def _scan_mf(self) -> None:
        self.switch_tab("tab-scan")
        self.run_command("hf 14a read")

    @on(Button.Pressed, "#scan-ntag")
    def _scan_ntag(self) -> None:
        self.switch_tab("tab-scan")
        self.run_command("hf ntag dump")

    @on(Button.Pressed, "#scan-desfire")
    def _scan_desfire(self) -> None:
        self.switch_tab("tab-scan")
        self.run_command("mfdes reader")

    @on(Button.Pressed, "#scan-felica")
    def _scan_felica(self) -> None:
        self.switch_tab("tab-scan")
        self.run_command("hf felica reader")

    @on(Button.Pressed, "#scan-detect")
    def _detect_ports(self) -> None:
        ports = ProxmarkDevice.detect_ports()
        msg = "Detected: " + (", ".join(ports) if ports else "no serial devices")
        self._append_all(msg)
        self.notify(msg)

    def action_save_scan(self) -> None:
        if not self._last_scan_output:
            self.notify("Nothing scanned yet", severity="warning")
            return
        uid = extract_uid(self._last_scan_output)
        ttype = extract_tag_type(self._last_scan_output)
        rec = CardRecord(id=CardRecord.new_id(), name=f"card {uid or 'unknown'}",
                         uid=uid, tag_type=ttype, raw_output=self._last_scan_output[:20000])
        self.edit_card(rec, saved=True)

    # ---------------------------------------------------------------- vault
    @on(Button.Pressed, "#v-unlock")
    def _vault_unlock(self) -> None:
        if not self.vault.initialised:
            self.push_screen(PassphraseSetScreen(), self._vault_created)
            return
        if self.vault.unlock_from_keyring():
            self.refresh_vault_table()
            self.notify("Vault unlocked from keyring")
            return
        self.push_screen(PromptScreen("Vault passphrase", secret=True), self._vault_prompted)

    def _vault_created(self, pp: str | None) -> None:
        if not pp:
            return
        try:
            self.vault.initialise(pp)
            self.vault.save_key_to_keyring(pp)
            self.refresh_vault_table()
            self.notify("Vault created & unlocked", severity="information")
        except VaultError as exc:
            self.notify(str(exc), severity="error")

    def _vault_prompted(self, pp: str | None) -> None:
        if not pp:
            return
        try:
            if self.vault.unlock(pp):
                self.refresh_vault_table()
                self.notify("Vault unlocked")
            else:
                self.notify("Wrong passphrase", severity="error")
        except VaultError as exc:
            self.notify(str(exc), severity="error")

    @on(Button.Pressed, "#v-lock")
    def _vault_lock(self) -> None:
        self.vault.lock()
        self.refresh_vault_table()
        self.notify("Vault locked")

    @on(Button.Pressed, "#v-new")
    def _vault_new(self) -> None:
        if self.vault.locked:
            self.notify("Unlock the vault first", severity="warning")
            return
        self.edit_card(None, saved=True)

    def edit_card(self, record: CardRecord | None, saved: bool) -> None:
        if self.vault.locked:
            self.notify("Vault is locked", severity="warning")
            return

        def done(rec: CardRecord | None) -> None:
            if rec is None:
                return
            try:
                if self.vault.get(rec.id) is not None:
                    self.vault.update(rec)
                else:
                    self.vault.add(rec)
                self.refresh_vault_table()
                self.notify(f"Saved '{rec.name}' to encrypted vault")
            except (VaultError, VaultLockedError) as exc:
                self.notify(str(exc), severity="error")

        self.push_screen(CardEditScreen(record), done)

    @on(Button.Pressed, "#v-export")
    def _vault_export(self) -> None:
        if self.vault.locked:
            self.notify("Unlock the vault first", severity="warning")
            return

        def done(path: str | None) -> None:
            if not path:
                return
            try:
                dest = self.vault.export_decrypted(Path(path).expanduser())
                self.notify(f"Exported plaintext to {dest} - protect/delete it!", severity="warning")
            except VaultError as exc:
                self.notify(str(exc), severity="error")

        self.push_screen(PromptScreen("Export path (e.g. ~/cards.json)",
                                      placeholder=str(Path.home() / "cards.json")), done)

    @on(Button.Pressed, "#v-chpp")
    def _vault_chpp(self) -> None:
        def after_new(new: str | None) -> None:
            def after_old(old: str | None) -> None:
                if not old or not new:
                    return
                try:
                    if self.vault.change_passphrase(old, new):
                        self.notify("Passphrase changed")
                    else:
                        self.notify("Old passphrase wrong", severity="error")
                except VaultError as exc:
                    self.notify(str(exc), severity="error")

            self.push_screen(PromptScreen("Current passphrase", secret=True), after_old)

        self.push_screen(PromptScreen("New passphrase (min 8 chars)", secret=True), after_new)

    @on(VaultTable.CardSelected)
    def _card_selected(self, message: VaultTable.CardSelected) -> None:
        self.edit_card(message.record, saved=False)

    @on(VaultTable.DeleteRequested)
    def _card_delete(self, message: VaultTable.DeleteRequested) -> None:
        try:
            if self.vault.delete(message.record_id):
                self.refresh_vault_table()
                self.notify("Card deleted")
        except (VaultError, VaultLockedError) as exc:
            self.notify(str(exc), severity="error")

    @on(Input.Submitted, "#v-search")
    def _vault_search(self, event: Input.Submitted) -> None:
        self.refresh_vault_table(event.value)

    def refresh_vault_table(self, needle: str = "") -> None:
        try:
            table = self.query_one("#v-table", VaultTable)
            table.populate([] if self.vault.locked else self.vault.search(needle))
        except Exception:
            log.debug("vault table refresh skipped", exc_info=True)
        self.update_status()

    # ------------------------------------------------------------- settings
    @on(Button.Pressed, "#s-save")
    def _settings_save(self) -> None:
        try:
            d = self.config.data
            d.pm3_binary = self.query_one("#s-binary", Input).value.strip() or "/opt/proxmark3/client/proxmark3"
            d.pm3_port = self.query_one("#s-port", Input).value.strip() or "auto"
            try:
                d.command_timeout = max(5.0, min(3600.0, float(self.query_one("#s-timeout", Input).value)))
            except ValueError:
                pass
            d.mcp_enabled = self.query_one("#s-mcp-enabled", Checkbox).value
            d.mcp_host = self.query_one("#s-mcp-host", Input).value.strip() or "127.0.0.1"
            try:
                d.mcp_port = max(1, min(65535, int(self.query_one("#s-mcp-port", Input).value)))
            except ValueError:
                pass
            d.mcp_token = self.query_one("#s-mcp-token", Input).value.strip()
            d.mcp_allow_dangerous = self.query_one("#s-mcp-danger", Checkbox).value
            self.config.save()
            self.device.binary = d.pm3_binary
            self.device.port = d.pm3_port
            self.device.timeout = d.command_timeout
            self.apply_mcp()
            self.query_one("#s-status", Static).update("saved ✓")
            self.notify("Settings saved")
        except Exception as exc:  # noqa: BLE001
            log.exception("Settings save failed")
            self.notify(f"Could not save settings: {exc}", severity="error")

    @on(Button.Pressed, "#s-detect")
    def _settings_detect(self) -> None:
        ports = ProxmarkDevice.detect_ports()
        if ports:
            self.query_one("#s-port", Input).value = ports[0]
            self.notify(f"Using {ports[0]}")
        else:
            self.notify("No proxmark3 serial device found", severity="warning")

    def apply_mcp(self) -> None:
        d = self.config.data
        if d.mcp_enabled:
            ok = self.mcp.start(d.mcp_host, d.mcp_port, d.mcp_token, d.mcp_allow_dangerous)
            if ok and not d.mcp_token:
                d.mcp_token = self.mcp.token
                try:
                    self.config.save()
                except Exception:
                    log.exception("could not persist auto token")
            if not ok:
                self.notify(f"MCP failed: {self.mcp.last_error}", severity="error")
        else:
            self.mcp.stop()
        self.update_status()

    def action_toggle_mcp(self) -> None:
        self.config.data.mcp_enabled = not self.config.data.mcp_enabled
        try:
            self.config.save()
        except Exception:
            log.exception("config save failed")
        self.apply_mcp()
        self.notify(f"MCP {'enabled' if self.config.data.mcp_enabled else 'disabled'}")

    # -------------------------------------------------------------- actions
    def switch_tab(self, tab_id: str) -> None:
        try:
            tabs = self.query_one(TabbedContent)
            tabs.active = tab_id
        except Exception:
            log.debug("switch_tab skipped", exc_info=True)

    def abort_device(self) -> None:
        @work(exclusive=True)
        async def _abort() -> None:
            done = await self.device.abort_current()
            self._append_all("(aborted)" if done else "(nothing running)")

        _abort()

    def action_abort_or_quit(self) -> None:
        if self.device.busy:
            self.abort_device()
        else:
            self.exit()

    def action_clear_console(self) -> None:
        for wid in ("#console", "#cmd-log", "#scan-log"):
            try:
                self.query_one(wid, OutputLog).clear_log()
            except Exception:
                pass

    @work(exclusive=True)
    async def ping_device(self, silent: bool = False) -> None:
        res = await self.device.ping()
        if not silent:
            self._append_all(res.output or res.error)
        self.update_status()

    def action_command_palette(self) -> None:
        try:
            self.action_show_palette()  # type: ignore[attr-defined]
        except Exception:
            self.notify("Press Ctrl+P for the built-in palette", severity="information")


def main() -> None:  # pragma: no cover - console entrypoint lives in __main__
    Pm3TuiApp().run()
