"""Textual widgets used by the pm3tui application."""

from __future__ import annotations

import logging
from dataclasses import asdict
from typing import Final

from rich.text import Text
from textual import events, on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.message import Message
from textual.reactive import reactive
from textual.widget import Widget
from textual.widgets import (
    Button,
    Checkbox,
    DataTable,
    Input,
    Label,
    ListItem,
    ListView,
    Static,
    TabbedContent,
    TabPane,
    TextArea,
)

from .commands import CommandCatalogue, Pm3Command
from .vault import CardRecord

log: logging.Logger = logging.getLogger(__name__)

_DANGER_STYLE: Final[dict[str, str]] = {
    "low": "green",
    "medium": "yellow",
    "high": "bold red",
}


# ---------------------------------------------------------------------------
# Console output panel
# ---------------------------------------------------------------------------


class OutputLog(Static):
    """Scrollable console showing device output with basic colouring."""

    DEFAULT_CSS = """
    OutputLog {
        height: 1fr;
        padding: 0 1;
        background: $surface;
        border: round $primary;
        overflow-y: auto;
    }
    """

    def __init__(self, *, max_lines: int = 5000, **kwargs: object) -> None:
        super().__init__("", **kwargs)
        self.max_lines = max_lines
        self._lines: list[str] = []

    # -- public --------------------------------------------------------------
    def append(self, text: str) -> None:
        """Append one or more lines to the log and scroll to bottom."""
        try:
            for line in text.splitlines() or [""]:
                self._lines.append(line)
            if len(self._lines) > self.max_lines:
                del self._lines[: len(self._lines) - self.max_lines]
            self.update(self._render())
            self.scroll_end(animate=False)
        except Exception:  # noqa: BLE001
            log.exception("OutputLog.append failed")

    def clear_log(self) -> None:
        self._lines.clear()
        self.update("")

    @property
    def contents(self) -> str:
        return "\n".join(self._lines)

    # -- render --------------------------------------------------------------
    def _render(self) -> Text:
        txt = Text()
        for i, line in enumerate(self._lines):
            low = line.lower()
            if "!!" in line or "error" in low or "timeout" in low:
                style = "bold red"
            elif "found" in low or "ok" == low.strip() or "success" in low:
                style = "bold green"
            elif low.startswith(("#", "--")) or "waiting" in low or "press" in low:
                style = "dim italic"
            elif any(k in line for k in ("UID", "ATQA", "SAK", "key A", "key B")):
                style = "bold cyan"
            else:
                style = ""
            txt.append(line)
            if i != len(self._lines) - 1:
                txt.append("\n")
        return txt


# ---------------------------------------------------------------------------
# Command browser (left sidebar of the Commands tab)
# ---------------------------------------------------------------------------


class CommandBrowser(ListView):
    """Category-grouped, searchable command list."""

    class Selected(Message):
        """Emitted when the user highlights a command."""

        def __init__(self, command: Pm3Command) -> None:
            self.command = command
            super().__init__()

    DEFAULT_CSS = """
    CommandBrowser {
        width: 1fr;
        height: 1fr;
        border: round $secondary;
    }
    CommandBrowser:focus { border: round $accent; }
    CommandBrowser > ListItem { padding: 0 1; }
    """

    def __init__(self, catalogue: CommandCatalogue, **kwargs: object) -> None:
        super().__init__(**kwargs)
        self.catalogue = catalogue
        self._commands: list[Pm3Command] = []

    def refresh_list(self, needle: str = "") -> None:
        try:
            cmds = self.catalogue.search(needle) if needle else self.catalogue.commands
            self._commands = cmds[:400]
            self.clear()
            items: list[ListItem] = []
            for cmd in self._commands:
                label = Text.assemble(
                    (cmd.name, "bold"),
                    "  ",
                    (f"[{cmd.danger}]", _DANGER_STYLE.get(cmd.danger, "")),
                    "\n",
                    (cmd.description[:70], "dim"),
                )
                items.append(ListItem(label, name=cmd.name))
            for item in items:
                self.mount(item)
        except Exception:  # noqa: BLE001
            log.exception("refresh_list failed")

    @on(ListView.Selected)
    def _selected(self, message: ListView.Selected) -> None:
        idx = self.index if self.index is not None else 0
        if 0 <= idx < len(self._commands):
            self.post_message(self.Selected(self._commands[idx]))

    def on_mount(self) -> None:
        self.refresh_list()


# ---------------------------------------------------------------------------
# Command detail + runner
# ---------------------------------------------------------------------------


class CommandRunner(Vertical):
    """Shows details of the selected command and an input line to run it."""

    class RunRequested(Message):
        def __init__(self, command: str) -> None:
            self.command = command
            super().__init__()

    DEFAULT_CSS = """
    CommandRunner { height: auto; padding: 0 1; }
    #cmd-detail { height: auto; min-height: 4; }
    #cmd-input { dock: bottom; }
    """

    def __init__(self, **kwargs: object) -> None:
        super().__init__(**kwargs)
        self.current: Pm3Command | None = None

    def compose(self) -> ComposeResult:
        yield Static("Select a command from the list.", id="cmd-detail")
        with Horizontal(id="cmd-input"):
            yield Input(placeholder="Full command line (args allowed). Ctrl+Enter runs. Esc aborts device.", id="cmd-line")
            yield Button("Run", id="btn-run", variant="success")
            yield Button("Abort", id="btn-abort", variant="error")

    def show(self, cmd: Pm3Command) -> None:
        self.current = cmd
        try:
            detail = self.query_one("#cmd-detail", Static)
            danger_style = _DANGER_STYLE.get(cmd.danger, "")
            txt = Text.assemble(
                (cmd.name, "bold cyan"), ("   ", ""),
                (f"DANGER: {cmd.danger.upper()}", danger_style), "\n",
                (cmd.description, ""), "\n",
                ("Usage: ", "italic"), (cmd.usage or cmd.name, "yellow"),
            )
            detail.update(txt)
            line = self.query_one("#cmd-line", Input)
            line.value = cmd.name
            line.focus()
        except Exception:
            log.exception("show() failed")

    @on(Button.Pressed, "#btn-run")
    def _run_pressed(self) -> None:
        self._emit_run()

    @on(Input.Submitted, "#cmd-line")
    def _run_submitted(self) -> None:
        self._emit_run()

    def _emit_run(self) -> None:
        try:
            value = self.query_one("#cmd-line", Input).value.strip()
        except Exception:
            return
        if value:
            self.post_message(self.RunRequested(value))

    @on(Button.Pressed, "#btn-abort")
    def _abort_pressed(self) -> None:
        self.post_message(CommandRunner.AbortRequested())

    class AbortRequested(Message):
        pass


# ---------------------------------------------------------------------------
# Vault table
# ---------------------------------------------------------------------------


class VaultTable(DataTable):
    """Encrypted card vault listing."""

    class CardSelected(Message):
        def __init__(self, record: CardRecord) -> None:
            self.record = record
            super().__init__()

    class DeleteRequested(Message):
        def __init__(self, record_id: str) -> None:
            self.record_id = record_id
            super().__init__()

    DEFAULT_CSS = """
    VaultTable { height: 1fr; border: round $secondary; }
    """

    def __init__(self, **kwargs: object) -> None:
        super().__init__(zebra_stripes=True, cursor_type="row", **kwargs)
        self._by_key: dict[str, CardRecord] = {}

    def on_mount(self) -> None:
        self.add_columns("Name", "UID", "Type", "Updated", "Notes")

    def populate(self, records: list[CardRecord]) -> None:
        try:
            self.clear()
            self._by_key.clear()
            for rec in records:
                key = self.add_row(
                    rec.name, rec.uid or "-", rec.tag_type or "-",
                    rec.updated or rec.created, rec.notes[:40],
                    key=rec.id,
                )
                self._by_key[str(key)] = rec
        except Exception:
            log.exception("Vault populate failed")

    @on(DataTable.RowSelected)
    def _row_selected(self, event: DataTable.RowSelected) -> None:
        rec = self._by_key.get(str(event.row_key))
        if rec is not None:
            self.post_message(self.CardSelected(rec))

    BINDINGS = [
        ("delete", "delete_row", "Delete card"),
    ]

    def action_delete_row(self) -> None:
        try:
            if self.row_count == 0:
                return
            row_position = self.cursor_row
            key = self.get_row_key_at(row_position)
        except Exception:
            log.exception("delete row lookup failed")
            return
        if key is not None and str(key) in self._by_key:
            self.post_message(self.DeleteRequested(str(key)))

    def get_row_key_at(self, position: int) -> object | None:
        """Return the row key at a visual position (works across Textual versions)."""
        try:
            return self.get_row_key((position, 0))
        except Exception:
            try:
                keys = list(self.rows.keys())
                if 0 <= position < len(keys):
                    return keys[position]
            except Exception:
                return None
        return None


# ---------------------------------------------------------------------------
# Status bar
# ---------------------------------------------------------------------------


class StatusBar(Static):
    """Bottom bar: connection / busy / vault / MCP state."""

    DEFAULT_CSS = """
    StatusBar {
        height: 1;
        background: $primary;
        color: $text;
        padding: 0 1;
    }
    """

    device: reactive[str] = reactive("not detected")
    busy: reactive[str] = reactive("")
    vault: reactive[str] = reactive("locked")
    mcp: reactive[str] = reactive("off")
    catalogue: reactive[str] = reactive("")

    def render(self) -> Text:
        parts = [
            ("PM3 ", "bold"),
            (self.device, "cyan" if self.device != "not detected" else "red"),
            ("  │  ", "dim"),
            (self.busy or "idle", "yellow" if self.busy else "dim"),
            ("  │  vault: ", "dim"),
            (self.vault, "green" if self.vault == "unlocked" else "red"),
            ("  │  mcp: ", "dim"),
            (self.mcp, "green" if self.mcp != "off" else "dim"),
            ("  │  ", "dim"),
            (self.catalogue, "dim"),
        ]
        return Text.assemble(*parts)
