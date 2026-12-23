"""Dialogs: passphrase prompts, danger confirmations, card editor."""

from __future__ import annotations

import logging
from typing import Final

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Static

from .vault import CardRecord

log: logging.Logger = logging.getLogger(__name__)


class PromptScreen(ModalScreen[str | None]):
    """Generic single-line / secret prompt."""

    DEFAULT_CSS = """
    PromptScreen { align: center middle; }
    PromptScreen > Vertical {
        padding: 1 2;
        width: 70;
        max-width: 90%;
        border: round $accent;
        background: $surface;
    }
    #prompt-input { margin-bottom: 1; }
    """

    def __init__(self, title: str, *, secret: bool = False, placeholder: str = "") -> None:
        super().__init__()
        self._title = title
        self._secret = secret
        self._placeholder = placeholder

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Static(Text(self._title, style="bold"), id="prompt-title")
            yield Input(
                password=self._secret,
                placeholder=self._placeholder or ("•" * 8 if self._secret else "…"),
                id="prompt-input",
            )
            with Horizontal(id="prompt-buttons"):
                yield Button("OK", id="ok", variant="primary")
                yield Button("Cancel", id="cancel", variant="default")

    def on_mount(self) -> None:
        try:
            self.query_one("#prompt-input", Input).focus()
        except Exception:
            log.exception("Could not focus prompt input")

    @on(Input.Submitted)
    @on(Button.Pressed, "#ok")
    def _accept(self) -> None:
        try:
            value = self.query_one("#prompt-input", Input).value
        except Exception:
            value = ""
        self.dismiss(value)

    @on(Button.Pressed, "#cancel")
    def _cancel(self) -> None:
        self.dismiss(None)


class ConfirmScreen(ModalScreen[bool]):
    """Dangerous-command confirmation with typed acknowledgement."""

    DEFAULT_CSS = """
    ConfirmScreen { align: center middle; }
    ConfirmScreen > Vertical {
        padding: 1 2;
        width: 80;
        max-width: 95%;
        border: thick red;
        background: $surface;
    }
    #confirm-cmd { margin: 1 0; padding: 0 1; background: $boost; }
    """

    def __init__(self, command: str, reason: str = "") -> None:
        super().__init__()
        self._command = command
        self._reason = reason

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Static(
                Text("⚠  DANGEROUS COMMAND CONFIRMATION", style="bold white on red"),
            )
            yield Static(Text.assemble(("About to run:\n", "bold"), (self._command, "yellow")), id="confirm-cmd")
            if self._reason:
                yield Static(Text(self._reason, style="dim"))
            yield Static("Type RUN to confirm, then press Enter:")
            yield Input(id="confirm-input", placeholder="RUN")
            with Horizontal():
                yield Button("Execute", id="yes", variant="error")
                yield Button("Cancel", id="no", variant="primary")

    def on_mount(self) -> None:
        try:
            self.query_one("#confirm-input", Input).focus()
        except Exception:
            pass

    def _check(self) -> None:
        try:
            value = self.query_one("#confirm-input", Input).value.strip().upper()
        except Exception:
            value = ""
        if value == "RUN":
            self.dismiss(True)
        else:
            self.notify("Must type RUN exactly", severity="warning", timeout=3)

    @on(Input.Submitted)
    @on(Button.Pressed, "#yes")
    def _yes(self) -> None:
        self._check()

    @on(Button.Pressed, "#no")
    def _no(self) -> None:
        self.dismiss(False)


class PassphraseSetScreen(ModalScreen[str | None]):
    """Create master passphrase (twice-entry + optional keyring checkbox)."""

    DEFAULT_CSS = """
    PassphraseSetScreen { align: center middle; }
    PassphraseSetScreen > Vertical {
        padding: 1 2;
        width: 74;
        border: round $secondary;
        background: $surface;
    }
    PassphraseSetScreen Input { margin-bottom: 1; }
    """

    def __init__(self) -> None:
        super().__init__()

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Static(Text("Create vault master passphrase", style="bold cyan"))
            yield Static("Min 8 characters. Stored only as a scrypt-derived key; it cannot be recovered.", style="dim")
            yield Input(password=True, placeholder="passphrase", id="pp1")
            yield Input(password=True, placeholder="repeat passphrase", id="pp2")
            with Horizontal():
                yield Button("Create", id="ok", variant="success")
                yield Button("Cancel", id="cancel", variant="default")

    @on(Input.Submitted)
    @on(Button.Pressed, "#ok")
    def _submit(self) -> None:
        try:
            a = self.query_one("#pp1", Input).value
            b = self.query_one("#pp2", Input).value
        except Exception:
            self.dismiss(None)
            return
        if a != b:
            self.notify("Passphrases do not match", severity="error", timeout=4)
            return
        if len(a) < 8:
            self.notify("Too short (min 8 chars)", severity="error", timeout=4)
            return
        self.dismiss(a)

    @on(Button.Pressed, "#cancel")
    def _cancel(self) -> None:
        self.dismiss(None)


class CardEditScreen(ModalScreen[CardRecord | None]):
    """Add/edit a card record in the vault."""

    DEFAULT_CSS = """
    CardEditScreen { align: center middle; }
    CardEditScreen > Vertical {
        padding: 1 2;
        width: 84;
        max-height: 90%;
        border: round $secondary;
        background: $surface;
    }
    CardEditScreen Label { dock: left; width: 14; }
    CardEditScreen Input { margin-bottom: 1; }
    """

    def __init__(self, record: CardRecord | None = None) -> None:
        super().__init__()
        self._record = record

    def compose(self) -> ComposeResult:
        r = self._record
        with Vertical():
            yield Static(Text("Edit card" if r else "Save scanned card", style="bold cyan"))
            with Horizontal():
                yield Label("Name")
                yield Input(r.name if r else "", id="f-name", placeholder="My building badge")
            with Horizontal():
                yield Label("UID")
                yield Input(r.uid if r else "", id="f-uid", placeholder="04A1B2C3")
            with Horizontal():
                yield Label("Tag type")
                yield Input(r.tag_type if r else "", id="f-type", placeholder="MIFARE Classic 1K")
            with Horizontal():
                yield Label("Dump hex")
                yield Input(r.dump_hex if r else "", id="f-dump", placeholder="(optional) full memory dump")
            with Horizontal():
                yield Label("Notes")
                yield Input(r.notes if r else "", id="f-notes", placeholder="free-form notes")
            with Horizontal():
                yield Button("Save", id="ok", variant="success")
                yield Button("Cancel", id="cancel", variant="default")

    @on(Button.Pressed, "#ok")
    def _save(self) -> None:
        try:
            name = self.query_one("#f-name", Input).value.strip()
            uid = self.query_one("#f-uid", Input).value.strip().upper()
            tag = self.query_one("#f-type", Input).value.strip()
            dump = self.query_one("#f-dump", Input).value.strip()
            notes = self.query_one("#f-notes", Input).value.strip()
        except Exception:
            log.exception("Card edit read failed")
            self.dismiss(None)
            return
        if not name:
            self.notify("Name is required", severity="error", timeout=3)
            return
        rec = self._record or CardRecord(id=CardRecord.new_id(), name=name)
        rec.name, rec.uid, rec.tag_type, rec.dump_hex, rec.notes = name, uid, tag, dump, notes
        self.dismiss(rec)

    @on(Button.Pressed, "#cancel")
    def _cancel(self) -> None:
        self.dismiss(None)
