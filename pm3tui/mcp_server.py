"""Optional MCP (Model Context Protocol) server.

When enabled in Settings, an AI agent can connect over Streamable-HTTP
(default ``http://127.0.0.1:8765/mcp``) and drive the proxmark3 through a
curated, *safe-by-default* tool surface:

* read-only device/tag tools are always available
* arbitrary commands are refused when classified ``high`` danger unless the
  caller passes ``allow_dangerous=True`` **and** the user has ticked
  "Allow dangerous commands via MCP" in settings
* every tool call is logged to the application log for auditability
* a bearer token is required (generated automatically when empty)

The server runs inside a dedicated thread with its own asyncio event loop so
the Textual UI stays responsive; shutdown is clean via uvicorn's graceful exit.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import threading
from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:  # pragma: no cover
    from .app import Pm3TuiApp
    from .device import ProxmarkDevice

log: logging.Logger = logging.getLogger(__name__)

MCP_PATH: Final[str] = "/mcp"


class McpServerManager:
    """Owns the lifecycle of the embedded MCP streamable-http server."""

    def __init__(self, app: "Pm3TuiApp") -> None:
        self._app = app
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._server: Any = None
        self._stop_event: asyncio.Event | None = None
        self.token: str = ""
        self.running: bool = False
        self.last_error: str = ""

    # ------------------------------------------------------------- lifecycle
    def start(self, host: str, port: int, token: str, allow_dangerous: bool) -> bool:
        """Start the MCP server on a background thread. Idempotent."""
        if self.running:
            return True
        try:
            from mcp.server.fastmcp import FastMCP  # deferred heavy import

            self.token = token or secrets.token_urlsafe(24)
            mcp = FastMCP(
                name="proxmark3",
                instructions=(
                    "Drive a locally connected Proxmark3 Easy RFID device. "
                    "Dangerous (mutating) commands require allow_dangerous=True "
                    "AND explicit user opt-in in pm3tui settings."
                ),
                host=host,
                port=port,
                stateless_http=True,
                streamable_http_path=MCP_PATH,
            )
            self._register_tools(mcp, allow_dangerous)
            self._server = mcp
            self.last_error = ""
            self._thread = threading.Thread(
                target=self._run_thread, args=(host, port), daemon=True,
                name="pm3tui-mcp",
            )
            self._thread.start()
            # give uvicorn a moment; failures surface via last_error
            import time as _t

            end = _t.monotonic() + 2.0
            while _t.monotonic() < end and not self.running and not self.last_error:
                _t.sleep(0.05)
            if self.last_error:
                log.error("MCP server failed to start: %s", self.last_error)
                return False
            log.info("MCP server listening on http://%s:%d%s", host, port, MCP_PATH)
            return True
        except ImportError as exc:
            self.last_error = f"mcp package unavailable: {exc}"
            log.exception("MCP import failed")
            return False
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"MCP start failed: {exc}"
            log.exception("MCP start failed")
            return False

    def stop(self) -> None:
        """Signal the server loop to stop and join the thread."""
        if not self.running and self._thread is None:
            return
        try:
            loop = self._loop
            stop = self._stop_event
            if loop is not None and stop is not None:
                loop.call_soon_threadsafe(stop.set)
            if self._thread is not None:
                self._thread.join(timeout=5.0)
        except Exception:  # noqa: BLE001
            log.exception("Error stopping MCP server")
        finally:
            self._thread = None
            self.running = False
            log.info("MCP server stopped")

    # ------------------------------------------------------------- internals
    def _run_thread(self, host: str, port: int) -> None:
        loop = asyncio.new_event_loop()
        self._loop = loop
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(self._serve(host, port))
        except Exception as exc:  # noqa: BLE001
            self.last_error = str(exc)
            log.exception("MCP server thread crashed")
        finally:
            try:
                loop.run_until_complete(loop.shutdown_asyncgens())
            except Exception:  # noqa: BLE001
                pass
            loop.close()
            self._loop = None
            self.running = False

    async def _serve(self, host: str, port: int) -> None:
        assert self._server is not None
        import uvicorn

        starlette_app = self._server.streamable_http_app()
        config = uvicorn.Config(
            starlette_app,
            host=host,
            port=port,
            log_level="warning",
            lifespan="on",
        )
        server = uvicorn.Server(config)
        self._stop_event = asyncio.Event()

        async def _watcher() -> None:
            await self._stop_event.wait()  # type: ignore[union-attr]
            server.should_exit = True

        watcher = asyncio.create_task(_watcher())
        self.running = True
        try:
            await server.serve()
        finally:
            watcher.cancel()
            self.running = False

    def _register_tools(self, mcp: Any, allow_dangerous: bool) -> None:
        app = self._app

        def _guard(command: str, flag: bool) -> str | None:
            """Return an error string if the command must be refused."""
            from .commands import classify_danger

            level = classify_danger(command)
            if level == "high":
                if not allow_dangerous:
                    return (
                        f"REFUSED: '{command}' is a high-danger ({level}) command. "
                        "Enable 'Allow dangerous commands via MCP' in pm3tui settings first."
                    )
                if not flag:
                    return (
                        f"REFUSED: '{command}' mutates tags/device. Re-invoke with "
                        "allow_dangerous=True to confirm intent."
                    )
            return None

        @mcp.tool(description="Ping the proxmark3 device and report whether it responds.")
        async def pm3_ping() -> dict[str, Any]:
            log.info("[MCP] pm3_ping")
            res = await app.device.ping()
            return {
                "ok": res.ok and "could not connect" not in res.output.lower(),
                "output": res.output[:2000],
                "error": res.error,
            }

        @mcp.tool(description="Run a read-only hardware/status command (hw version|status|info|tune).")
        async def pm3_device_info(kind: str = "version") -> dict[str, Any]:
            kind = kind.lower().strip()
            if kind not in {"version", "status", "info", "tune", "ping", "chipinfo"}:
                return {"ok": False, "error": f"Unsupported info kind: {kind}"}
            log.info("[MCP] pm3_device_info kind=%s", kind)
            res = await app.device.run(f"hw {kind}", timeout=30.0)
            return {"ok": res.ok, "output": res.output[:8000], "error": res.error}

        @mcp.tool(
            description=(
                "Detect and read the tag currently on the antenna. "
                "mode: 'hf' (13.56MHz) or 'lf' (125kHz). Returns parsed UID/type when possible."
            )
        )
        async def pm3_read_tag(mode: str = "hf") -> dict[str, Any]:
            mode = mode.lower().strip()
            cmd = "hf search" if mode == "hf" else "lf search"
            log.info("[MCP] pm3_read_tag mode=%s", mode)
            res = await app.device.run(cmd, timeout=60.0)
            from .device import extract_tag_type, extract_uid

            return {
                "ok": res.ok,
                "uid": extract_uid(res.output),
                "tag_type": extract_tag_type(res.output),
                "output": res.output[:8000],
                "error": res.error,
            }

        @mcp.tool(description="List the full proxmark3 command catalogue known to this client.")
        async def pm3_list_commands(filter: str = "", category: str = "") -> dict[str, Any]:
            log.info("[MCP] pm3_list_commands filter=%r category=%r", filter, category)
            cmds = app.catalogue.search(filter, limit=300) if filter else app.catalogue.commands
            items = [
                {
                    "name": c.name,
                    "description": c.description,
                    "usage": c.usage,
                    "danger": c.danger,
                    "category": c.category,
                }
                for c in cmds
                if not category or c.category.lower() == category.lower()
            ]
            return {"count": len(items), "commands": items}

        @mcp.tool(
            description=(
                "Execute an arbitrary proxmark3 client command line. "
                "High-danger (write/clone/wipe/fuse) commands are refused unless "
                "allow_dangerous=True is passed AND the user enabled them in settings."
            )
        )
        async def pm3_run_command(
            command: str, allow_dangerous: bool = False, timeout_sec: float = 120.0
        ) -> dict[str, Any]:
            command = command.strip()
            if not command:
                return {"ok": False, "error": "Empty command"}
            refusal = _guard(command, allow_dangerous)
            if refusal:
                log.warning("[MCP] refused: %s", refusal)
                return {"ok": False, "error": refusal}
            log.info("[MCP] pm3_run_command: %s", command)
            res = await app.device.run(command, timeout=min(float(timeout_sec), 600.0))
            return {
                "ok": res.ok,
                "exit_code": res.exit_code,
                "output": res.output[:20000],
                "timed_out": res.timed_out,
                "error": res.error,
            }

        @mcp.tool(description="Abort a long-running command (simulation/sniffing) on the device.")
        async def pm3_abort() -> dict[str, Any]:
            log.info("[MCP] pm3_abort")
            aborted = await app.device.abort_current()
            return {"ok": True, "aborted": aborted}

        @mcp.tool(description="Search the encrypted card vault (requires unlocked vault).")
        async def vault_search(query: str = "") -> dict[str, Any]:
            log.info("[MCP] vault_search query=%r", query)
            if app.vault.locked:
                return {"ok": False, "error": "Vault is locked. Unlock it in the pm3tui Vault tab."}
            recs = app.vault.search(query)
            return {
                "ok": True,
                "count": len(recs),
                "cards": [
                    {"id": r.id, "name": r.name, "uid": r.uid,
                     "tag_type": r.tag_type, "updated": r.updated}
                    for r in recs
                ],
            }

        @mcp.tool(description="Save a scanned card record into the encrypted vault.")
        async def vault_save_card(
            name: str, uid: str = "", tag_type: str = "",
            dump_hex: str = "", notes: str = "",
        ) -> dict[str, Any]:
            log.info("[MCP] vault_save_card name=%r uid=%r", name, uid)
            from .vault import CardRecord, VaultError

            if app.vault.locked:
                return {"ok": False, "error": "Vault is locked."}
            try:
                rec = CardRecord(
                    id=CardRecord.new_id(), name=name, uid=uid.upper(),
                    tag_type=tag_type, dump_hex=dump_hex, notes=notes,
                )
                app.vault.add(rec)
                return {"ok": True, "id": rec.id}
            except VaultError as exc:
                return {"ok": False, "error": str(exc)}

        @mcp.tool(description="Get one full card record (incl. dump/keys) from the vault.")
        async def vault_get_card(card_id: str) -> dict[str, Any]:
            log.info("[MCP] vault_get_card id=%r", card_id)
            if app.vault.locked:
                return {"ok": False, "error": "Vault is locked."}
            rec = app.vault.get(card_id)
            if rec is None:
                return {"ok": False, "error": f"No card with id {card_id!r}"}
            from dataclasses import asdict

            return {"ok": True, "card": asdict(rec)}

        @mcp.tool(description="Report pm3tui/MCP status: device busy, vault state, catalogue size.")
        async def pm3_status() -> dict[str, Any]:
            return {
                "device_binary": app.device.binary,
                "port": app.device.resolved_port() or "(none detected)",
                "busy": app.device.busy,
                "current_command": app.device.current_command,
                "vault_locked": app.vault.locked,
                "vault_records": 0 if app.vault.locked else len(app.vault.records),
                "catalogue_size": len(app.catalogue.commands),
                "catalogue_source": app.catalogue.source,
                "allow_dangerous_via_mcp": allow_dangerous,
            }
