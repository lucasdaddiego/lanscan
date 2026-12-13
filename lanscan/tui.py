"""Live Textual TUI for the LAN scanner — master/detail split.

Left: a compact device list. Right: a detail pane with the full picture for the
selected device (identity, network, every open port, all services, activity).
The list refreshes on an interval, runs mDNS in the background, re-discovers
interfaces each cycle, and keeps the selection pinned to the same device (by IP)
across refreshes.
"""

import argparse
import asyncio
import json
import time
from pathlib import Path
from typing import TYPE_CHECKING

from rich.align import Align
from rich.columns import Columns
from rich.console import Group, RenderableType
from rich.table import Table as RTable
from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.theme import Theme
from textual.timer import Timer
from textual.widgets import DataTable, Footer, Header, Label, OptionList, Static
from textual.widgets.option_list import Option
from textual.worker import Worker

from . import history, launch, net, ports, vendors
from .engine import scan
from .models import Device, Interface
from .oneshot import document

if TYPE_CHECKING:  # imported lazily at runtime so --no-mdns never loads zeroconf
    from .discovery import MdnsDiscovery

_KIND_CYCLE = {None: "wifi", "wifi": "ethernet", "ethernet": None}
_SCOPE_LABEL = {None: "All", "wifi": "Wi-Fi", "ethernet": "Ethernet"}

# Compact master columns; everything wide lives in the detail pane.
_COLUMNS = (
    ("", 2),  # status dot
    ("IP", 16),  # always shown
    ("Name", 22),  # friendly name (+ role), blank when unknown
)

# 24-bit palette (Tokyo-Night-ish). Theme $vars resolve in Textual CSS but NOT
# inside raw rich style strings, so every renderable below uses concrete hex —
# which Ghostty (and any truecolor terminal) reproduces exactly.
C = {
    "blue": "#7aa2f7",
    "cyan": "#7dcfff",
    "green": "#9ece6a",
    "yellow": "#e0af68",
    "orange": "#ff9e64",
    "purple": "#bb9af7",
    "red": "#f7768e",
    "teal": "#73daca",
    "fg": "#c0caf5",
    "muted": "#7c83ad",
    "faint": "#565f89",
    "bg": "#1a1b26",
}
PAL = {
    "ip": C["cyan"],
    "ip_new": f"bold {C['cyan']}",
    "new": f"bold {C['green']}",
    "router": C["yellow"],
    "self": C["cyan"],
    "ok": C["green"],
    "svc": C["purple"],
    "warn": C["yellow"],
    "muted": C["faint"],
    "label": C["muted"],
    "head": f"bold {C['fg']}",
    "accent": C["blue"],
}

# A Textual theme so borders, scrollbars, the row cursor and panels all share the
# palette above (CSS uses $primary / $surface / $panel / $accent, etc.).
THEME = Theme(
    name="lanscan",
    dark=True,
    background=C["bg"],
    surface="#24283b",
    panel="#1f2335",
    primary=C["blue"],
    secondary=C["purple"],
    accent=C["cyan"],
    success=C["green"],
    warning=C["yellow"],
    error=C["red"],
    foreground=C["fg"],
)


def _badge(text: str, color: str) -> Text:
    """A solid pill: dark text on a colour block."""
    return Text(f" {text} ", style=f"bold {C['bg']} on {color}")


# Port/service → category → colour, so a glance at the ports list groups them.
_CAT_COLOR = {
    "web": C["blue"],
    "shell": C["green"],
    "file": C["yellow"],
    "media": C["purple"],
    "data": C["orange"],
    "iot": C["cyan"],
    "mail": C["red"],
    "infra": C["muted"],
}


def _port_color(name: str | None) -> str:
    return _CAT_COLOR.get(ports.PORT_CATEGORY.get((name or "").lower(), ""), C["faint"])


# mDNS service labels are free-form friendly names, so match by keyword.
_SVC_KEYWORDS = (
    ("airplay", "media"),
    ("airtunes", "media"),
    ("cast", "media"),
    ("chromecast", "media"),
    ("spotify", "media"),
    ("dlna", "media"),
    ("roku", "media"),
    ("sonos", "media"),
    ("print", "file"),
    ("ipp", "file"),
    ("smb", "file"),
    ("afp", "file"),
    ("nfs", "file"),
    ("file", "file"),
    ("time capsule", "file"),
    ("ssh", "shell"),
    ("sftp", "shell"),
    ("remote", "shell"),
    ("homekit", "iot"),
    ("home", "iot"),
    ("matter", "iot"),
    ("thread", "iot"),
    ("mqtt", "iot"),
    ("companion", "iot"),
    ("http", "web"),
    ("web", "web"),
)


def _svc_color(label: str) -> str:
    t = label.lower()
    for key, cat in _SVC_KEYWORDS:
        if key in t:
            return _CAT_COLOR[cat]
    return C["purple"]


_SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
DASH = "—"
_VIA = {"icmp": "ICMP echo", "arp": "ARP", "self": "this host"}


def _kv() -> RTable:
    """Borderless two-column grid: dim right-justified label / folding value."""
    t = RTable.grid(padding=(0, 2))
    t.add_column(justify="right", style=PAL["label"], no_wrap=True, width=9)
    t.add_column(overflow="fold")
    return t


def _val(s: str | None) -> Text:
    return Text(s) if s else Text(DASH, style="dim")


class DeviceTable(DataTable[Text]):
    """The master list. Re-points Enter at the app's connect action (instead of
    DataTable's hidden `select_cursor`) so the Footer advertises "Connect ▸"."""

    BINDINGS = [Binding("enter", "app.connect", "Connect", show=True)]


# What the port picker dismisses with: (port, service), or None on cancel.
PortChoice = tuple[int, str | None] | None


class PortPicker(ModalScreen[PortChoice]):
    """Pick one of a device's open ports → connect to it (browser / terminal).

    Dismisses with (port, service) on selection, or None on cancel.
    """

    CSS = """
    PortPicker { align: center middle; background: $background 55%; }
    #picker {
        width: 56; height: auto; max-height: 80%;
        background: $surface; border: round $primary; padding: 1 2;
    }
    #picker-title { text-style: bold; width: 1fr; }
    #picker OptionList { height: auto; max-height: 14; background: $surface; }
    #picker-hint { color: $text-muted; padding-top: 1; }
    """
    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(self, ip: str, entries: list[tuple[int, str | None]]) -> None:
        super().__init__()
        self._ip = ip
        self._entries = entries

    def compose(self) -> ComposeResult:
        opts = []
        for port, service in self._entries:
            col = _port_color(service)
            line = Text()
            line.append("▪ ", style=col)
            line.append(f"{port:>5}  ", style=f"bold {col}")
            line.append(f"{service or '?':<13}", style="" if service else "dim")
            line.append(f"→ {launch.describe(self._ip, port, service)}", style="dim")
            opts.append(Option(line, id=str(port)))
        with Vertical(id="picker"):
            yield Label(f"Connect to {self._ip}", id="picker-title")
            yield OptionList(*opts)
            yield Label("enter ▸ connect    esc ▸ cancel", id="picker-hint")

    def on_mount(self) -> None:
        self.query_one(OptionList).focus()

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        port = int(event.option.id or 0)  # ids are always str(port)
        service = next((s for p, s in self._entries if p == port), None)
        self.dismiss((port, service))

    def action_cancel(self) -> None:
        self.dismiss(None)


class LanScanApp(App[None]):
    ENABLE_COMMAND_PALETTE = False

    CSS = """
    Screen { layers: base; }
    #status { height: 1; padding: 0 1; color: $text-muted; background: $panel; }
    #body { height: 1fr; }
    #devices {
        width: 48;
        min-width: 28;
        max-width: 45%;
        height: 1fr;
        border-right: vkey $primary-darken-2;
    }
    #detail-wrap {
        width: 1fr;
        min-width: 24;
        height: 1fr;
        overflow-x: hidden;
        padding: 1 2;
    }
    #detail { width: 1fr; height: auto; }
    """
    BINDINGS = [
        ("enter", "connect", "Connect"),
        ("r", "rescan", "Rescan"),
        ("e", "export", "Export"),
        ("o", "toggle_ports", "Ports"),
        ("f", "full_scan", "Full-scan"),
        ("J", "scroll_detail_down", "Detail ▼"),
        ("K", "scroll_detail_up", "Detail ▲"),
        ("p", "toggle_pause", "Pause"),
        ("a", "cycle_kind", "Scope"),
        ("q", "quit", "Quit"),
    ]

    def __init__(self, args: argparse.Namespace) -> None:
        super().__init__()
        self.args = args
        self._kind = args.kind  # None | "wifi" | "ethernet"
        self._ports = not args.no_ports
        self._full_ports: dict[str, list[int]] = {}  # IP -> last full-scan result
        self._full_macs: dict[str, str] = {}  # IP -> MAC of the host that result describes
        # (ip, done, total) while a full scan runs, and the worker running it.
        self._fullscan: tuple[str, int, int] | None = None
        self._fullscan_worker: Worker[None] | None = None
        self._selected_ip: str | None = None
        self._mdns: MdnsDiscovery | None = None
        # Device history: loaded from + saved to disk unless --no-history, in which
        # case it's session-only (first_seen still survives across refreshes).
        self._history: dict[str, history.Record] = {}
        self._persist = not args.no_history
        self._ifaces: list[Interface] = []
        self._devices: list[Device] = []
        self._devices_ifaces: list[Interface] = []  # the interfaces _devices came from
        self._known: set[str] = set()
        self._new: set[str] = set()
        self._scanning = False
        self._paused = False
        self._progress = (0, 0)
        self._last_scan = 0.0
        self._scanned_once = False
        self._spin = 0  # braille-spinner frame, ticked while scanning
        self._spin_timer: Timer | None = None  # paused while idle (nothing running)
        self._status_at = 0.0  # last status repaint driven by scan progress
        self._detail_sig: tuple[object, ...] | None = None  # skip redundant re-renders

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True, icon=" ")  # drop Textual's default ⭘ (spotty font coverage)
        yield Static("starting…", id="status")
        with Horizontal(id="body"):
            table = DeviceTable(id="devices", zebra_stripes=True, cursor_type="row")
            for label, width in _COLUMNS:
                table.add_column(label, width=width)
            yield table
            with VerticalScroll(id="detail-wrap"):
                yield Static(id="detail")
        yield Footer(compact=True)

    async def on_mount(self) -> None:
        self.title = "lanscan"
        self.register_theme(THEME)
        self.theme = "lanscan"
        ports.raise_fd_limit()
        if self._persist:
            self._history = history.load()
        if not self.args.no_mdns:
            try:
                from .discovery import MdnsDiscovery

                self._mdns = MdnsDiscovery()
                await self._mdns.start()
            except Exception:  # mDNS is optional
                self._mdns = None
        self.set_interval(self.args.interval, self._trigger_scan)
        self.set_timer(1.2, self._trigger_scan)  # first scan after brief mDNS warmup
        self._spin_timer = self.set_interval(0.1, self._tick_spin)  # scan spinner
        self._update_status()
        self._refresh_detail()  # show the "Scanning…" placeholder up front

    def _tick_spin(self) -> None:
        """Advance the spinner only while there's activity to show — and only
        repaint the detail pane during the very first scan, when it holds the
        full-screen placeholder (later repaints could wipe a text selection).
        Idle, the 10 Hz timer pauses itself; whatever starts activity resumes it."""
        if not (self._scanning or self._fullscan or not self._scanned_once):
            if self._spin_timer is not None:
                self._spin_timer.pause()
            return
        self._spin = (self._spin + 1) % len(_SPINNER)
        self._update_status()
        if not self._scanned_once:
            self._refresh_detail(force=True)

    async def on_unmount(self) -> None:
        if self._mdns is not None:
            await self._mdns.stop()
        if self._persist:
            history.save(self._history)

    def _wake_spinner(self) -> None:
        if self._spin_timer is not None:
            self._spin_timer.resume()

    # ---- scanning -------------------------------------------------------
    def _trigger_scan(self, manual: bool = False) -> None:
        """Start a scan. Pause blocks only the timers (auto-refresh): a `manual`
        trigger from a key the user pressed still scans while paused."""
        self._wake_spinner()  # also covers the pre-first-scan placeholder while paused
        if self._scanning or (self._paused and not manual):
            return
        self._scanning = True
        self._run_scan()

    @work(exclusive=True, group="scan")
    async def _run_scan(self) -> None:
        kind = self._kind  # the scope this run was started for
        cancelled = False
        try:
            self._ifaces = net.discover_interfaces(only_device=self.args.interface, only_kind=kind)
            self._update_status()
            await vendors.preload()  # one-off parse off the loop; no-op after
            probed = self._ports  # whether this run probes the common ports
            devices = await scan(
                self._ifaces,
                resolve=not self.args.no_resolve,
                mdns=self._mdns,
                ssdp_enabled=not self.args.no_ssdp,
                scan_ports=probed,
                http_id=not self.args.no_http,
                timeout=self.args.timeout,
                progress=self._on_progress,
            )
            if self._kind == kind:  # scope unchanged → the results still describe it
                self._apply(devices, ports_probed=probed)
        except asyncio.CancelledError:
            cancelled = True
            raise
        except Exception as exc:  # a scan error must not kill the TUI
            # markup=False: an OSError reads "[Errno 24] ...", which Rich would
            # otherwise parse as a style tag inside the error path.
            self.notify(f"Scan failed: {exc}", severity="error", markup=False)
        finally:
            self._scanning = False
            self._progress = (0, 0)
            self._last_scan = time.time()
            if self._kind == kind:
                self._scanned_once = True
            elif not cancelled:
                # The scope changed while this scan was in flight, so its results
                # were dropped — and the rescan action_cycle_kind asked for was
                # swallowed by _trigger_scan's guard. Run it now.
                #
                # Not when we were cancelled, though: `finally` still runs on the way
                # out, and a scan started from here outlives teardown. Textual's
                # workers.cancel_all() does not await App-level workers, so quitting
                # after a scope change would leave a full sweep (up to 128 ping
                # children, SSDP, port scan) racing on_unmount's mdns.stop()/history
                # .save(). Cancellation also covers an exclusive-worker replacement,
                # where the incoming scan already supersedes this one.
                self._trigger_scan(manual=True)
            self._update_status()

    def _on_progress(self, done: int, total: int) -> None:
        self._progress = (done, total)
        now = time.monotonic()
        if done == total or now - self._status_at >= 0.1:  # throttle UI churn
            self._status_at = now
            self._update_status()

    def _apply(self, devices: list[Device], ports_probed: bool = False) -> None:
        current = {d.ip for d in devices}
        # History owns first_seen / ever_seen / remembered_name. merge() returns a
        # *new* map when it prunes to MAX_RECORDS, so rebind rather than dropping
        # the return value — otherwise the cap never bites.
        self._history = history.merge(self._history, devices)
        if self._persist:
            history.save(self._history)
        self._new = (current - self._known) if self._scanned_once else set()
        self._known |= current
        for d in devices:  # keep any on-demand full-scan results across refreshes
            if d.ip not in self._full_ports:
                continue
            owner = self._full_macs.get(d.ip)
            if owner and d.mac and d.mac != owner:
                # Another host has the address now: the result is not about it.
                del self._full_ports[d.ip]
                del self._full_macs[d.ip]
                continue
            kept = self._full_ports[d.ip]
            if ports_probed:
                # This refresh probed the common ports itself, so one of them
                # that it did not find open is closed now. Forget it, or it
                # stays listed as open for the rest of the session.
                kept = [p for p in kept if p not in ports.COMMON_PORTS or p in d.open_ports]
                self._full_ports[d.ip] = kept
            d.open_ports = sorted(set(d.open_ports) | set(kept))
        self._devices = devices
        self._devices_ifaces = list(self._ifaces)  # this scan's (set when it started)
        self._refresh_table()

    # ---- master list ----------------------------------------------------
    def _refresh_table(self) -> None:
        try:
            table = self.query_one("#devices", DataTable)
        except Exception:  # not mounted / tearing down
            return
        prev_ip = self._selected_ip  # survives clear()
        table.clear()

        target_row = 0  # falls back to the top row when prev_ip is gone
        for idx, d in enumerate(self._devices):
            is_new = d.ip in self._new
            if is_new:
                dot = Text("●", style=PAL["new"])
            elif d.is_gateway:
                dot = Text("◆", style=PAL["router"])
            elif d.is_self:
                dot = Text("◆", style=PAL["self"])
            else:
                dot = Text("·", style="dim")

            ip = Text(
                d.ip, overflow="ellipsis", no_wrap=True, style=PAL["ip_new"] if is_new else ""
            )

            nm = Text(overflow="ellipsis", no_wrap=True)
            if d.name:
                nm.append(d.name)
            role = "router" if d.is_gateway else "self" if d.is_self else ""
            if role:
                if d.name:
                    nm.append("  ")
                nm.append(f"({role})", style="dim")

            table.add_row(dot, ip, nm, key=d.ip)
            if d.ip == prev_ip:
                target_row = idx

        if self._devices:
            table.move_cursor(row=target_row)
            self._selected_ip = self._devices[target_row].ip
        else:
            self._selected_ip = None
        self._refresh_detail()  # idempotent; covers the no-op move_cursor case

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key is None or event.row_key.value is None:
            return  # empty-table / stale highlight — keep current selection
        self._selected_ip = event.row_key.value
        self._refresh_detail()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        # A click on the already-highlighted row → connect. (Enter is handled by
        # DeviceTable's `app.connect` binding so the Footer can advertise it.)
        if event.row_key is not None and event.row_key.value is not None:
            self._selected_ip = event.row_key.value
        self.action_connect()

    # ---- connect (launch a tool against an open port) -------------------
    def action_connect(self) -> None:
        dev = self._selected_device()
        if dev is None:
            return
        if not dev.open_ports:
            self.notify("No open ports — press f to full-scan this device.", severity="warning")
            return
        entries = [(p, ports.PORT_NAMES.get(p)) for p in dev.open_ports]
        self.push_screen(
            PortPicker(dev.ip, entries), lambda res, ip=dev.ip: self._launch_port(ip, res)
        )

    def _launch_port(self, ip: str, result: PortChoice) -> None:
        if not result:
            return
        port, service = result
        ok, msg = launch.launch(ip, port, service)
        # markup=False: a failure carries the OSError text ("[Errno 2] ..."), and
        # Rich markup would eat any "[word]" in it.
        self.notify(
            msg,
            title=f"Connect {ip}:{port}",
            severity="information" if ok else "error",
            markup=False,
        )

    # ---- detail pane ----------------------------------------------------
    def _device_by_ip(self, ip: str | None) -> Device | None:
        if ip is None:
            return None
        return next((d for d in self._devices if d.ip == ip), None)

    def _selected_device(self) -> Device | None:
        return self._device_by_ip(self._selected_ip)

    def _detail_signature(self, dev: Device | None) -> tuple[object, ...]:
        """Everything the detail pane actually displays, so we can skip a redundant
        re-render (which would otherwise wipe an in-progress mouse text selection)."""
        if dev is None:
            return ("placeholder", self._scanned_once, bool(self._devices), self._kind)
        fs = self._fullscan if (self._fullscan and self._fullscan[0] == dev.ip) else None
        return (
            dev.ip,
            dev.name,
            dev.mdns_name,
            dev.hostname,
            dev.vendor,
            dev.mac,
            dev.randomized_mac,
            dev.interface,
            dev.via,
            dev.is_gateway,
            dev.is_self,
            dev.upnp_name,
            dev.upnp_model,
            dev.http_server,
            dev.http_title,
            tuple(dev.open_ports),
            tuple(dev.services),
            dev.ip in self._new,
            dev.ip in self._full_ports,
            dev.ever_seen,
            int(dev.first_seen),
            int(dev.last_seen),
            fs,
        )

    def _refresh_detail(self, *, force: bool = False) -> None:
        try:
            pane = self.query_one("#detail", Static)
        except Exception:  # not mounted yet
            return
        dev = self._selected_device()
        sig = self._detail_signature(dev)
        if sig == self._detail_sig and not force:
            return  # unchanged → leave the rendered pane (and any text selection) alone
        self._detail_sig = sig
        pane.update(self._detail_renderable(dev))

    def _placeholder(self) -> RenderableType:
        scope = _SCOPE_LABEL[self._kind]
        if not self._scanned_once:
            glyph, gcol = _SPINNER[self._spin], C["cyan"]
            title, sub = "Scanning your network…", f"discovering devices on {scope}"
        elif not self._devices:
            glyph, gcol = "○", C["faint"]
            title, sub = "No devices found", "press a to widen scope · r to rescan"
        else:
            glyph, gcol = "←", C["blue"]
            title, sub = "Select a device", "pick a row on the left"
        body = Group(
            Text(""),
            Text(glyph, style=f"bold {gcol}", justify="center"),
            Text(""),
            Text(title, style=f"bold {C['fg']}", justify="center"),
            Text(sub, style=PAL["muted"], justify="center"),
        )
        return Align.center(body, vertical="middle")

    def _detail_renderable(self, dev: Device | None) -> RenderableType:
        if dev is None:
            return self._placeholder()

        is_new = dev.ip in self._new
        blocks: list[RenderableType] = []

        title = Text()
        title.append("● " if is_new else "· ", style=PAL["new"] if is_new else "dim")
        title.append(dev.ip, style=PAL["ip_new"] if is_new else f"bold {C['fg']}")
        for tag in dev.tags:
            title.append("  ")
            if tag == "router":
                title.append_text(_badge("ROUTER", C["yellow"]))
            elif tag == "self":
                title.append_text(_badge("THIS MAC", C["cyan"]))
        blocks.append(title)

        def section(name: str, body: RenderableType, *, suffix: str = "") -> Group:
            head = Text()
            head.append("▌ ", style=PAL["accent"])
            head.append(name, style=PAL["head"])
            if suffix:
                head.append(f"  · {suffix}", style="dim")
            return Group(head, body)

        # IDENTITY
        ident = _kv()
        if not dev.live_name and dev.remembered_name:
            name = Text(dev.remembered_name)
            name.append("  (last known)", style="dim")
        else:
            name = _val(dev.name)
        ident.add_row("Name", name)
        if dev.mdns_name:
            ident.add_row("mDNS", Text(dev.mdns_name))
        if dev.upnp_name:
            ident.add_row("UPnP", Text(dev.upnp_name))
        if dev.hostname:
            ident.add_row("Host", Text(dev.hostname.rstrip(".")))
        if dev.http_title:
            ident.add_row("Web", Text(dev.http_title))
        if dev.vendor:
            ven = Text(dev.vendor)
        elif dev.randomized_mac:
            ven = Text("private MAC", style=PAL["warn"])
        else:
            ven = Text("unknown", style="dim")
        ident.add_row("Vendor", ven)
        if dev.upnp_model:
            ident.add_row("Model", Text(dev.upnp_model, style="dim"))
        if dev.http_server:
            ident.add_row("Server", Text(dev.http_server, style="dim"))
        blocks.append(section("IDENTITY", ident))

        # NETWORK
        netg = _kv()
        netg.add_row("IP", Text(dev.ip, style="cyan"))
        if dev.mac:
            mac = Text(dev.mac)
            if dev.randomized_mac:
                mac.append("  ")
                mac.append_text(_badge("randomized", C["yellow"]))
        else:
            mac = Text(DASH, style="dim")
        netg.add_row("MAC", mac)
        netg.add_row("Iface", _val(dev.interface))
        netg.add_row(
            "Via", Text(_VIA.get(dev.via, dev.via or DASH), style="" if dev.via in _VIA else "dim")
        )
        if dev.is_gateway:
            netg.add_row("Role", Text("gateway / router", style=PAL["warn"]))
        elif dev.is_self:
            netg.add_row("Role", Text("this Mac", style="cyan"))
        blocks.append(section("NETWORK", netg))

        # PORTS (omit unless there are any, or a full-scan of this host is running).
        # The count lives in the section header ("PORTS · 4 open"); the rows below
        # are just the ports. Enter on a port (or the row) connects to it.
        # The running full scan's (ip, done, total) when it targets this device.
        fs = self._fullscan if (self._fullscan and self._fullscan[0] == dev.ip) else None
        full_done = dev.ip in self._full_ports
        if dev.open_ports or fs or full_done:
            n = len(dev.open_ports)
            if fs:
                _, fdone, ftotal = fs
                pct = 100 * fdone // ftotal if ftotal else 0
                suffix = f"{n} open · scanning {pct}%" if n else f"scanning {pct}%"
            elif full_done:
                suffix = f"{n} open · full"
            else:
                suffix = f"{n} open"
            pt = _kv()
            if dev.open_ports:
                for p in dev.open_ports:
                    pname = ports.PORT_NAMES.get(p)
                    col = _port_color(pname)
                    num = Text("▪ ", style=col)
                    num.append(f"{p:>5}", style=f"bold {col}")
                    pt.add_row(num, Text(pname or "?", style="" if pname else "dim"))
            elif fs:
                pt.add_row("", Text("no open ports yet", style="dim"))
            else:
                pt.add_row("", Text("no open ports", style="dim"))
            blocks.append(section("PORTS", pt, suffix=suffix))

        # SERVICES
        if dev.services:
            chips = Columns(
                [_badge(s, _svc_color(s)) for s in dev.services], padding=(0, 1), expand=False
            )
            blocks.append(section("SERVICES", chips))

        # ACTIVITY
        act = _kv()

        def ts(v: float) -> str:
            return time.strftime("%H:%M:%S", time.localtime(v)) if v else DASH

        # Persisted history can put first-seen days ago, so show the date when it's old.
        if dev.first_seen and time.time() - dev.first_seen >= 86400:
            first_txt = time.strftime("%b %d %H:%M", time.localtime(dev.first_seen))
        else:
            first_txt = ts(dev.first_seen)
        act.add_row("First", Text(first_txt))
        act.add_row("Last", Text(ts(dev.last_seen)))
        if dev.last_seen:
            age = max(0, int(time.time() - dev.last_seen))
            rel = f"{age}s ago" if age < 60 else f"{age // 60}m ago"
            act.add_row("Seen", Text(rel, style="dim"))
        if dev.ever_seen:
            act.add_row("History", Text("returning device", style="dim"))
        if is_new:
            act.add_row("New", Text("yes", style=PAL["ok"]))
        blocks.append(section("ACTIVITY", act))

        spaced: list[RenderableType] = []
        for i, b in enumerate(blocks):
            if i:
                spaced.append(Text(""))
            spaced.append(b)
        return Group(*spaced)

    # ---- status ---------------------------------------------------------
    def _update_status(self) -> None:
        try:
            status = self.query_one("#status", Static)
        except Exception:  # not mounted yet
            return
        scope = _SCOPE_LABEL[self._kind]
        parts = [
            f"{i.label} {i.cidr}" + ("" if net.sweepable(i.cidr) else " (too large to sweep)")
            for i in self._ifaces
        ]
        nets = "  ".join(parts) or "no active interface"
        spin = _SPINNER[self._spin]

        line = Text(no_wrap=True, overflow="ellipsis")
        line.append_text(_badge(scope, C["blue"]))
        line.append(f" {nets}", style=PAL["muted"])
        line.append("    ")
        if self._scanning:
            done, total = self._progress
            if total and done >= total:
                msg = "scanning ports…" if self._ports else "identifying…"
            elif total:
                msg = f"scanning {done}/{total}…"
            else:
                msg = "scanning…"
            line.append(f"{spin} {msg}", style=C["cyan"])
        elif self._paused:
            line.append("paused ", style=C["yellow"])
            line.append("(p to resume)", style=PAL["muted"])
        else:
            when = (
                time.strftime("%H:%M:%S", time.localtime(self._last_scan))
                if self._last_scan
                else "—"
            )
            n = len(self._devices)
            line.append("● ", style=C["green"])
            line.append(f"{n} device{'s' if n != 1 else ''}", style=C["fg"])
            line.append(f" · last {when} · auto {self.args.interval:g}s", style=PAL["muted"])
        if self._new:
            line.append(f"  · {len(self._new)} new", style=C["green"])
        if not self._ports:
            line.append("  · ports off", style=PAL["muted"])
        if self._fullscan:
            fip, fdone, ftotal = self._fullscan
            pct = 100 * fdone // ftotal if ftotal else 0
            line.append(f"  · {spin} full-scan {fip} {pct}%", style=C["yellow"])
        status.update(line)

        ndev = len(self._devices)
        self.sub_title = f"{ndev} device{'s' if ndev != 1 else ''} · {scope}"

    # ---- actions --------------------------------------------------------
    def action_rescan(self) -> None:
        self._trigger_scan(manual=True)

    def action_scroll_detail_down(self) -> None:
        self.query_one("#detail-wrap", VerticalScroll).scroll_relative(y=5, animate=False)

    def action_scroll_detail_up(self) -> None:
        self.query_one("#detail-wrap", VerticalScroll).scroll_relative(y=-5, animate=False)

    def action_export(self) -> None:
        if not self._devices:
            self.notify("Nothing to export yet — wait for a scan.", severity="warning")
            return
        path = Path.cwd() / f"lanscan-{time.strftime('%Y%m%d-%H%M%S')}.json"
        try:
            doc = document(self._devices_ifaces, self._devices)
            path.write_text(json.dumps(doc, indent=2) + "\n")
        except OSError as exc:
            self.notify(f"Export failed: {exc}", title="Export", severity="error", markup=False)
            return
        n = len(self._devices)
        # markup=False: a working directory like ~/scans/[old] would lose "[old]".
        self.notify(f"{n} device{'s' if n != 1 else ''} → {path}", title="Exported", markup=False)

    def action_toggle_ports(self) -> None:
        self._ports = not self._ports
        if self._ports:
            self.notify("Port scan on — rescanning.")
            self._trigger_scan(manual=True)
        else:
            # Reflect "off" instantly instead of waiting on a network sweep: drop the
            # ports we already have (keeping any on-demand full-scan results).
            self.notify("Port scan off.")
            for d in self._devices:
                if d.ip not in self._full_ports:
                    d.open_ports = []
            self._update_status()
            self._refresh_detail(force=True)

    def action_full_scan(self) -> None:
        if self._fullscan is not None:  # one already running -> second press cancels
            if self._fullscan_worker is not None:
                self._fullscan_worker.cancel()
            return
        dev = self._selected_device()
        if dev is None:
            self.notify("Select a device row first.", severity="warning")
            return
        self._fullscan_worker = self._run_full_scan(dev.ip)

    @work(exclusive=True, group="fullscan")
    async def _run_full_scan(self, ip: str) -> None:
        self._fullscan = (ip, 0, 65535)
        self._wake_spinner()
        self.notify(
            f"Full-scanning {ip} — gentle, can take a while. Press f to cancel.", title="Full scan"
        )
        self._update_status()
        self._refresh_detail()  # the PORTS header picks up "scanning 0%"

        def prog(done: int, total: int) -> None:
            self._fullscan = (ip, done, total)
            self._update_status()
            if self._selected_ip == ip:  # advance the in-pane % live
                self._refresh_detail()

        try:
            found = await ports.full_scan(ip, progress=prog)
        except asyncio.CancelledError:
            self.notify(f"Full scan of {ip} cancelled.", severity="warning")
            raise
        except Exception as exc:  # best-effort; never crash the TUI
            self.notify(
                f"Full scan of {ip} failed: {exc}",
                title="Full scan",
                severity="error",
                markup=False,
            )
            return
        finally:
            self._fullscan = None
            self._fullscan_worker = None
            self._update_status()
            self._refresh_detail()  # clear the "scanning…" suffix on every exit path

        self._full_ports[ip] = found
        self._full_macs.pop(ip, None)
        for d in self._devices:
            if d.ip == ip:
                if d.mac:
                    self._full_macs[ip] = d.mac
                d.open_ports = sorted(set(d.open_ports) | set(found))
        self._refresh_detail()
        shown = ", ".join(map(str, found[:15])) + (" …" if len(found) > 15 else "")
        self.notify(f"{ip}: {len(found)} open ports — {shown or 'none'}", title="Full scan done")

    def action_toggle_pause(self) -> None:
        self._paused = not self._paused
        self._update_status()

    def action_cycle_kind(self) -> None:
        self._kind = _KIND_CYCLE[self._kind]
        self._known.clear()  # filter changed; don't flag everything as "new"
        self._scanned_once = False
        self._devices = []  # drop stale rows/selection so the placeholder shows now
        self._selected_ip = None
        self._new = set()
        self._refresh_table()
        self._update_status()
        self._trigger_scan(manual=True)


def run_tui(args: argparse.Namespace) -> int:
    LanScanApp(args).run()
    return 0
