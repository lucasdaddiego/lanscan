"""Tests for lanscan.tui — the Textual master/detail TUI.

Two layers: pure renderable helpers (exercised on an unmounted app instance) and
behaviour driven through Textual's ``run_test()`` pilot with the scan engine and
mDNS mocked out.
"""

import asyncio
import json
import time

import pytest
from conftest import make_args
from rich.console import Console

from lanscan import tui
from lanscan.models import Device, Interface
from lanscan.tui import LanScanApp, PortPicker


def render(renderable) -> str:
    """Render a Rich renderable to plain (style-stripped) text for assertions.

    Wide console so the no-wrap status line and detail rows don't fold mid-word.
    """
    console = Console(width=200, color_system=None, legacy_windows=False)
    with console.capture() as cap:
        console.print(renderable)
    return cap.get()


def bare_app(**argkw) -> LanScanApp:
    return LanScanApp(make_args(**argkw))


# ---- module-level helpers -------------------------------------------------
def test_badge_text():
    assert tui._badge("HI", "#ffffff").plain == " HI "


@pytest.mark.parametrize(
    "name,expected",
    [
        ("http", tui.C["blue"]),  # web
        ("ssh", tui.C["green"]),  # shell
        ("zzz", tui.C["faint"]),  # unknown service name
        (None, tui.C["faint"]),  # no name
    ],
)
def test_port_color(name, expected):
    assert tui._port_color(name) == expected


@pytest.mark.parametrize(
    "label,expected",
    [
        ("AirPlay", tui._CAT_COLOR["media"]),
        ("Printer", tui._CAT_COLOR["file"]),
        ("SSH", tui._CAT_COLOR["shell"]),
        ("Something Else", tui.C["purple"]),  # keyword fallback
    ],
)
def test_svc_color(label, expected):
    assert tui._svc_color(label) == expected


def test_val():
    assert tui._val("hello").plain == "hello"
    assert tui._val(None).plain == tui.DASH
    assert tui._val("").plain == tui.DASH


def test_kv_grid_has_two_columns():
    grid = tui._kv()
    assert len(grid.columns) == 2


def test_run_tui(monkeypatch):
    ran = {}
    monkeypatch.setattr(LanScanApp, "run", lambda self: ran.setdefault("ok", True))
    assert tui.run_tui(make_args()) == 0
    assert ran["ok"] is True


# ---- _placeholder ---------------------------------------------------------
def test_placeholder_scanning():
    app = bare_app()
    app._scanned_once = False
    assert "Scanning your network" in render(app._placeholder())


def test_placeholder_no_devices():
    app = bare_app()
    app._scanned_once = True
    app._devices = []
    assert "No devices found" in render(app._placeholder())


def test_placeholder_select_a_device():
    app = bare_app()
    app._scanned_once = True
    app._devices = [Device(ip="10.0.0.1")]
    assert "Select a device" in render(app._placeholder())


# ---- _detail_renderable ---------------------------------------------------
def test_detail_none_is_placeholder():
    app = bare_app()
    app._scanned_once = True
    app._devices = []
    assert "No devices found" in render(app._detail_renderable(None))


def test_detail_ignores_unknown_tag():
    # A tag outside {router, self} falls through the title's if/elif and is dropped.
    class _ThreeTag(Device):
        @property
        def tags(self):
            return ["router", "self", "ghost"]

    app = bare_app()
    dev = _ThreeTag(ip="192.168.0.1")
    app._devices = [dev]
    out = render(app._detail_renderable(dev))
    assert "ROUTER" in out and "THIS MAC" in out


def test_detail_full_gateway_device():
    app = bare_app()
    dev = Device(
        ip="192.168.0.1",
        interface="en0",
        mac="A0:BB:CC:DD:EE:01",
        vendor="Acme",
        hostname="router.local.",
        mdns_name="My Router",
        services=["AirPlay", "SSH"],
        open_ports=[22, 80, 9999],
        is_gateway=True,
        via="icmp",
        first_seen=time.time() - 5,
        last_seen=time.time() - 5,
    )
    app._devices = [dev]
    app._new = {dev.ip}
    out = render(app._detail_renderable(dev))
    assert "ROUTER" in out  # tag badge + Role
    assert "My Router" in out  # mDNS name
    assert "router.local" in out  # hostname
    assert "Acme" in out  # vendor
    assert "ssh" in out and "http" in out  # known port names
    assert "?" in out  # unknown port 9999
    assert "3 open" in out  # ports suffix
    assert "AirPlay" in out  # services chip
    assert "ago" in out  # recent activity
    assert "yes" in out  # New: yes


def test_detail_self_randomized_full_scanned():
    app = bare_app()
    dev = Device(
        ip="192.168.0.10",
        interface="",
        mac="12:BB:CC:DD:EE:10",
        randomized_mac=True,
        is_self=True,
        via="weird",
        first_seen=time.time() - 120,
        last_seen=time.time() - 120,
    )
    app._devices = [dev]
    app._full_ports = {dev.ip: []}  # full-scan done, nothing open
    out = render(app._detail_renderable(dev))
    assert "THIS MAC" in out
    assert "private MAC" in out  # no vendor + randomized
    assert "randomized" in out  # MAC badge
    assert "this Mac" in out  # Role
    assert "0 open" in out and "full" in out
    assert "no open ports" in out
    assert "ago" in out  # 2m ago branch


def test_detail_plain_unknown_device():
    app = bare_app()
    dev = Device(ip="192.168.0.20", interface="en0", mac=None, via="", last_seen=0)
    app._devices = [dev]
    out = render(app._detail_renderable(dev))
    assert "unknown" in out  # no vendor, not randomized
    assert tui.DASH in out  # MAC dash + via dash


def test_detail_scanning_no_ports_yet():
    app = bare_app()
    dev = Device(ip="192.168.0.30", open_ports=[])
    app._devices = [dev]
    app._fullscan = ("192.168.0.30", 50, 100)
    out = render(app._detail_renderable(dev))
    assert "scanning 50%" in out
    assert "no open ports yet" in out


def test_detail_scanning_with_ports():
    app = bare_app()
    dev = Device(ip="192.168.0.31", open_ports=[80])
    app._devices = [dev]
    app._fullscan = ("192.168.0.31", 30, 100)
    out = render(app._detail_renderable(dev))
    assert "1 open" in out and "scanning 30%" in out


def test_detail_identity_and_history_rows():
    app = bare_app()
    dev = Device(
        ip="192.168.0.7",
        upnp_name="Living Room TV",
        upnp_model="Acme X9",
        http_server="lighttpd",
        http_title="Camera Login",
        ever_seen=True,
        first_seen=time.time() - 3 * 86400,
        last_seen=time.time() - 5,
    )
    app._devices = [dev]
    out = render(app._detail_renderable(dev))
    assert "UPnP" in out and "Living Room TV" in out
    assert "Web" in out and "Camera Login" in out
    assert "Model" in out and "Acme X9" in out
    assert "Server" in out and "lighttpd" in out
    assert "returning device" in out  # ever_seen
    # first_seen 3 days ago -> rendered as a date, not just a clock time
    assert time.strftime("%b %d", time.localtime(dev.first_seen)) in out


def test_detail_marks_a_remembered_name():
    app = bare_app()
    dev = Device(ip="192.168.0.8", remembered_name="Kettle")
    app._devices = [dev]
    out = render(app._detail_renderable(dev))
    assert "Kettle  (last known)" in out
    dev.mdns_name = "Kettle"  # live name again -> plain
    assert "(last known)" not in render(app._detail_renderable(dev))


async def test_no_history_still_tracks_the_session(monkeypatch):
    saves = []
    monkeypatch.setattr(tui.history, "load", lambda: {"X": {}})
    monkeypatch.setattr(tui.history, "save", lambda recs: saves.append(recs))
    dev = Device(ip="192.168.0.5", mac="AA:BB")
    app = make_app(monkeypatch, devices=[dev], no_history=True)
    async with app.run_test() as pilot:
        await pilot.pause()
        assert app._history == {}  # nothing loaded from disk
        await run_scan(app, pilot)
        first = dev.first_seen
        assert dev.ever_seen is False
        await run_scan(app, pilot)
        assert dev.first_seen == first  # stable across refreshes
        assert dev.ever_seen is True  # seen earlier this session
    assert saves == []  # never written to disk


def test_detail_scanning_zero_total():
    app = bare_app()
    dev = Device(ip="192.168.0.32", open_ports=[])
    app._devices = [dev]
    app._fullscan = ("192.168.0.32", 0, 0)  # ftotal 0 -> pct 0 branch
    assert "scanning 0%" in render(app._detail_renderable(dev))


# ---- _detail_signature ----------------------------------------------------
def test_detail_signature_placeholder_and_device():
    app = bare_app()
    assert app._detail_signature(None)[0] == "placeholder"
    dev = Device(ip="10.0.0.1")
    app._fullscan = ("10.0.0.1", 1, 2)
    sig = app._detail_signature(dev)
    assert sig[0] == "10.0.0.1"
    assert sig[-1] == ("10.0.0.1", 1, 2)  # fullscan tuple captured when it matches
    app._fullscan = ("10.0.0.9", 1, 2)
    assert app._detail_signature(dev)[-1] is None  # non-matching fullscan -> None


# ---- unmounted guards (query_one raises -> early return) ------------------
def test_refresh_helpers_safe_when_unmounted():
    app = bare_app()
    # None of these should raise even though no widgets are mounted.
    app._refresh_table()
    app._update_status()
    app._refresh_detail()


# ==========================================================================
# Harness-driven tests
# ==========================================================================
def make_app(monkeypatch, *, devices=None, **argkw):
    # Note: not copied — tests may mutate the same list to simulate the LAN changing.
    devs = devices if devices is not None else []

    async def fake_scan(interfaces, **kw):
        return list(devs)

    monkeypatch.setattr(tui, "scan", fake_scan)
    monkeypatch.setattr(tui.net, "discover_interfaces", lambda **kw: [])
    return LanScanApp(make_args(**argkw))


async def run_scan(app, pilot):
    app.action_rescan()
    for _ in range(200):
        await pilot.pause()
        if not app._scanning:
            return
    raise AssertionError("scan did not finish")  # pragma: no cover


async def test_app_populates_table_and_detail(monkeypatch):
    devices = [
        Device(ip="192.168.0.1", is_gateway=True, mdns_name="Router"),
        Device(ip="192.168.0.10", is_self=True),
        Device(ip="192.168.0.20"),
    ]
    app = make_app(monkeypatch, devices=devices)
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        table = app.query_one("#devices", tui.DataTable)
        assert table.row_count == 3
        assert app._selected_ip == "192.168.0.1"
        assert app._scanned_once is True


async def test_new_device_marked_on_second_scan(monkeypatch):
    devices = [Device(ip="192.168.0.1")]
    app = make_app(monkeypatch, devices=devices)
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        assert app._new == set()  # first scan never flags "new"
        devices.append(Device(ip="192.168.0.2"))
        await run_scan(app, pilot)
        assert "192.168.0.2" in app._new


async def test_status_states(monkeypatch):
    app = make_app(monkeypatch)
    async with app.run_test() as pilot:
        await pilot.pause()
        status = app.query_one("#status", tui.Static)
        # Capture whatever _update_status hands to the widget, render it to text.
        last = []
        monkeypatch.setattr(status, "update", lambda r: last.append(r))

        def plain():
            return render(last[-1])

        app._ifaces = [
            Interface("en0", "Wi-Fi", "wifi", "192.168.0.10", 24, "192.168.0.0/24"),
            Interface("en1", "Eth", "ethernet", "10.0.0.2", 16, "10.0.0.0/16"),
        ]

        # scanning: ports phase (done >= total)
        app._scanning, app._ports, app._progress = True, True, (10, 10)
        app._update_status()
        assert "scanning ports" in plain()
        assert "too large to sweep" in plain()

        # scanning: identify phase (ports off)
        app._ports = False
        app._update_status()
        assert "identifying" in plain()
        assert "ports off" in plain()

        # scanning: counted progress
        app._progress = (3, 100)
        app._update_status()
        assert "scanning 3/100" in plain()

        # scanning: indeterminate
        app._progress = (0, 0)
        app._update_status()
        assert "scanning" in plain()

        # paused
        app._scanning, app._paused = False, True
        app._update_status()
        assert "paused" in plain()

        # idle with devices + new + fullscan
        app._paused, app._ports = False, True
        app._devices = [Device(ip="192.168.0.1")]
        app._new = {"192.168.0.1"}
        app._last_scan = time.time()
        app._fullscan = ("192.168.0.1", 50, 100)
        app._update_status()
        assert "1 device" in plain() and "new" in plain() and "full-scan" in plain()

        # fullscan with zero total -> 0%
        app._fullscan = ("192.168.0.1", 0, 0)
        app._update_status()
        assert "full-scan 192.168.0.1 0%" in plain()

        # no interfaces -> "no active interface"
        app._ifaces = []
        app._fullscan = None
        app._update_status()
        assert "no active interface" in plain()


async def test_tick_spin(monkeypatch):
    app = make_app(monkeypatch)
    async with app.run_test() as pilot:
        await pilot.pause()
        # Idle + already scanned once -> early return (spin frame unchanged).
        app._scanning = False
        app._fullscan = None
        app._scanned_once = True
        before = app._spin
        app._tick_spin()
        assert app._spin == before
        # Active -> spinner advances.
        app._scanning = True
        app._tick_spin()
        assert app._spin == (before + 1) % len(tui._SPINNER)
        # Pre-first-scan path also forces a detail repaint.
        app._scanning = False
        app._scanned_once = False
        app._tick_spin()


async def test_spinner_timer_pauses_when_idle_and_wakes_on_activity(monkeypatch):
    app = make_app(monkeypatch)
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        app._tick_spin()  # idle after a scan
        assert not app._spin_timer._active.is_set()  # -> timer paused
        app._paused = True
        app._trigger_scan()  # even a refused trigger...
        assert app._spin_timer._active.is_set()  # ...wakes it
        app._tick_spin()
        assert not app._spin_timer._active.is_set()
        app._paused = False
        app._fullscan = ("192.168.0.1", 0, 1)
        app._wake_spinner()
        assert app._spin_timer._active.is_set()
        app._tick_spin()  # active -> stays awake
        assert app._spin_timer._active.is_set()


def test_spinner_helpers_tolerate_unmounted_app():
    app = bare_app()  # no timer yet
    app._scanned_once = True
    app._tick_spin()  # idle + no timer -> no-op
    app._wake_spinner()


async def test_on_progress(monkeypatch):
    app = make_app(monkeypatch)
    async with app.run_test() as pilot:
        await pilot.pause()
        app._on_progress(5, 100)  # not a multiple of 24 -> stored, no forced repaint
        assert app._progress == (5, 100)
        app._on_progress(24, 100)  # multiple of 24 -> updates status
        assert app._progress == (24, 100)


async def test_actions_export(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    app = make_app(monkeypatch, devices=[Device(ip="192.168.0.1", mac="A0:BB:CC:DD:EE:01")])
    iface = Interface("en0", "Wi-Fi", "wifi", "192.168.0.10", 24, "192.168.0.0/24")
    monkeypatch.setattr(tui.net, "discover_interfaces", lambda **kw: [iface])
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        app.action_export()
        await pilot.pause()
        exports = list(tmp_path.glob("lanscan-*.json"))
        assert len(exports) == 1
        doc = json.loads(exports[0].read_text())
        # The same document `lanscan --once --json` prints.
        assert sorted(doc) == ["devices", "interfaces", "ts", "version"]
        assert [d["ip"] for d in doc["devices"]] == ["192.168.0.1"]
        assert [i["device"] for i in doc["interfaces"]] == ["en0"]


async def test_export_toast_shows_a_bracketed_path_verbatim(monkeypatch, tmp_path):
    # Rich markup read "[old]" in ~/scans/[old] as a tag and dropped it.
    where = tmp_path / "[old]"
    where.mkdir()
    monkeypatch.chdir(where)
    app = make_app(monkeypatch, devices=[Device(ip="192.168.0.1")])
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        notes = []
        monkeypatch.setattr(app, "notify", lambda *a, **k: notes.append((a, k)))
        app.action_export()
        await pilot.pause()
        (note,) = [(a, k) for a, k in notes if k.get("title") == "Exported"]
        assert "[old]" in note[0][0] and note[1]["markup"] is False


async def test_export_nothing(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    app = make_app(monkeypatch)
    async with app.run_test() as pilot:
        await pilot.pause()
        app._devices = []
        app.action_export()
        await pilot.pause()
        assert list(tmp_path.glob("lanscan-*.json")) == []


async def test_export_failure(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    app = make_app(monkeypatch, devices=[Device(ip="192.168.0.1")])
    async with app.run_test() as pilot:
        await run_scan(app, pilot)

        def boom(*a, **k):
            raise OSError("disk full")

        monkeypatch.setattr(tui.Path, "write_text", boom)
        notes = []
        monkeypatch.setattr(app, "notify", lambda *a, **k: notes.append((a, k)))
        app.action_export()
        await pilot.pause()
        assert list(tmp_path.glob("lanscan-*.json")) == []
        (note,) = [(a, k) for a, k in notes if "disk full" in str(a)]
        assert note[1]["markup"] is False  # "[Errno …]" must not parse as markup


async def test_toggle_ports(monkeypatch):
    app = make_app(monkeypatch, devices=[Device(ip="192.168.0.1", open_ports=[80])])
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        assert app._ports is False  # --no-ports default in make_args
        app.action_toggle_ports()  # -> on, triggers a rescan
        assert app._ports is True
        for _ in range(100):
            await pilot.pause()
            if not app._scanning:
                break
        app.action_toggle_ports()  # -> off, clears open ports inline
        assert app._ports is False
        assert app._devices[0].open_ports == []


async def test_toggle_ports_off_keeps_full_scan(monkeypatch):
    dev = Device(ip="192.168.0.1", open_ports=[80, 443])
    app = make_app(monkeypatch, devices=[dev])
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        app._ports = True
        app._full_ports = {"192.168.0.1": [443]}  # a prior full-scan result
        app.action_toggle_ports()  # off
        assert app._devices[0].open_ports == [80, 443]  # untouched (full-scan kept)


async def test_toggle_pause(monkeypatch):
    app = make_app(monkeypatch)
    async with app.run_test() as pilot:
        await pilot.pause()
        assert app._paused is False
        app.action_toggle_pause()
        assert app._paused is True
        # A paused trigger is a no-op.
        app._trigger_scan()
        assert app._scanning is False


async def test_pause_stops_only_auto_refresh(monkeypatch):
    # README: `p` pauses auto-refresh. A key the user presses still scans.
    app = make_app(monkeypatch, devices=[Device(ip="192.168.0.1")])
    monkeypatch.setattr(app, "set_timer", lambda *a, **kw: None)
    async with app.run_test() as pilot:
        await pilot.pause()
        app.action_toggle_pause()
        await run_scan(app, pilot)  # `r` while paused
        assert app._scanned_once is True
        assert [d.ip for d in app._devices] == ["192.168.0.1"]
        app.action_toggle_ports()  # `o` (on) while paused
        assert app._scanning is True
        for _ in range(100):
            await pilot.pause()
            if not app._scanning:
                break
        app.action_cycle_kind()  # `a` while paused
        assert app._scanning is True
        for _ in range(100):
            await pilot.pause()
            if not app._scanning:
                break
        assert app._kind == "wifi" and app._scanned_once is True
        assert app._paused is True


async def test_cycle_kind(monkeypatch):
    app = make_app(monkeypatch)
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        assert app._kind is None
        app.action_cycle_kind()
        assert app._kind == "wifi"
        for _ in range(100):
            await pilot.pause()
            if not app._scanning:
                break
        assert app._scanned_once is True


async def test_cycle_kind_while_scanning_rescans_the_new_scope(monkeypatch):
    # A scope change mid-scan: the in-flight run's results describe the *old* scope,
    # so they must be dropped and a rescan issued — action_cycle_kind's own
    # _trigger_scan() is swallowed by the `_scanning` guard.
    gate = asyncio.Event()
    kinds = []

    def fake_discover(only_kind=None, **kw):
        kinds.append(only_kind)
        return []

    async def fake_scan(interfaces, **kw):
        if not gate.is_set():
            await gate.wait()
            return [Device(ip="10.0.0.7", interface="en1")]  # ethernet host
        return [Device(ip="192.168.0.9", interface="en0")]  # wi-fi host

    monkeypatch.setattr(tui, "scan", fake_scan)
    monkeypatch.setattr(tui.net, "discover_interfaces", fake_discover)
    app = LanScanApp(make_args())
    # Neuter on_mount's one-shot 1.2s warm-up timer: left alone it fires mid-test
    # and rescans anyway, masking the missing re-trigger this test is about.
    monkeypatch.setattr(app, "set_timer", lambda *a, **kw: None)
    async with app.run_test() as pilot:
        await pilot.pause()
        app.action_rescan()
        await pilot.pause()
        assert app._scanning is True
        app.action_cycle_kind()  # -> "wifi" while the all-scope scan runs
        gate.set()
        for _ in range(200):
            await pilot.pause()
            if not app._scanning and len(kinds) > 1:
                break
        assert kinds == [None, "wifi"]  # rescanned, new scope
        assert [d.ip for d in app._devices] == ["192.168.0.9"]  # old-scope rows dropped


async def test_cycle_kind_then_cancel_does_not_start_a_new_scan(monkeypatch):
    # Same scope change, but the worker is cancelled instead of finishing. `finally`
    # still runs, and re-triggering from there would start a full sweep that outlives
    # teardown — workers.cancel_all() does not await App-level workers, so it would
    # race on_unmount's mdns.stop()/history.save(). Cancellation must suppress it.
    gate = asyncio.Event()
    kinds = []

    def fake_discover(only_kind=None, **kw):
        kinds.append(only_kind)
        return []

    async def fake_scan(interfaces, **kw):
        await gate.wait()  # never released: this run only ever gets cancelled
        return []

    monkeypatch.setattr(tui, "scan", fake_scan)
    monkeypatch.setattr(tui.net, "discover_interfaces", fake_discover)
    app = LanScanApp(make_args())
    monkeypatch.setattr(app, "set_timer", lambda *a, **kw: None)
    async with app.run_test() as pilot:
        await pilot.pause()
        app.action_rescan()
        await pilot.pause()
        assert app._scanning is True
        app.action_cycle_kind()  # -> "wifi" while the all-scope scan runs
        app.workers.cancel_all()  # what quitting does
        for _ in range(200):
            await pilot.pause()
            if not app._scanning:
                break
        assert kinds == [None]  # no second scan was started
        assert app._scanning is False


async def test_scroll_detail(monkeypatch):
    app = make_app(monkeypatch, devices=[Device(ip="192.168.0.1")])
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        app.action_scroll_detail_down()
        app.action_scroll_detail_up()
        await pilot.pause()


async def test_rescan_blocked_while_scanning(monkeypatch):
    app = make_app(monkeypatch)
    async with app.run_test() as pilot:
        await pilot.pause()
        app._scanning = True  # pretend a scan is in flight
        app._trigger_scan()  # guarded -> does not start another
        # nothing to assert beyond "no crash"; the guard branch is exercised


# ---- scan worker error / cancel paths ------------------------------------
async def test_scan_reports_failure(monkeypatch):
    app = make_app(monkeypatch)

    async def boom(interfaces, **kw):
        raise OSError(24, "Too many open files")  # str() -> "[Errno 24] ..."

    monkeypatch.setattr(tui, "scan", boom)
    notes = []
    async with app.run_test() as pilot:
        monkeypatch.setattr(app, "notify", lambda *a, **k: notes.append((a, k)))
        await run_scan(app, pilot)
        # The "[Errno 24]" text must reach the toast verbatim, not as Rich markup.
        (note,) = [(a, k) for a, k in notes if "Too many open files" in str(a)]
        assert note[1]["markup"] is False


async def test_scan_cancelled(monkeypatch):
    app = make_app(monkeypatch)
    gate = asyncio.Event()

    async def hang(interfaces, **kw):
        await gate.wait()
        return []

    monkeypatch.setattr(tui, "scan", hang)
    async with app.run_test() as pilot:
        await pilot.pause()
        app.action_rescan()
        await pilot.pause()
        assert app._scanning is True
        for worker in list(app.workers):
            worker.cancel()
        for _ in range(100):
            await pilot.pause()
            if not app._scanning:
                break
        assert app._scanning is False


# ---- row events -----------------------------------------------------------
class _RowKey:
    def __init__(self, value):
        self.value = value


class _RowEvent:
    def __init__(self, value, *, none_key=False):
        self.row_key = None if none_key else _RowKey(value)


async def test_row_highlighted(monkeypatch):
    app = make_app(monkeypatch, devices=[Device(ip="192.168.0.1"), Device(ip="192.168.0.2")])
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        app.on_data_table_row_highlighted(_RowEvent("192.168.0.2"))
        assert app._selected_ip == "192.168.0.2"
        # None row key / value -> ignored, selection unchanged.
        app.on_data_table_row_highlighted(_RowEvent(None, none_key=True))
        app.on_data_table_row_highlighted(_RowEvent(None))
        assert app._selected_ip == "192.168.0.2"


async def test_row_selected_triggers_connect(monkeypatch):
    app = make_app(monkeypatch, devices=[Device(ip="192.168.0.1")])
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        warned = []
        monkeypatch.setattr(app, "notify", lambda *a, **k: warned.append((a, k)))
        app.on_data_table_row_selected(_RowEvent("192.168.0.1"))
        await pilot.pause()
        # No open ports -> a warning notification, no picker.
        assert warned
        # A row-selected event with no key still routes to connect (selection kept).
        app.on_data_table_row_selected(_RowEvent(None, none_key=True))
        await pilot.pause()


# ---- connect / PortPicker -------------------------------------------------
async def test_connect_no_selection(monkeypatch):
    app = make_app(monkeypatch)
    async with app.run_test() as pilot:
        await pilot.pause()
        app._devices = []
        app._selected_ip = None
        app.action_connect()  # no device -> early return
        await pilot.pause()


async def test_connect_no_open_ports(monkeypatch):
    app = make_app(monkeypatch, devices=[Device(ip="192.168.0.1", open_ports=[])])
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        warned = []
        monkeypatch.setattr(app, "notify", lambda *a, **k: warned.append((a, k)))
        app.action_connect()
        await pilot.pause()
        assert any("full-scan" in str(a) for a, k in warned)


async def test_connect_picks_port_and_launches(monkeypatch):
    dev = Device(ip="192.168.0.1", open_ports=[22, 9999])  # 9999 has no name
    app = make_app(monkeypatch, devices=[dev])
    calls = []
    monkeypatch.setattr(
        tui.launch, "launch", lambda ip, port, svc: calls.append((ip, port, svc)) or (True, "ok")
    )
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        app.action_connect()
        await pilot.pause()
        picker = app.screen
        assert isinstance(picker, PortPicker)

        class _Opt:
            id = "22"

        class _Sel:
            option = _Opt()

        picker.on_option_list_option_selected(_Sel())
        await pilot.pause()
        assert calls == [("192.168.0.1", 22, "ssh")]


async def test_connect_launch_failure_notifies(monkeypatch):
    dev = Device(ip="192.168.0.1", open_ports=[80])
    app = make_app(monkeypatch, devices=[dev])
    err = "couldn't launch: [Errno 2] No such file or directory: '[x]'"
    monkeypatch.setattr(tui.launch, "launch", lambda ip, port, svc: (False, err))
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        notes = []
        monkeypatch.setattr(app, "notify", lambda *a, **k: notes.append((a, k)))
        app.action_connect()
        await pilot.pause()
        app.screen.on_option_list_option_selected(
            type("S", (), {"option": type("O", (), {"id": "80"})()})()
        )
        await pilot.pause()
        (note,) = [(a, k) for a, k in notes if a and a[0] == err]
        assert note[1] == {
            "title": "Connect 192.168.0.1:80",
            "severity": "error",
            "markup": False,
        }  # the OSError text is not markup


async def test_port_picker_cancel(monkeypatch):
    dev = Device(ip="192.168.0.1", open_ports=[80])
    app = make_app(monkeypatch, devices=[dev])
    launched = []
    monkeypatch.setattr(tui.launch, "launch", lambda *a: launched.append(a) or (True, "ok"))
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        app.action_connect()
        await pilot.pause()
        app.screen.action_cancel()  # dismiss(None) -> _launch_port returns early
        await pilot.pause()
        assert launched == []


# ---- full scan worker -----------------------------------------------------
async def test_full_scan_no_device(monkeypatch):
    app = make_app(monkeypatch)
    async with app.run_test() as pilot:
        await pilot.pause()
        app._devices = []
        app._selected_ip = None
        warned = []
        monkeypatch.setattr(app, "notify", lambda *a, **k: warned.append((a, k)))
        app.action_full_scan()
        await pilot.pause()
        assert any("Select a device" in str(a) for a, k in warned)


async def test_full_scan_second_press_without_worker(monkeypatch):
    # A full-scan is flagged but its worker handle is gone -> second press just returns.
    app = make_app(monkeypatch)
    async with app.run_test() as pilot:
        await pilot.pause()
        app._fullscan = ("192.168.0.1", 0, 100)
        app._fullscan_worker = None
        app.action_full_scan()
        await pilot.pause()
        assert app._fullscan == ("192.168.0.1", 0, 100)


async def test_full_scan_progress_when_selection_moved(monkeypatch):
    dev = Device(ip="192.168.0.1")
    app = make_app(monkeypatch, devices=[dev])

    async def fake_full(ip, *, progress=None, **kw):
        app._selected_ip = "192.168.0.99"  # selection moved away from the target
        if progress:
            progress(100, 200)  # prog sees selected != ip -> no detail repaint
        return [80]

    monkeypatch.setattr(tui.ports, "full_scan", fake_full)
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        app._selected_ip = "192.168.0.1"
        app.action_full_scan()
        for _ in range(200):
            await pilot.pause()
            if app._fullscan is None and "192.168.0.1" in app._full_ports:
                break
        assert app._full_ports["192.168.0.1"] == [80]


async def test_apply_merges_kept_full_scan_results(monkeypatch):
    # A regular rescan must fold any retained full-scan ports back into the device.
    dev = Device(ip="192.168.0.1", open_ports=[80])
    app = make_app(monkeypatch, devices=[dev])
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        app._full_ports = {"192.168.0.1": [2222, 50000]}  # outside the refresh's port set
        await run_scan(app, pilot)
        assert app._devices[0].open_ports == [80, 2222, 50000]


async def test_apply_drops_a_full_scan_port_the_refresh_found_closed(monkeypatch):
    # The refresh probes the common ports itself: one of them that the full scan
    # saw open and this probe did not is closed now, and it stays dropped.
    devs = [Device(ip="192.168.0.1", open_ports=[80])]
    app = make_app(monkeypatch, devices=devs, no_ports=False)
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        app._full_ports = {"192.168.0.1": [80, 443, 50000]}
        devs[0] = Device(ip="192.168.0.1", open_ports=[80])
        await run_scan(app, pilot)
        assert app._devices[0].open_ports == [80, 50000]
        assert app._full_ports["192.168.0.1"] == [80, 50000]


async def test_apply_keeps_full_scan_ports_when_the_refresh_probed_none(monkeypatch):
    # With the port scan off the refresh says nothing about any port.
    devs = [Device(ip="192.168.0.1")]
    app = make_app(monkeypatch, devices=devs, no_ports=True)
    assert app._ports is False
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        app._full_ports = {"192.168.0.1": [443, 50000]}
        await run_scan(app, pilot)
        assert app._devices[0].open_ports == [443, 50000]


async def test_full_scan_ports_do_not_pass_to_a_new_host_on_the_same_ip(monkeypatch):
    old = Device(ip="192.168.0.1", mac="AA:AA:AA:AA:AA:01", open_ports=[22])
    devs = [old]
    app = make_app(monkeypatch, devices=devs)

    async def fake_full(ip, *, progress=None, **kw):
        return [22, 50000]

    monkeypatch.setattr(tui.ports, "full_scan", fake_full)
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        app._selected_ip = "192.168.0.1"
        app.action_full_scan()
        for _ in range(200):
            await pilot.pause()
            if app._fullscan is None and "192.168.0.1" in app._full_ports:
                break
        # The same host on a later refresh keeps its result.
        devs[0] = Device(ip="192.168.0.1", mac="AA:AA:AA:AA:AA:01", open_ports=[22])
        await run_scan(app, pilot)
        assert app._devices[0].open_ports == [22, 50000]
        # Another host takes the address: the result does not describe it.
        devs[0] = Device(ip="192.168.0.1", mac="BB:BB:BB:BB:BB:02", open_ports=[80])
        await run_scan(app, pilot)
        assert app._devices[0].open_ports == [80]
        assert "192.168.0.1" not in app._full_ports
        # The first host comes back: its old result stays gone.
        devs[0] = Device(ip="192.168.0.1", mac="AA:AA:AA:AA:AA:01", open_ports=[22])
        await run_scan(app, pilot)
        assert app._devices[0].open_ports == [22]


async def test_full_scan_success(monkeypatch):
    dev = Device(ip="192.168.0.1", open_ports=[22])
    other = Device(ip="192.168.0.2")  # a non-target row the merge loop must skip
    app = make_app(monkeypatch, devices=[dev, other])

    async def fake_full(ip, *, progress=None, **kw):
        if progress:
            progress(100, 200)  # exercises the live-progress callback (selected == ip)
        return list(range(1, 20))  # 19 ports -> notify truncates with "…"

    monkeypatch.setattr(tui.ports, "full_scan", fake_full)
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        app._selected_ip = "192.168.0.1"
        app.action_full_scan()
        for _ in range(200):
            await pilot.pause()
            if app._fullscan is None and "192.168.0.1" in app._full_ports:
                break
        assert app._full_ports["192.168.0.1"] == list(range(1, 20))
        assert 22 in app._devices[0].open_ports  # merged with the curated result
        assert app._devices[1].open_ports == []  # other device left untouched


async def test_full_scan_empty_result(monkeypatch):
    dev = Device(ip="192.168.0.1")
    app = make_app(monkeypatch, devices=[dev])

    async def fake_full(ip, *, progress=None, **kw):
        return []

    monkeypatch.setattr(tui.ports, "full_scan", fake_full)
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        app._selected_ip = "192.168.0.1"
        app.action_full_scan()
        for _ in range(200):
            await pilot.pause()
            if app._fullscan is None and "192.168.0.1" in app._full_ports:
                break
        assert app._full_ports["192.168.0.1"] == []


async def test_full_scan_failure(monkeypatch):
    dev = Device(ip="192.168.0.1")
    app = make_app(monkeypatch, devices=[dev])

    async def boom(ip, *, progress=None, **kw):
        raise RuntimeError("full scan died")

    monkeypatch.setattr(tui.ports, "full_scan", boom)
    notes = []
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        monkeypatch.setattr(app, "notify", lambda *a, **k: notes.append((a, k)))
        app._selected_ip = "192.168.0.1"
        app.action_full_scan()
        for _ in range(200):
            await pilot.pause()
            if app._fullscan is None:
                break
        assert any("died" in str(a) or "failed" in str(a) for a, k in notes)


async def test_full_scan_cancel(monkeypatch):
    dev = Device(ip="192.168.0.1")
    app = make_app(monkeypatch, devices=[dev])
    gate = asyncio.Event()

    async def hang(ip, *, progress=None, **kw):
        await gate.wait()
        return []

    monkeypatch.setattr(tui.ports, "full_scan", hang)
    async with app.run_test() as pilot:
        await run_scan(app, pilot)
        app._selected_ip = "192.168.0.1"
        app.action_full_scan()
        await pilot.pause()
        assert app._fullscan is not None
        app.action_full_scan()  # second press cancels
        for _ in range(200):
            await pilot.pause()
            if app._fullscan is None:
                break
        assert app._fullscan is None


# ---- mDNS lifecycle on mount/unmount -------------------------------------
class FakeMdns:
    def __init__(self):
        self.started = False
        self.stopped = False

    async def start(self):
        self.started = True

    async def stop(self):
        self.stopped = True

    def snapshot(self):
        return {}


async def test_mdns_started_and_stopped(monkeypatch):
    from lanscan import discovery

    fake = FakeMdns()
    monkeypatch.setattr(discovery, "MdnsDiscovery", lambda: fake)
    monkeypatch.setattr(tui, "scan", _empty_scan)
    monkeypatch.setattr(tui.net, "discover_interfaces", lambda **kw: [])
    app = LanScanApp(make_args(no_mdns=False))
    async with app.run_test() as pilot:
        await pilot.pause()
        assert fake.started is True
        assert app._mdns is fake
    # on_unmount runs on exit
    assert fake.stopped is True


async def test_mdns_start_failure_degrades(monkeypatch):
    from lanscan import discovery

    class BoomMdns(FakeMdns):
        async def start(self):
            raise RuntimeError("no multicast")

    monkeypatch.setattr(discovery, "MdnsDiscovery", BoomMdns)
    monkeypatch.setattr(tui, "scan", _empty_scan)
    monkeypatch.setattr(tui.net, "discover_interfaces", lambda **kw: [])
    app = LanScanApp(make_args(no_mdns=False))
    async with app.run_test() as pilot:
        await pilot.pause()
        assert app._mdns is None  # failure -> mDNS quietly disabled


# ---- device history lifecycle --------------------------------------------
async def test_history_lifecycle(monkeypatch):
    loaded = {"AA:BB": {"first_seen": 1.0, "last_seen": 1.0, "name": "Old", "count": 5}}
    saves = []
    monkeypatch.setattr(tui.history, "load", lambda: dict(loaded))
    monkeypatch.setattr(tui.history, "save", lambda recs: saves.append(dict(recs)))
    dev = Device(ip="192.168.0.5", mac="AA:BB")
    app = make_app(monkeypatch, devices=[dev], no_history=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        assert app._history == loaded  # loaded on mount
        await run_scan(app, pilot)
        assert dev.first_seen == 1.0  # returning device inherits stored first_seen
        assert dev.ever_seen is True
        assert saves  # persisted during _apply
    assert len(saves) >= 2  # also saved on unmount


async def test_history_pruned_to_cap_on_apply(monkeypatch):
    # merge() prunes by returning a new map; _apply must adopt it, or history.json
    # grows past MAX_RECORDS forever (every randomised phone MAC is a fresh key).
    monkeypatch.setattr(tui.history, "MAX_RECORDS", 2)
    loaded = {"OLD": {"last_seen": 1.0}, "MID": {"last_seen": 2.0}}
    saves = []
    monkeypatch.setattr(tui.history, "load", lambda: dict(loaded))
    monkeypatch.setattr(tui.history, "save", lambda recs: saves.append(dict(recs)))
    app = make_app(monkeypatch, devices=[Device(ip="192.168.0.5", mac="NEW")], no_history=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        await run_scan(app, pilot)
        assert set(app._history) == {"MID", "NEW"}  # oldest record dropped
        assert set(saves[-1]) == {"MID", "NEW"}  # and that's what got written


async def _empty_scan(interfaces, **kw):
    return []
