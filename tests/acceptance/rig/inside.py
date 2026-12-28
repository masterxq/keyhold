# SPDX-License-Identifier: GPL-3.0-or-later
"""The part of the bench that lives in the session of the test phone: touch, keys, screenshots, what is on the screen.

Runs in the container as the session user. One JSON request per line on stdin, one JSON answer per line on stdout.
Coordinates are logical points (415 x 946), as in the accessibility tree of the full screen windows.
"""
import json
import os
import subprocess
import sys
import time
import traceback

for line in subprocess.run(["systemctl", "--user", "show-environment"], capture_output=True, text=True).stdout.splitlines():
    name, _, value = line.partition("=")
    if value.startswith("$'"):
        value = value[2:-1]
    os.environ.setdefault(name, value)
os.environ["WAYLAND_DISPLAY"] = os.environ.get("WAYLAND_DISPLAY", "wayland-0")

import gi  # noqa: E402

gi.require_version("Gio", "2.0")
gi.require_version("Atspi", "2.0")
from gi.repository import Atspi, Gio, GLib  # noqa: E402

PROTOCOLS = "/usr/local/lib/acceptance"  # made from the XML files by the Dockerfile


class Input:
    """Touch and keys through the fake input protocol of KWin."""

    def __init__(self):
        sys.path.insert(0, PROTOCOLS)
        from fakeinput.fake_input import OrgKdeKwinFakeInput
        from pywayland.client import Display
        self.display = Display(os.environ["WAYLAND_DISPLAY"])
        self.display.connect()
        self.device = None
        registry = self.display.get_registry()

        def on_global(reg, name, interface, version):
            if interface == "org_kde_kwin_fake_input":
                self.device = reg.bind(name, OrgKdeKwinFakeInput, min(version, 6))
        registry.dispatcher["global"] = on_global
        self.registry = registry
        self.display.roundtrip()
        self.device.authenticate("keyhold acceptance", "test bench")
        self.display.roundtrip()

    def tap(self, x, y, hold=0.07):
        self.device.touch_down(0, float(x), float(y))
        self.device.touch_frame()
        self.display.flush()
        time.sleep(hold)
        self.device.touch_up(0)
        self.device.touch_frame()
        self.display.roundtrip()

    def swipe(self, x0, y0, x1, y1, duration=0.25, steps=15):
        self.device.touch_down(0, float(x0), float(y0))
        self.device.touch_frame()
        self.display.flush()
        for i in range(1, steps + 1):
            time.sleep(duration / steps)
            self.device.touch_motion(0, x0 + (x1 - x0) * i / steps, y0 + (y1 - y0) * i / steps)
            self.device.touch_frame()
            self.display.flush()
        self.device.touch_up(0)
        self.device.touch_frame()
        self.display.roundtrip()

    def keysym(self, sym):
        for state in (1, 0):
            self.device.keyboard_keysym(sym, state)
            self.display.roundtrip()
            time.sleep(0.015)


NAMED = {"Return": 0xFF0D, "Escape": 0xFF1B, "Tab": 0xFF09, "BackSpace": 0xFF08}
_input = None


def device():
    global _input
    if _input is None:
        _input = Input()
    return _input


def tap(x, y, hold=0.07):
    device().tap(x, y, hold)


def swipe(x0, y0, x1, y1, duration=0.25):
    device().swipe(x0, y0, x1, y1, duration)


def key(name):
    device().keysym(NAMED[name])


def text(value):
    for ch in value:
        device().keysym(ord(ch))
        time.sleep(0.02)


def screenshot(path):
    """The whole screen as PNG, also above the lock screen."""
    from PIL import Image
    read, write = os.pipe()
    bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    fds = Gio.UnixFDList.new()
    index = fds.append(write)
    os.close(write)
    chunks = []
    import threading

    def drain():
        while True:
            block = os.read(read, 1 << 20)
            if not block:
                return
            chunks.append(block)
    reader = threading.Thread(target=drain)
    reader.start()
    answer, _ = bus.call_with_unix_fd_list_sync(
        "org.kde.KWin", "/org/kde/KWin/ScreenShot2", "org.kde.KWin.ScreenShot2", "CaptureWorkspace",
        GLib.Variant("(a{sv}h)", ({"native-resolution": GLib.Variant("b", True)}, index)), None, 0, 10000, fds, None)
    fds = None
    reader.join(10)
    info = answer.unpack()[0]
    raw = b"".join(chunks)
    Image.frombuffer("RGBA", (info["width"], info["height"]), raw, "raw", "BGRA", info["stride"], 1) \
        .convert("RGB").save(path, compress_level=1)
    return [info["width"], info["height"]]


SHOWN = (Atspi.StateType.SHOWING, Atspi.StateType.VISIBLE)


def _walk(node, app, out, depth):
    if node is None or depth > 60:
        return
    try:
        states = node.get_state_set()
        role = node.get_role_name()
        if depth > 1 and not all(states.contains(s) for s in SHOWN):
            return
        name = node.get_name() or ""
        rect = None
        component = node.get_component_iface()
        if component:
            e = component.get_extents(Atspi.CoordType.WINDOW)
            rect = [e.x, e.y, e.width, e.height]
        content = ""
        if node.get_text_iface() is not None:
            content = Atspi.Text.get_text(node, 0, -1) or ""
        if name or content or role in ("password text", "text", "entry", "push button", "button", "dialog", "frame", "window"):
            out.append({"app": app, "role": role, "name": name, "text": content, "description": node.get_description() or "",
                        "rect": rect, "enabled": states.contains(Atspi.StateType.ENABLED),
                        "focused": states.contains(Atspi.StateType.FOCUSED),
                        "active": states.contains(Atspi.StateType.ACTIVE), "depth": depth})
        for i in range(node.get_child_count()):
            _walk(node.get_child_at_index(i), app, out, depth + 1)
    except GLib.Error:
        return


def tree(apps=None):
    """Everything on the screen that has a text or can be used, from the accessibility interface."""
    Atspi.init()
    Atspi.set_timeout(400, 1000)  # a program that waits for the wallet does not answer; go on without it
    desktop = Atspi.get_desktop(0)
    out = []
    for i in range(desktop.get_child_count()):
        try:
            app = desktop.get_child_at_index(i)
            if app is None:
                continue
            app.clear_cache()
            name = app.get_name() or ""
        except GLib.Error:
            continue
        if apps and name not in apps:
            continue
        _walk(app, name, out, 0)
    return out


def dbus(bus, dest, path, interface, method, signature=None, args=(), timeout=5000):
    connection = Gio.bus_get_sync(Gio.BusType.SYSTEM if bus == "system" else Gio.BusType.SESSION, None)
    result = connection.call_sync(dest, path, interface, method, GLib.Variant(signature, tuple(args)) if signature else None,
                                  None, 0, timeout, None)
    return result.unpack()


def kwin(script):
    """Runs a script in KWin (the window manager's own view); print() lines come back through the journal."""
    path = "/tmp/acceptance-%d.js" % time.monotonic_ns()
    with open(path, "w") as f:
        f.write(script)
    number = dbus("session", "org.kde.KWin", "/Scripting", "org.kde.kwin.Scripting", "loadScript", "(ss)", [path, path])[0]
    dbus("session", "org.kde.KWin", "/Scripting/Script%d" % number, "org.kde.kwin.Script", "run")
    time.sleep(0.2)
    dbus("session", "org.kde.KWin", "/Scripting", "org.kde.kwin.Scripting", "unloadScript", "(s)", [path])
    os.remove(path)


def bring_to_front(program):
    kwin("for (const w of workspace.windowList()) if (w.resourceClass.toLowerCase().includes(%s)) workspace.activeWindow = w;"
         % json.dumps(program.lower()))


CALLS = {f.__name__: f for f in (tap, swipe, key, text, screenshot, tree, dbus, bring_to_front)}


def main():
    for line in sys.stdin:
        request = json.loads(line)
        try:
            answer = {"ok": CALLS[request["call"]](*request.get("args", []), **request.get("kw", {}))}
        except Exception as e:  # the caller gets every failure
            answer = {"error": "%s: %s" % (type(e).__name__, e), "trace": traceback.format_exc()}
        print(json.dumps(answer), flush=True)


if __name__ == "__main__":
    main()
