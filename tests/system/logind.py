# SPDX-License-Identifier: GPL-3.0-or-later
"""As much of logind as keyhold looks at: a session of a user whose LockedHint changes. Lines on standard input:
"<uid> lock" and "<uid> unlock"."""
import sys
import threading

import gi

gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

SESSION = "org.freedesktop.login1.Session"
XML = f"""<node><interface name="{SESSION}">
<property name="User" type="(uo)" access="read"/><property name="LockedHint" type="b" access="read"/></interface></node>"""
bus = Gio.bus_get_sync(Gio.BusType.SYSTEM)
hint = {}


def handle(line):
    uid, action = line.split()
    path = f"/org/freedesktop/login1/session/_{uid}"
    if uid not in hint:
        bus.register_object(path, Gio.DBusNodeInfo.new_for_xml(XML).interfaces[0], None,
                            lambda c, s, p, i, name: GLib.Variant("(uo)", (int(uid), "/user")) if name == "User"
                            else GLib.Variant("b", hint[uid]), None)
    hint[uid] = action == "lock"
    bus.emit_signal(None, path, "org.freedesktop.DBus.Properties", "PropertiesChanged",
                    GLib.Variant("(sa{sv}as)", (SESSION, {"LockedHint": GLib.Variant("b", hint[uid])}, [])))


def read():
    for line in sys.stdin:
        GLib.idle_add(handle, line)


Gio.bus_own_name_on_connection(bus, "org.freedesktop.login1", Gio.BusNameOwnerFlags.NONE, None, None)
threading.Thread(target=read, daemon=True).start()
print("ready", flush=True)
GLib.MainLoop().run()
