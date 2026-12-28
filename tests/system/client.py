# SPDX-License-Identifier: GPL-3.0-or-later
"""A program on the bus, driven by the tests over its standard input and output, one JSON object per line.

In:   {"id": 1, "call": [interface, method, signature, arguments]}   a {"secret": text} becomes a descriptor, by default
      a pipe, with "via": "memfd" or "socket" another one, with "via": "stuck" one that never ends
      {"id": 2, "unlock": [uid, pin]}                                to the unlock socket; how many answers came back
      {"foreground": false}                                          what the agent answers to Begin
Out:  {"id": 1, "result": [...]}  descriptors are read and become {"secret": text}
      {"id": 1, "error": name, "message": text}
      {"signal": [interface, name]}
      {"agent": [method, arguments]}
"""
import json
import os
import socket
import struct
import sys
import threading

import gi

gi.require_version("Gio", "2.0")
gi.require_version("GioUnix", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

NAME = "io.github.masterxq.Keyhold1"
PATH = "/io/github/masterxq/Keyhold1"
AGENT = f"""<node><interface name="{NAME}.Agent">
<method name="Begin"><arg type="s" direction="in"/><arg type="a{{sv}}" direction="in"/><arg type="b" direction="out"/></method>
<method name="Update"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="a{{sv}}" direction="in"/></method>
<method name="End"><arg type="s" direction="in"/><arg type="s" direction="in"/></method>
</interface></node>"""
state = {"foreground": True}
keep = []


def out(**message):
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def descriptor(text, via="pipe"):
    data = text.encode()
    if via == "memfd":
        fd = os.memfd_create("test", os.MFD_ALLOW_SEALING)
        os.write(fd, data)
        return fd
    if via == "socket":
        ours, theirs = socket.socketpair()
        ours.sendall(data)
        ours.close()
        return theirs.detach()
    if via == "file":
        path = os.path.expanduser("~/pin")
        with open(path, "wb") as file:
            file.write(data)
        return os.open(path, os.O_RDONLY)
    reading, writing = os.pipe()
    os.write(writing, data)
    if via == "stuck":
        keep.append(writing)
    else:
        os.close(writing)
    return reading


def on_call(connection, sender, path, interface, method, parameters, invocation):
    out(agent=[method, parameters.unpack()])
    invocation.return_value(GLib.Variant("(b)", (state["foreground"],)) if method == "Begin" else None)


def call(number, interface, method, signature, arguments):
    fds = Gio.UnixFDList()

    def convert(value):
        if isinstance(value, dict) and "secret" in value:
            fd = descriptor(value["secret"], value.get("via", "pipe"))
            index = fds.append(fd)
            os.close(fd)
            return index
        return value

    def variants(value):
        # options: only text and truth values
        return {k: GLib.Variant("b" if isinstance(v, bool) else "s", v) for k, v in value.items()}

    values = tuple(variants(a) if isinstance(a, dict) and "secret" not in a else convert(a) for a in arguments)

    def done(connection, result):
        try:
            reply, got = connection.call_with_unix_fd_list_finish(result)
        except GLib.Error as error:
            name = Gio.DBusError.get_remote_error(error) or "local"
            out(id=number, error=name, message=error.message.split(": ", 1)[-1])
            return
        values = list(reply.unpack())
        if reply.get_type_string() == "(h)":
            with os.fdopen(got.get(values[0]), "rb") as file:
                values = [{"secret": file.read().decode("latin-1")}]
        out(id=number, result=values)

    bus.call_with_unix_fd_list(NAME, PATH, interface, method, GLib.Variant(signature, values), None,
                               Gio.DBusCallFlags.NONE, GLib.MAXINT32, fds, None, done)


def unlock(number, uid, pin):
    data = pin.encode()
    message = (b"KH\x01\x00" + struct.pack("<HHI", 0x100, 2, 0) + struct.pack("<HHII", 8, 0, 4, uid)
               + struct.pack("<HHI", 16, 0, len(data)) + data)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
        connection.connect("/run/keyhold/unlock.sock")
        connection.settimeout(10)
        answers = 0
        try:
            # who is refused may find nobody there any more
            connection.send(message)
            while connection.recv(256):
                answers += 1
        except OSError:
            pass
    out(id=number, result=[answers])


def handle(line):
    message = json.loads(line)
    if "call" in message:
        call(message["id"], *message["call"])
    elif "unlock" in message:
        unlock(message["id"], *message["unlock"])
    else:
        state.update(message)
        out(id=message.get("id"), result=[])


def read():
    for line in sys.stdin:
        GLib.idle_add(handle, line)
    GLib.idle_add(loop.quit)


loop = GLib.MainLoop()
bus = Gio.bus_get_sync(Gio.BusType.SYSTEM)
bus.signal_subscribe(NAME, None, None, PATH, None, Gio.DBusSignalFlags.NONE,
                     lambda c, s, path, interface, name, p: out(signal=[interface, name]))
bus.register_object("/agent", Gio.DBusNodeInfo.new_for_xml(AGENT).interfaces[0], on_call, None, None)
threading.Thread(target=read, daemon=True).start()
out(name=bus.get_unique_name())
loop.run()
