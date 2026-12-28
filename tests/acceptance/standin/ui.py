#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Stand-in for what the shell and the settings show.   ui.py <agent|change-pin|recovery|restore|setup|new-pin>"""
import os
import subprocess
import sys

import dbus
import dbus.mainloop.glib
import dbus.service
from PyQt6.QtCore import QObject, QTimer, QUrl, pyqtProperty, pyqtSignal, pyqtSlot
from PyQt6.QtGui import QGuiApplication
from PyQt6.QtQml import QQmlApplicationEngine

NAME, PATH = "io.github.masterxq.Keyhold1", "/io/github/masterxq/Keyhold1"
HERE = os.path.dirname(os.path.abspath(__file__))
MISTAKE = ""
if os.path.exists("/etc/keyhold-standin"):
    MISTAKE = dict(x.strip().split("=", 1) for x in open("/etc/keyhold-standin") if "=" in x).get("MISTAKE", "")
GERMAN = os.environ.get("LANG", "").startswith("de")


def say(en, de):
    return de if GERMAN and MISTAKE != "untranslated" else en


def give(text):
    read, write = os.pipe()
    os.write(write, text.encode())
    os.close(write)
    fd = dbus.types.UnixFd(read)
    os.close(read)
    return fd


HINTS = {"none": say("Fingerprint or PIN", "Fingerabdruck oder PIN"),
         "first-pin": say("Enter the PIN once after the start", "Nach dem Start einmal die PIN eingeben"),
         "changed": say("The fingerprints have changed, enter the PIN once",
                        "Die Fingerabdrücke wurden geändert, einmal die PIN eingeben"),
         "no-finger": say("Enter PIN", "PIN eingeben"),
         "sensor": say("The fingerprint sensor is not available, enter the PIN",
                       "Der Fingerabdrucksensor ist nicht verfügbar, PIN eingeben")}


class View(QObject):
    changed = pyqtSignal()

    def __init__(self, bus):
        super().__init__()
        self.bus = bus
        self.state = {"visible": False, "app": "", "reason": "", "hint": "", "message": "", "pin": "", "page": "",
                      "code": "", "error": "", "method": "pin"}

    def set(self, **values):
        self.state.update(values)
        self.changed.emit()

    @pyqtProperty("QVariantMap", notify=changed)
    def s(self):
        return self.state

    @pyqtProperty("QVariantMap", constant=True)
    def words(self):
        return {"cancel": say("Cancel", "Abbrechen"), "old": say("Current PIN", "Aktuelle PIN"),
                "new": say("New PIN", "Neue PIN"), "again": say("Repeat new PIN", "Neue PIN wiederholen"),
                "change": say("Change PIN", "PIN ändern"), "next": say("Next", "Weiter"), "later": say("Keep old PIN", "Alte PIN behalten"),
                "code": say("Recovery code", "Wiederherstellungscode"), "set": say("Set PIN", "PIN festlegen"),
                "restore": say("Restore", "Wiederherstellen"), "create": say("Show new code", "Neuen Code anzeigen"),
                "write": "" if MISTAKE == "no-write-it-down" else say("Write this code down and keep it away from the phone. It helps when the PIN does not. An earlier code does not count.",
                             "Schreib diesen Code auf und bewahre ihn getrennt vom Telefon auf. Er hilft, wenn die PIN nicht hilft. Ein früherer Code gilt nicht."),
                "big": os.environ.get("QT_FONT_DPI", "")}

    def settings(self):
        return dbus.Interface(self.bus.get_object(NAME, PATH), NAME + ".Settings")

    # ---- prompt
    @pyqtSlot(str)
    def submitCode(self, code):
        self.agents.SubmitPin(self.prompt, give(code))

    @pyqtSlot(str)
    def digit(self, d):
        self.set(pin=self.state["pin"] + d, message="")

    @pyqtSlot()
    def submit(self):
        pin = self.state["pin"]
        self.set(pin="")
        self.agents.SubmitPin(self.prompt, give(pin))

    @pyqtSlot()
    def cancel(self):
        if MISTAKE != "cancel-does-nothing":
            self.agents.CancelPrompt(self.prompt)

    # ---- settings
    def error(self, e):
        name = e.get_dbus_name().rsplit(".", 1)[-1]
        return {"WrongPin": say("Wrong PIN", "Falsche PIN"),
                "Unavailable": say("The PIN cannot be changed right now, the security chip does not answer",
                                   "Die PIN kann gerade nicht geändert werden, der Sicherheitschip antwortet nicht")
                if MISTAKE != "technical-error" else name,
                "LockedOut": say("Too many attempts. Try again in %s seconds.", "Zu viele Versuche. In %s Sekunden erneut versuchen.")
                % e.get_dbus_message(),
                "BadCode": say("Typing error in the recovery code", "Tippfehler im Wiederherstellungscode"),
                "WrongCode": say("This is not the right recovery code", "Das ist nicht der richtige Wiederherstellungscode")
                }.get(name, name)

    @pyqtSlot(str, str, str)
    def changePin(self, old, new, again):
        if new != again:
            return self.set(error=say("The PINs do not match", "Die PINs stimmen nicht überein"))
        try:
            self.settings().ChangePin(give(old), give(new))
            if MISTAKE == "second-wallet-question":
                return self.set(page="", error="", message="Change the password of the wallet too?")
            QTimer.singleShot(300, QGuiApplication.quit)
        except dbus.DBusException as e:
            self.set(error=self.error(e))

    def show_code(self, fd):
        with os.fdopen(fd.take()) as f:
            self.set(page="code", error="", code=f.read())

    @pyqtSlot(str)
    def beginRecovery(self, pin):
        try:
            self.show_code(self.settings().BeginRecovery(give(pin)))
        except dbus.DBusException as e:
            self.set(error=self.error(e))

    @pyqtSlot()
    def shown(self):
        if MISTAKE == "asks-the-code-back" and self.state["page"] == "code":
            return self.set(page="confirm", code="")
        self.settings().ConfirmRecovery()
        QTimer.singleShot(200, QGuiApplication.quit)

    @pyqtSlot(str)
    def codeTyped(self, code):
        plain = "".join(code.split()).replace("-", "")
        wrong = len(plain) == 12 and not self.settings().CheckCode(give(code))
        self.set(error=say("Typing error in the recovery code", "Tippfehler im Wiederherstellungscode") if wrong else "")

    @pyqtSlot(str, str, str)
    def restore(self, code, pin, again):
        if pin != again:
            return self.set(error=say("The PINs do not match", "Die PINs stimmen nicht überein"))
        try:
            self.settings().Restore(give(code), give(pin))
            self.set(page="done", error="", message=say("Done, the new PIN is valid", "Fertig, die neue PIN gilt"))
        except dbus.DBusException as e:
            self.set(error=self.error(e))

    @pyqtSlot()
    def later(self):
        QGuiApplication.quit()


class Agent(dbus.service.Object):
    def __init__(self, session, system, view):
        super().__init__(system, PATH + "/Agent")
        self.view, self.active = view, 0
        view.agents = dbus.Interface(system.get_object(NAME, PATH), NAME + ".Agents")
        self.front = Front(session, self)
        path = "/tmp/standin-front.js"
        with open(path, "w") as f:
            f.write("""function tell(w) { if (w) callDBus("org.example.standin", "/front", "org.example.standin", "active", w.pid); }
                       workspace.windowActivated.connect(tell); tell(workspace.activeWindow);""")
        n = session.call_blocking("org.kde.KWin", "/Scripting", "org.kde.kwin.Scripting", "loadScript", "ss",
                                  (path, "standin-front"))
        session.call_async("org.kde.KWin", "/Scripting/Script%d" % n, "org.kde.kwin.Script", "run", "", (), None, None)
        view.agents.RegisterAgent(PATH + "/Agent")
        self.session, self.system = session, system
        system.watch_name_owner(NAME, self.service_changed)
        self.first, self.opened, self.networks = True, None, False
        system.add_signal_receiver(self.look, "StatusChanged", NAME + ".Settings")
        session.add_signal_receiver(lambda on: on or QTimer.singleShot(500, self.look), "ActiveChanged",
                                    "org.freedesktop.ScreenSaver", path="/ScreenSaver")
        self.look()
        if MISTAKE == "wallet-closes-with-lock":
            session.add_signal_receiver(lambda on: on and subprocess.run(["pkill", "-x", "ksecretd"], check=False), "ActiveChanged",
                                        "org.freedesktop.ScreenSaver", path="/ScreenSaver")
        if MISTAKE == "talks-after-unlock":
            session.add_signal_receiver(lambda on: on or self.notify("Wallet", "The wallet was opened"), "ActiveChanged",
                                        "org.freedesktop.ScreenSaver", path="/ScreenSaver")

    def look(self):
        """Opens the page that is due after unlocking."""
        try:
            status = self.view.settings().GetStatus()
        except dbus.DBusException:
            return
        if self.session.call_blocking("org.freedesktop.ScreenSaver", "/ScreenSaver", "org.freedesktop.ScreenSaver",
                                      "GetActive", "", ()):
            return
        if not self.networks and MISTAKE != "wifi-stays-in-wallet":
            self.networks = True
            subprocess.Popen("for u in $(nmcli -g uuid,type connection 2>/dev/null | sed -n 's/:802-11-wireless$//p'); do"
                             " [ $(nmcli -g 802-11-wireless-security.psk-flags connection show $u | cut -c1) = 1 ] &&"
                             " /acceptance/clients/wifi-secret move $u; done", shell=True, stdout=subprocess.DEVNULL)
        page = ""
        if not status["set-up"] and status["prepared"] and MISTAKE != "code-never-shown":
            page = "setup"
        elif status["code-known"] and (status["problem"] != "hardware" or MISTAKE == "page-while-silent") and MISTAKE != "no-new-pin-page":
            page = "restore" if MISTAKE == "code-twice" else "new-pin"
        if page and (page != self.opened or MISTAKE == "asks-for-ever"):
            subprocess.Popen([sys.executable, os.path.abspath(__file__), page])
        self.opened = page

    def service_changed(self, owner):
        if self.first or not owner:
            self.first = False
            return
        self.view.agents = dbus.Interface(self.system.get_object(NAME, PATH), NAME + ".Agents")
        self.view.agents.RegisterAgent(PATH + "/Agent")
        locked = self.session.call_blocking("org.freedesktop.ScreenSaver", "/ScreenSaver", "org.freedesktop.ScreenSaver",
                                            "GetActive", "", ())
        if not locked and not self.view.settings().GetStatus()["unlocked"] and MISTAKE != "no-hint-after-outage":
            text = say("Lock the phone and unlock it with the PIN once, so that all programs get their passwords.",
                       "Das Telefon einmal sperren und mit der PIN entsperren, damit alle Programme ihre Passwörter bekommen.")
            self.notify(say("Unlock once more", "Noch einmal entsperren"), text)

    def notify(self, summary, body):
        self.session.call_blocking("org.freedesktop.Notifications", "/org/freedesktop/Notifications",
                                   "org.freedesktop.Notifications", "Notify", "susssasa{sv}i",
                                   ("keyhold", 0, "", summary, body, [], {}, 0))

    def activated(self, pid):
        if pid == os.getpid():
            return
        self.active = pid
        if self.view.state["visible"] and pid != self.view.owner and MISTAKE not in ("prompt-survives-switch", "prompt-survives-lock"):
            self.view.cancel()

    @dbus.service.method(NAME + ".Agent", in_signature="sa{sv}", out_signature="b")
    def Begin(self, prompt, details):
        if int(details["pid"]) != self.active and MISTAKE != "background-allowed":
            return False
        self.view.prompt, self.view.owner = prompt, int(details["pid"])
        self.view.set(visible=True, app=str(details["app-name"]), pin="",
                      method=str(details["method"]), message="",
                      reason="" if MISTAKE == "no-reason" else str(details["reason"]),
                      hint="" if MISTAKE == "no-hint" else say("The PIN cannot be checked. Enter the recovery code; a new PIN makes it easy again.",
                          "Die PIN kann nicht geprüft werden. Wiederherstellungscode eingeben; mit einer neuen PIN geht es wieder einfach.")
                      if details["method"] == "code" else HINTS[str(details["finger-hint"])])
        return True

    @dbus.service.method(NAME + ".Agent", in_signature="ssa{sv}")
    def Update(self, prompt, state, details):
        message = {"finger-not-recognised": say("Fingerprint not recognized", "Fingerabdruck nicht erkannt"),
                   "pin-wrong": say("Wrong PIN", "Falsche PIN"),
                   "locked-out": say("Too many attempts. Try again in %s seconds.",
                                     "Zu viele Versuche. In %s Sekunden erneut versuchen.") % details.get("seconds", "")
                   }.get(str(state), "")
        if MISTAKE == "no-remaining-time" and state == "locked-out":
            message = say("Locked", "Gesperrt")
        if MISTAKE != "no-messages":
            self.view.set(message=message)

    @dbus.service.method(NAME + ".Agent", in_signature="ss")
    def End(self, prompt, result):
        self.view.set(visible=False)


class Front(dbus.service.Object):
    def __init__(self, session, agent):
        self.name = dbus.service.BusName("org.example.standin", session)
        super().__init__(session, "/front")
        self.agent = agent

    @dbus.service.method("org.example.standin", in_signature="i")
    def active(self, pid):
        self.agent.activated(int(pid))


def main():
    page = sys.argv[1]
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    app = QGuiApplication(sys.argv)
    app.setQuitOnLastWindowClosed(page != "agent")
    app.setDesktopFileName("standin-" + page)
    system, session = dbus.SystemBus(), dbus.SessionBus()
    view = View(system)
    view.set(page={"change-pin": "change", "recovery": "pin"}.get(page, page), visible=page != "agent",
             message=say("The present code stops working.", "Der bisherige Code wird ungültig.")
             if page == "recovery" and MISTAKE != "old-code-unmentioned" else "")
    if page == "setup":
        if view.settings().GetStatus()["set-up"]:
            return 0
        view.show_code(view.settings().BeginPreparedSetup())
    engine = QQmlApplicationEngine()
    engine.rootContext().setContextProperty("view", view)
    engine.load(QUrl.fromLocalFile(HERE + ("/Prompt.qml" if page == "agent" else "/Settings.qml")))
    agent = Agent(session, system, view) if page == "agent" else None
    result = app.exec()
    del agent
    return result


if __name__ == "__main__":
    sys.exit(main())
