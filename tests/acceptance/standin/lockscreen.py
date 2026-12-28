#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Stand-in for the changed lock screen: the seconds left, and letters by itself when the code is needed."""
import os

MISTAKE = open("/etc/keyhold-standin").read() if os.path.exists("/etc/keyhold-standin") else ""
PATH = "/usr/share/plasma/shells/org.kde.plasma.mobileshell/contents/lockscreen/LockScreenState.qml"
ADDITION = """
    readonly property bool german: Qt.locale().name.startsWith("de")
    property int lockedOut: 0
    property bool codeNeeded: false
    property bool deaf: false
    property bool codeWanted: false  // "Forgot PIN?" was tapped
    onCodeWantedChanged: { isKeyboardMode = codeWanted; if (codeWanted) pinLabel = german ? "Wiederherstellungscode eingeben" : "Enter the recovery code"; }
    onLockedOutChanged: LETTERS
        if (codeWanted) return;
        if (lockedOut > 0) pinLabel = german ? "Zu viele Versuche. Noch " + lockedOut + " Sekunden." : "Too many attempts. " + lockedOut + " seconds left.";
        else if (pinLabel !== wrongPinLabel) resetPinLabel();
    }
    onCodeNeededChanged: {
        isKeyboardMode = KEYBOARD;
        if (codeNeeded) pinLabel = codeLabel; else resetPinLabel();
    }
    readonly property string codeLabel: german ? "Die PIN kann gerade nicht geprüft werden. Wiederherstellungscode eingeben."
                                               : "The PIN cannot be checked right now. Enter the recovery code."
    property var stateTimer: Timer {
        interval: 400; repeat: true; running: true; triggeredOnStart: true
        onTriggered: DBus.SystemBus.asyncCall({service: "io.github.masterxq.Keyhold1", path: "/io/github/masterxq/Keyhold1",
            iface: "io.github.masterxq.Keyhold1.LockScreen", member: "GetState", arguments: [], signature: ""},
            reply => { const s = reply.value ?? reply; root.lockedOut = Number(s["locked-out"]); if (!root.deaf && !root.waitingForAuth) root.codeNeeded = !!(s["code-needed"].value ?? s["code-needed"]); }, () => {})
    }
""".replace("LETTERS", "{ if (NOCOUNT) return;").replace("NOCOUNT", "true" if "no-countdown" in MISTAKE else "false") \
    .replace("KEYBOARD", "false" if "no-letters" in MISTAKE else "codeNeeded")
text = open(PATH).read()
text = text.replace("import QtQuick\n", "import QtQuick\nimport org.kde.plasma.workspace.dbus as DBus\n", 1)
text = text.replace("    signal reset()\n", ADDITION + "\n    signal reset()\n", 1)
text = text.replace("            root.pinLabel = root.wrongPinLabel;",
                    "            if (!root.codeNeeded && root.lockedOut === 0) root.pinLabel = root.wrongPinLabel;")
if "swallows-keys" not in MISTAKE:
    # PAM of the lock screen takes nothing for some seconds after a failed try; typing goes on meanwhile, Return waits for it
    text = text.replace("    function tryPassword() {\n", """    property bool early: false
    property var codeTimer: Timer {
        interval: 4500
        onTriggered: {
            authenticator.startAuthenticating();
            if (root.early) { root.early = false; answerTimer.restart(); }
        }
    }
    property var answerTimer: Timer { interval: 200; onTriggered: authenticator.respond(root.password) }

    function tryPassword() {
        if (codeTimer.running) {
            root.waitingForAuth = root.early = true;
            return;
        }
""")
    text = text.replace("            graceLockTimer.restart();", """            if (root.deaf) root.codeNeeded = true;
            if (root.codeNeeded || root.codeWanted) {
                root.waitingForAuth = false;
                root.resetPassword();
                root.pinLabel = root.codeLabel;
                codeTimer.restart();
            } else graceLockTimer.restart();""")
if "no-code-message" not in MISTAKE:
    text = text.replace("            console.log('error: ' + authenticator.errorMessage);",
                        "            console.log('error: ' + authenticator.errorMessage);\n"
                        "            if (/cannot be checked|nicht geprüft/.test(authenticator.errorMessage)) { root.deaf = true; if (SWALLOW) { root.codeNeeded = true; root.password = ''; } }".replace("SWALLOW", "true" if "swallows-keys" in MISTAKE else "false"))
open(PATH, "w").write(text)
KEYPAD = os.path.join(os.path.dirname(PATH), "Keypad.qml")
text = open(KEYPAD).read()
if "message-too-wide" not in MISTAKE:
    text = text.replace("            text: root.lockScreenState.pinLabel\n", "            text: root.lockScreenState.pinLabel\n"
                        "            Layout.maximumWidth: 360; wrapMode: Text.Wrap; horizontalAlignment: Text.AlignHCenter\n")
if "no-forgot-link" not in MISTAKE:
    end = text.rindex("}")
    text = text[:end] + """
    Button {
        anchors { horizontalCenter: parent.horizontalCenter; bottom: parent.bottom; bottomMargin: 70 }
        z: 10
        palette.windowText: "white"
        visible: LOCKEDOUT !root.lockScreenState.codeWanted
        flat: true
        text: root.lockScreenState.german ? "PIN vergessen?" : "Forgot PIN?"
        onClicked: root.lockScreenState.codeWanted = true
    }
""".replace("LOCKEDOUT", "root.lockScreenState.lockedOut > 0 &&" if "forgot-link-late" in MISTAKE else "") + text[end:]
open(KEYPAD, "w").write(text)
BAR = os.path.join(os.path.dirname(PATH), "PasswordBar.qml")
text = open(BAR).read()
if "no-letters" not in MISTAKE:
    text = text.replace("    // hidden textfield so", """    readonly property bool wantsLetters: isKeypadOpen && lockScreenState.isKeyboardMode
    onWantsLettersChanged: if (wantsLetters) lettersTimer.restart()
    Timer { id: lettersTimer; interval: 400; onTriggered: { textField.forceActiveFocus(); Keyboards.KWinVirtualKeyboard.active = true; } }

    // hidden textfield so""", 1)
open(BAR, "w").write(text)
