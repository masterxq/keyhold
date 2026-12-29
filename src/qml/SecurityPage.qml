// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

// One page of the settings: SET-2 (change-pin), SET-3 and SETUP-3 (new-code), restore, start-over
ColumnLayout {
    id: root

    property string page
    property string code

    readonly property bool first: client.ready && !client.status["set-up"]
    // unlocked with the code a moment ago
    readonly property bool codeKnown: !!client.status["code-known"]
    readonly property string title: {
        switch (page) {
        case "change-pin":
            return i18nd("keyhold", "Change PIN");
        case "restore":
            return i18nd("keyhold", "Restore");
        case "start-over":
            return i18nd("keyhold", "Remove Lost Keys");
        }
        return code !== "" ? i18nd("keyhold", "Write Down This Code") : first ? i18nd("keyhold", "Set Up Protection")
            : i18nd("keyhold", "New Recovery Code");
    }

    signal done()

    function send(): void {
        if (!form.checked()) {
            return;
        }
        const then = result => {
            if (result.error !== "") {
                form.failed(result);
            } else if (page === "new-code") {
                Qt.inputMethod.hide();
                code = result.value;
            } else {
                root.done();
            }
        };
        switch (page) {
        case "change-pin":
            return client.changePin(form.old, form.pin, result => {
                if (result.error === "Unavailable") {
                    form.error = i18nd("keyhold", "The PIN cannot be changed right now because the security chip does not answer. Try again later.");
                } else {
                    then(result);
                }
            });
        case "restore":
            return client.restore(form.askCode ? form.code : "", form.pin, then);
        case "start-over":
            return client.startOver(form.old, then);
        }
        client.beginRecovery(first ? form.pin : form.old, then);
    }

    spacing: Kirigami.Units.gridUnit

    Settings {
        id: client
        property bool asked: false // once: every answer changes the status, a refusal too
        onStatusChanged: {
            if (root.page === "new-code" && status["prepared"] && status["can-set-up"] && root.code === "" && !busy && !asked) {
                asked = true;
                beginPreparedSetup(result => {
                    if (result.error === "") {
                        root.code = result.value;
                    }
                });
            }
        }
    }
    Component.onDestruction: if (code !== "") client.cancelRecovery(code)

    NewPinForm {
        id: form
        Layout.topMargin: Kirigami.Units.gridUnit
        Layout.fillWidth: true
        visible: root.code === ""
        settings: client
        askCode: root.page === "restore" && !root.codeKnown
        askOld: root.page === "change-pin" || root.page === "start-over" || root.page === "new-code" && !root.first
        // nobody can tell whether an account that was never set up has a PIN; a new one is typed twice
        askNew: root.page === "change-pin" || root.page === "restore" || root.first
        introduction: {
            switch (root.page) {
            case "change-pin":
                return "";
            case "restore":
                return i18nd("keyhold", "The recovery code brings back your passwords and the keys of your apps. Set a new PIN with it.");
            case "start-over":
                return i18nd("keyhold", "The apps can start again after this. What they had protected stays lost. Confirm with your PIN.");
            }
            return root.first ? i18nd("keyhold", "Enter the PIN you unlock your phone with, twice. If you have none yet, choose one.")
                : i18nd("keyhold", "The old code is no longer valid after this. Confirm with your PIN.");
        }
        onAccepted: root.send()
        Component.onCompleted: if (visible) focusFirst()
    }

    CodeView {
        id: view
        Layout.topMargin: Kirigami.Units.gridUnit
        Layout.fillWidth: true
        visible: root.code !== ""
        settings: client
        code: root.code
        confirmText: button.mainText
        onConfirmed: {
            root.code = "";
            root.done();
        }
        onReplaced: code => root.code = code
        onInvalid: {
            root.code = "";
            form.error = Texts.askAgain;
        }
    }

    Buttons {
        id: button
        Layout.fillWidth: true
        Layout.leftMargin: Kirigami.Units.gridUnit
        Layout.rightMargin: Kirigami.Units.gridUnit
        mainEnabled: !client.busy && (root.code !== "" || form.complete)
        mainText: root.code !== "" ? i18nd("keyhold", "Done")
            : root.page === "change-pin" ? i18nd("keyhold", "Change PIN")
            : root.page === "restore" ? i18nd("keyhold", "Restore")
            : root.page === "start-over" ? i18nd("keyhold", "Remove Lost Keys")
            : root.first ? i18nd("keyhold", "Next") : i18nd("keyhold", "Create New Code")
        otherText: root.code !== "" ? "" : i18nd("keyhold", "Cancel")
        onOtherClicked: root.done()
        onMainClicked: {
            if (root.code === "") {
                root.send();
                return;
            }
            view.confirm();
        }
    }
}
