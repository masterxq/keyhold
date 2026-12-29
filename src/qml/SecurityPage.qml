// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

// One page of the settings: SET-2 (change-pin), SET-3 and SETUP-3 (new-code), restore, start-over
ColumnLayout {
    id: root

    property string page
    property string code

    // What this page is for: page, unless the security chip does not work or is not in use. Then new-code is without-chip,
    // the first set-up without it, and restore is leave-chip or return-to-chip. Decided once, when the status is there.
    property string flow
    readonly property bool warning: !understood && (flow === "without-chip" || flow === "leave-chip")
    property bool understood: false

    function decide(): void {
        const status = client.status;
        if (page === "new-code") {
            flow = status["set-up"] || status["can-set-up"] ? page : "without-chip";
        } else if (page !== "restore" || !status["set-up"]) {
            flow = page;
        } else if (!client.trying) {
            client.trying = true;
            client.tryBackend(result => {
                const works = result.error !== "" || result.value;
                flow = !works && !status["without-chip"] ? "leave-chip"
                    : works && status["without-chip"] && status["problem"] !== "lost" ? "return-to-chip" : page;
            });
        }
    }

    readonly property bool first: client.ready && !client.status["set-up"]
    // the first PIN of all; typed twice
    readonly property bool choosing: first && !client.status["has-pin"]
    // unlocked with the code a moment ago
    readonly property bool codeKnown: !!client.status["code-known"]
    readonly property string title: {
        if (code === "") {
            switch (flow) {
            case "without-chip":
            case "leave-chip":
                return i18nd("keyhold", "Protect Without Security Chip");
            case "return-to-chip":
                return i18nd("keyhold", "Use Security Chip");
            }
        }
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
        switch (flow) {
        case "without-chip":
            return client.beginWithoutChip(choosing ? form.pin : form.old, then);
        case "leave-chip":
            return client.leaveChip(form.code, form.pin, then);
        case "return-to-chip":
            return client.returnToChip(form.old, then);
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
        client.beginRecovery(choosing ? form.pin : form.old, then);
    }

    spacing: Kirigami.Units.gridUnit

    Settings {
        id: client
        property bool trying: false
        property bool asked: false // once: every answer changes the status, a refusal too
        onStatusChanged: {
            if (ready && root.flow === "") {
                root.decide();
            }
            if (root.flow === "new-code" && status["prepared"] && status["can-set-up"] && root.code === "" && !busy && !asked) {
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

    ChipWarning {
        Layout.topMargin: Kirigami.Units.gridUnit
        Layout.fillWidth: true
        visible: root.warning
    }
    QQC2.BusyIndicator {
        Layout.topMargin: Kirigami.Units.gridUnit * 2
        Layout.alignment: Qt.AlignHCenter
        visible: root.flow === ""
        running: visible
    }

    NewPinForm {
        id: form
        Layout.topMargin: Kirigami.Units.gridUnit
        Layout.fillWidth: true
        visible: root.code === "" && root.flow !== "" && !root.warning
        settings: client
        askCode: root.flow === "restore" && !root.codeKnown || root.flow === "leave-chip"
        askOld: root.page === "change-pin" || root.flow === "return-to-chip" || root.page === "start-over" || root.page === "new-code" && !root.choosing
        oldText: root.first ? i18nd("keyhold", "PIN") : i18nd("keyhold", "Current PIN")
        askNew: root.page === "change-pin" || root.flow === "restore" || root.flow === "leave-chip" || root.page === "new-code" && root.choosing
        introduction: {
            switch (root.flow) {
            case "leave-chip":
                return i18nd("keyhold", "Enter the recovery code you wrote down and choose a new PIN. Your passwords and the keys of your apps stay.");
            case "return-to-chip":
                return i18nd("keyhold", "After this the security chip protects your PIN again. Your passwords and the keys of your apps stay. Confirm with your PIN.");
            case "change-pin":
                return "";
            case "restore":
                return i18nd("keyhold", "The recovery code brings back your passwords and the keys of your apps. Set a new PIN with it.");
            case "start-over":
                return i18nd("keyhold", "The apps can start again after this. What they had protected stays lost. Confirm with your PIN.");
            }
            return root.choosing ? i18nd("keyhold", "The PIN unlocks your phone. It also protects your saved passwords.")
                : root.first ? i18nd("keyhold", "Enter the PIN you unlock your phone with.")
                : i18nd("keyhold", "The old code is no longer valid after this. Confirm with your PIN.");
        }
        onAccepted: root.send()
        onVisibleChanged: if (visible) focusFirst()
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
        visible: root.flow !== ""
        mainEnabled: !client.busy && (root.code !== "" || root.warning || form.complete)
        mainText: root.code !== "" ? i18nd("keyhold", "Done")
            : root.warning ? i18nd("keyhold", "Continue Without Chip")
            : root.flow === "leave-chip" ? i18nd("keyhold", "Save PIN")
            : root.flow === "return-to-chip" ? i18nd("keyhold", "Use Security Chip")
            : root.page === "change-pin" ? i18nd("keyhold", "Change PIN")
            : root.page === "restore" ? i18nd("keyhold", "Restore")
            : root.page === "start-over" ? i18nd("keyhold", "Remove Lost Keys")
            : root.first ? i18nd("keyhold", "Next") : i18nd("keyhold", "Create New Code")
        otherText: root.code !== "" ? "" : i18nd("keyhold", "Cancel")
        onOtherClicked: root.done()
        onMainClicked: {
            if (root.warning) {
                root.understood = true;
                return;
            }
            if (root.code === "") {
                root.send();
                return;
            }
            view.confirm();
        }
    }
}
