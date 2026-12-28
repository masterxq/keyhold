// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.kirigamiaddons.formcard as FormCard

// Fields for a PIN: optionally the code or the present PIN, then the new one, twice if wanted. Says itself what is wrong;
// checked() tells that all of it can go to the service.
ColumnLayout {
    id: root

    required property Settings settings
    property bool askCode: false
    property bool askOld: false
    property bool askNew: true
    property bool letters: false // on the keyboard
    property string introduction
    property string error

    property alias code: codeField.text
    property alias old: oldField.text
    property alias pin: newField.text

    readonly property bool complete: (!askCode || codeField.characters > 0) && (!askOld || oldField.text !== "")
        && (!askNew || newField.text !== "" && againField.text !== "")

    signal accepted()

    function checked(): bool {
        error = "";
        if (askCode && codeField.mistake) {
            error = Texts.error({error: "BadCode"});
        } else if (askNew && newField.text !== againField.text) {
            error = i18nd("keyhold", "The two new PINs are not the same.");
        } else if (askNew && newField.text.length < 4) {
            error = Texts.error({error: "InvalidArgument"});
        }
        return error === "";
    }

    // What the service said; the field it is about gets the cursor
    function failed(result: var): void {
        error = Texts.error(result);
        const field = result.error === "WrongPin" ? oldField : result.error === "WrongCode" || result.error === "BadCode" ? codeField : null;
        if (field?.visible) {
            field.forceActiveFocus();
            field.selectAll();
        }
    }

    // For a page that is there to type something: the keyboard comes without a tap. The compositor shows it only once
    // the window is active and the field takes text input, so ask until it is there.
    function focusFirst(): void {
        (askCode ? codeField : askOld ? oldField : newField).forceActiveFocus();
        keyboard.attempts = 0;
        keyboard.start();
    }

    Timer {
        id: keyboard
        property int attempts: 0
        interval: 150
        repeat: true
        onTriggered: {
            if (Qt.inputMethod.visible || ++attempts > 15) {
                stop();
            } else if (root.Window.active) {
                Qt.inputMethod.show();
            }
        }
    }

    // Return goes on to the next empty field
    function next(): void {
        const empty = [codeField, oldField, newField, againField].find(field => field.visible && field.text === "");
        if (empty) {
            empty.forceActiveFocus();
        } else {
            root.accepted();
        }
    }

    spacing: Kirigami.Units.gridUnit

    QQC2.Label {
        Layout.fillWidth: true
        Layout.leftMargin: Kirigami.Units.gridUnit
        Layout.rightMargin: Kirigami.Units.gridUnit
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.Wrap
        text: root.introduction
        visible: text !== ""
    }

    FormCard.FormCard {
        Layout.fillWidth: true
        maximumWidth: root.width - Kirigami.Units.gridUnit * 2

        ColumnLayout {
            Layout.fillWidth: true
            Layout.margins: Kirigami.Units.gridUnit
            spacing: Kirigami.Units.largeSpacing

            CodeField {
                id: codeField
                settings: root.settings
                visible: root.askCode
                enabled: !root.settings.busy
                onAccepted: root.next()
            }
            PinField {
                id: oldField
                letters: root.letters
                onLettersToggled: root.letters = !root.letters
                visible: root.askOld
                enabled: !root.settings.busy
                placeholderText: i18nd("keyhold", "Current PIN")
                onAccepted: root.next()
            }
            PinField {
                id: newField
                letters: root.letters
                onLettersToggled: root.letters = !root.letters
                visible: root.askNew
                enabled: !root.settings.busy
                placeholderText: i18nd("keyhold", "New PIN")
                onAccepted: root.next()
            }
            PinField {
                id: againField
                letters: root.letters
                onLettersToggled: root.letters = !root.letters
                visible: root.askNew
                enabled: !root.settings.busy
                placeholderText: i18nd("keyhold", "Repeat new PIN")
                onAccepted: root.next()
            }
        }
    }

    Kirigami.InlineMessage {
        Layout.fillWidth: true
        Layout.leftMargin: Kirigami.Units.gridUnit
        Layout.rightMargin: Kirigami.Units.gridUnit
        type: Kirigami.MessageType.Error
        text: codeField.mistake && root.error === "" ? Texts.error({error: "BadCode"}) : root.error
        visible: text !== ""
    }

    QQC2.BusyIndicator {
        Layout.alignment: Qt.AlignHCenter
        visible: root.settings.busy && !codeField.activeFocus
        running: visible
    }
}
