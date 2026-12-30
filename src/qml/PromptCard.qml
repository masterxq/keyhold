// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

// ASK-1 to ASK-6: which application asks, and for what; then finger, PIN or recovery code
FocusScope {
    id: root

    required property Question agent
    property bool wide: false

    readonly property var details: agent.details
    readonly property bool finger: !!details["finger"]
    readonly property string mode: details["method"] === "code" ? "code" : finger && !pinWanted ? "finger" : letters ? "letters" : "pin"

    property bool pinWanted: false
    readonly property bool letters: PinInput.letters
    property bool checking: false
    property bool explained: false // what is asked in the words of the system
    property string typed
    property string error
    property int secondsLeft: 0

    signal keyPressed()

    readonly property string hint: {
        if (mode === "code") {
            return i18nd("keyhold", "The PIN cannot be checked right now. Enter your recovery code.");
        }
        if (mode === "finger") {
            return i18nd("keyhold", "Touch the fingerprint sensor");
        }
        if (details["finger-text"]) {
            return details["finger-text"]; // it worked at first
        }
        if (details["pin-hint"]) {
            return details["pin-hint"];
        }
        switch (details["finger-hint"]) {
        case "first-pin":
            return i18nd("keyhold", "Enter the PIN once. After that your fingerprint works.");
        case "changed":
            return i18nd("keyhold", "Your fingerprints have changed. Confirm once with the PIN.");
        case "sensor":
            return i18nd("keyhold", "The fingerprint sensor is not available. Enter the PIN.");
        }
        return i18nd("keyhold", "Enter PIN");
    }

    function begin(): void {
        pinWanted = checking = explained = false;
        typed = error = "";
        textField.clear();
        secondsLeft = 0;
        takeFocus();
    }

    function takeFocus(): void {
        if (textField.visible) {
            keyboard.openFor(textField); // the window may not be active yet
        } else {
            keyboard.stop();
            root.forceActiveFocus();
        }
    }

    KeyboardOpener {
        id: keyboard
    }

    onModeChanged: {
        error = "";
        Qt.callLater(takeFocus); // once the field is visible
    }

    function add(character: string): void {
        if (!checking) {
            error = "";
            typed += character;
        }
    }

    function submit(): void {
        const text = textField.visible ? textField.text : typed;
        if (text === "" || checking || secondsLeft > 0) {
            return;
        }
        error = "";
        checking = true;
        agent.submit(text);
    }

    Connections {
        target: root.agent

        function onState(name: string, seconds: int): void {
            root.checking = name === "checking";
            if (root.checking) {
                return;
            }
            if (name !== "finger-not-recognised" && name !== "finger-unavailable") {
                root.typed = "";
                textField.clear();
            }
            switch (name) {
            case "finger-not-recognised":
                root.error = i18nd("keyhold", "Not recognized, try again");
                shake.restart();
                break;
            case "pin-wrong":
                root.error = root.mode === "code" ? i18nd("keyhold", "This is not the right recovery code.") : i18nd("keyhold", "Wrong PIN");
                shake.restart();
                break;
            case "failed":
                root.error = i18nd("keyhold", "That did not work. Try again later.");
                break;
            case "locked-out":
                root.secondsLeft = seconds;
                countdown.restart();
                break;
            case "waiting":
                root.secondsLeft = 0;
                break;
            }
            root.takeFocus();
        }
    }

    Timer {
        id: countdown
        interval: 1000
        repeat: true
        running: root.secondsLeft > 0
        onTriggered: root.secondsLeft--
    }

    Keys.onPressed: event => {
        if (event.key === Qt.Key_Escape) {
            agent.cancel();
        } else if (mode === "code" || mode === "letters" || secondsLeft > 0) {
            return;
        } else if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
            submit();
        } else if (event.key === Qt.Key_Backspace) {
            typed = typed.slice(0, -1);
        } else if (event.text.trim() !== "") {
            pinWanted = true;
            if (letters) {
                textField.insert(textField.length, event.text);
            } else {
                add(event.text);
            }
        } else {
            return;
        }
        event.accepted = true;
    }

    implicitHeight: content.implicitHeight + Kirigami.Units.gridUnit * 2

    GridLayout {
        id: content

        anchors {
            left: parent.left
            right: parent.right
            verticalCenter: parent.verticalCenter
            margins: Kirigami.Units.gridUnit
        }
        columns: root.wide && keypad.visible ? 2 : 1
        columnSpacing: Kirigami.Units.gridUnit * 2
        rowSpacing: Kirigami.Units.largeSpacing

        ColumnLayout {
            spacing: Kirigami.Units.smallSpacing
            Layout.fillWidth: true
            Layout.alignment: Qt.AlignVCenter

            Kirigami.Icon {
                Layout.alignment: Qt.AlignHCenter
                implicitWidth: Kirigami.Units.iconSizes.large
                implicitHeight: Kirigami.Units.iconSizes.large
                source: root.details["icon"] || "application-x-executable"
            }
            Kirigami.Heading {
                Layout.fillWidth: true
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.Wrap
                textFormat: Text.PlainText
                level: 2
                text: root.details["app-name"] ?? ""
            }
            // the words of the application: they never look like ones of the system
            QQC2.Label {
                Layout.fillWidth: true
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.Wrap
                textFormat: Text.PlainText
                maximumLineCount: 4
                elide: Text.ElideRight
                text: root.details["reason"] ?? ""
                visible: text !== ""
            }
            QQC2.Label {
                Layout.fillWidth: true
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.Wrap
                color: Kirigami.Theme.disabledTextColor
                visible: root.details["action"] === "delete"
                text: i18nd("keyhold", "The application wants to delete its key.")
            }

            // for polkit: who asks for what exactly
            QQC2.ToolButton {
                Layout.alignment: Qt.AlignHCenter
                visible: !!root.details["about"]
                focusPolicy: Qt.NoFocus
                icon.name: root.explained ? "arrow-up-symbolic" : "arrow-down-symbolic"
                text: i18nd("keyhold", "Details")
                onClicked: root.explained = !root.explained
            }
            QQC2.Label {
                Layout.fillWidth: true
                visible: root.explained && !!root.details["about"]
                wrapMode: Text.Wrap
                textFormat: Text.PlainText
                font: Kirigami.Theme.smallFont
                text: root.details["about"] ?? ""
            }

            Item {
                id: fingerprint
                visible: root.mode === "finger"
                Layout.alignment: Qt.AlignHCenter
                Layout.topMargin: Kirigami.Units.gridUnit
                Layout.bottomMargin: Kirigami.Units.largeSpacing
                implicitWidth: Kirigami.Units.iconSizes.huge
                implicitHeight: Kirigami.Units.iconSizes.huge

                Kirigami.Icon {
                    id: fingerprintIcon
                    width: parent.width
                    height: parent.height
                    source: "fingerprint-symbolic"
                    isMask: true
                    color: root.error !== "" ? Kirigami.Theme.negativeTextColor : Kirigami.Theme.highlightColor
                }
            }

            QQC2.Label {
                Layout.fillWidth: true
                Layout.topMargin: Kirigami.Units.smallSpacing
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.Wrap
                text: root.hint
                visible: root.mode !== "finger" || root.error === ""
            }
            QQC2.Label {
                id: errorLabel
                Layout.fillWidth: true
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.Wrap
                font.weight: Font.DemiBold
                color: Kirigami.Theme.negativeTextColor
                text: root.secondsLeft > 0 ? Texts.lockedOut(root.secondsLeft) : root.error
                visible: text !== ""
            }

            // what was typed, with the way to a keyboard for a PIN with letters
            RowLayout {
                id: input
                visible: root.mode !== "finger"
                Layout.alignment: Qt.AlignHCenter
                Layout.fillWidth: true
                Layout.maximumWidth: Kirigami.Units.gridUnit * 16
                spacing: Kirigami.Units.smallSpacing

                Rectangle {
                    visible: root.mode === "pin"
                    Layout.fillWidth: true
                    implicitHeight: Kirigami.Units.gridUnit * 2.5
                    radius: Kirigami.Units.largeSpacing
                    color: Qt.alpha(Kirigami.Theme.textColor, 0.1)

                    Row {
                        anchors.centerIn: parent
                        spacing: Kirigami.Units.largeSpacing
                        opacity: root.checking ? 0.4 : 1
                        Repeater {
                            model: Math.min(root.typed.length, 14)
                            Rectangle {
                                width: Kirigami.Units.smallSpacing * 2
                                height: width
                                radius: width
                                color: Kirigami.Theme.textColor
                            }
                        }
                    }
                    QQC2.ToolButton {
                        anchors {
                            right: parent.right
                            top: parent.top
                            bottom: parent.bottom
                            margins: Kirigami.Units.smallSpacing
                        }
                        visible: root.typed.length < 10
                        focusPolicy: Qt.NoFocus
                        display: QQC2.AbstractButton.IconOnly
                        icon.name: "input-keyboard-virtual-symbolic"
                        text: i18nd("keyhold", "Keyboard")
                        onClicked: PinInput.toggle()
                    }
                }
                QQC2.TextField {
                    id: textField
                    visible: root.mode === "code" || root.mode === "letters"
                    enabled: root.secondsLeft === 0
                    readOnly: root.checking
                    Layout.fillWidth: true
                    horizontalAlignment: Text.AlignHCenter
                    font.capitalization: root.mode === "code" && text !== "" ? Font.AllUppercase : Font.MixedCase
                    echoMode: root.mode === "code" ? TextInput.Normal : TextInput.Password
                    placeholderText: root.mode === "code" ? i18nd("keyhold", "Recovery code") : i18nd("keyhold", "PIN")
                    Accessible.name: placeholderText
                    inputMethodHints: Qt.ImhNoPredictiveText | Qt.ImhSensitiveData
                        | (root.mode === "code" ? Qt.ImhPreferUppercase : Qt.ImhNoAutoUppercase | Qt.ImhHiddenText)
                    onAccepted: root.submit()
                    onTextEdited: root.error = ""
                }
                QQC2.ToolButton {
                    visible: root.mode === "letters"
                    focusPolicy: Qt.NoFocus
                    display: QQC2.AbstractButton.IconOnly
                    icon.name: "input-dialpad-symbolic"
                    text: i18nd("keyhold", "Keypad")
                    onClicked: PinInput.toggle()
                }
            }
        }

        PromptKeypad {
            id: keypad
            visible: root.mode === "pin"
            enabled: root.secondsLeft === 0
            Layout.alignment: Qt.AlignHCenter
            onDigit: character => root.add(character)
            onBackspace: root.typed = root.typed.slice(0, -1)
            onClear: root.typed = ""
            onEnter: root.submit()
            onPressed: root.keyPressed()
        }

        Buttons {
            Layout.fillWidth: true
            Layout.topMargin: Kirigami.Units.smallSpacing
            Layout.columnSpan: content.columns
            mainText: root.mode === "finger" ? i18nd("keyhold", "Use PIN") : root.mode === "pin" ? "" : i18nd("keyhold", "OK")
            mainEnabled: root.mode === "finger" || textField.text !== "" && !root.checking
            onMainClicked: root.mode === "finger" ? root.pinWanted = true : root.submit()
            otherText: i18nd("keyhold", "Cancel")
            onOtherClicked: root.agent.cancel()
        }
    }

    SequentialAnimation {
        id: shake
        NumberAnimation { target: fingerprintIcon; property: "x"; to: Kirigami.Units.largeSpacing; duration: 60 }
        NumberAnimation { target: fingerprintIcon; property: "x"; to: -Kirigami.Units.largeSpacing; duration: 100 }
        NumberAnimation { target: fingerprintIcon; property: "x"; to: 0; duration: 60 }
    }
}
