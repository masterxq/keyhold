// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

// A PIN. As on the lock screen the keyboard has digits, and a button in the field brings the letters: a PIN may have them.
Kirigami.PasswordField {
    id: root

    property bool letters: false
    signal lettersToggled()

    // there is nothing to select in dots, and the handle for it would cover the empty field
    selectByMouse: false
    Layout.fillWidth: true
    Accessible.name: placeholderText
    // only the layout of the keyboard: what is typed is not restricted by it
    inputMethodHints: (letters ? Qt.ImhNone : Qt.ImhDigitsOnly) | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase | Qt.ImhSensitiveData | Qt.ImhHiddenText

    QQC2.Action {
        id: keyboard
        icon.name: root.letters ? "input-dialpad-symbolic" : "input-keyboard-virtual-symbolic"
        text: root.letters ? i18nd("keyhold", "Keypad") : i18nd("keyhold", "Keyboard")
        onTriggered: {
            root.lettersToggled();
            root.forceActiveFocus();
            Qt.inputMethod.show();
        }
    }
    Component.onCompleted: rightActions.push(keyboard)
}
