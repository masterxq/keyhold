// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

// A PIN may have letters too, so the keyboard only starts with the digits
Kirigami.PasswordField {
    Layout.fillWidth: true
    Accessible.name: placeholderText
    inputMethodHints: Qt.ImhPreferNumbers | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase | Qt.ImhSensitiveData | Qt.ImhHiddenText
}
