// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts

// For a recovery code. A typing mistake is told as soon as the last character is there.
QQC2.TextField {
    id: root

    required property Settings settings
    property bool mistake: false
    readonly property int characters: text.replace(/[\s-]/g, "").length

    Layout.fillWidth: true
    placeholderText: i18nd("keyhold", "Recovery code")
    Accessible.name: placeholderText
    font.capitalization: text !== "" ? Font.AllUppercase : Font.MixedCase // as it is on the paper
    inputMethodHints: Qt.ImhPreferUppercase | Qt.ImhNoPredictiveText | Qt.ImhSensitiveData

    onTextChanged: {
        mistake = false;
        if (characters === 12) {
            const typed = text;
            settings.checkCode(typed, result => {
                if (root.text === typed) {
                    root.mistake = result.error === "" && !result.value;
                }
            });
        }
    }
}
