// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.kirigamiaddons.formcard as FormCard

// Shows a recovery code, with what to do with it, and makes it valid
ColumnLayout {
    id: root

    required property Settings settings
    property string code
    property string introduction: i18nd("keyhold", "Write this code down.")
    // the button that calls confirm()
    required property string confirmText
    property string problem

    // the user is through: now the code is valid
    signal confirmed()
    // the code is not valid and never will be; this is another one, and the page says so
    signal replaced(string code)
    // the same, but there is no other one yet
    signal invalid()

    function confirm(): void {
        settings.confirmRecovery(code, result => {
            problem = "";
            if (result.error === "") {
                confirmed();
            } else if (result.error !== "NotFound") {
                problem = Texts.error(result);
            } else {
                settings.beginPreparedSetup(fresh => {
                    if (fresh.error === "") {
                        problem = Texts.replaced;
                        replaced(fresh.value);
                    } else {
                        invalid();
                    }
                });
            }
        });
    }

    spacing: Kirigami.Units.gridUnit

    component Paragraph: QQC2.Label {
        Layout.fillWidth: true
        Layout.leftMargin: Kirigami.Units.gridUnit
        Layout.rightMargin: Kirigami.Units.gridUnit
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.Wrap
    }

    Kirigami.InlineMessage {
        Layout.fillWidth: true
        Layout.leftMargin: Kirigami.Units.gridUnit
        Layout.rightMargin: Kirigami.Units.gridUnit
        type: Kirigami.MessageType.Warning
        text: root.problem
        visible: text !== ""
    }

    Paragraph {
        text: root.introduction
        visible: text !== ""
    }

    FormCard.FormCard {
        Layout.fillWidth: true
        maximumWidth: root.width - Kirigami.Units.gridUnit * 2

        QQC2.Label {
            Layout.fillWidth: true
            Layout.preferredHeight: Kirigami.Units.gridUnit * 5
            leftPadding: Kirigami.Units.gridUnit
            rightPadding: Kirigami.Units.gridUnit
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
            text: root.code
            textFormat: Text.PlainText
            font.family: Kirigami.Theme.fixedWidthFont.family
            font.pointSize: Kirigami.Theme.defaultFont.pointSize * 2
            font.weight: Font.DemiBold
            fontSizeMode: Text.HorizontalFit
            minimumPointSize: Kirigami.Theme.defaultFont.pointSize
        }
    }

    Paragraph {
        text: i18nd("keyhold", "It is valid once you tap “%1”.", root.confirmText)
    }
    Paragraph {
        text: i18nd("keyhold", "If you forget the PIN, or the phone has a defect, only this code gets you back to your data.")
    }
    Paragraph {
        text: i18nd("keyhold", "Keep it apart from the phone. It is not shown again, and an earlier code is no longer valid.")
        font.weight: Font.DemiBold
    }
}
