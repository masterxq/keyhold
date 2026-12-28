// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.kirigamiaddons.formcard as FormCard

// Shows a recovery code, with what to do with it
ColumnLayout {
    id: root

    property string code
    property string introduction: i18nd("keyhold", "Write this code down.")

    spacing: Kirigami.Units.gridUnit

    component Paragraph: QQC2.Label {
        Layout.fillWidth: true
        Layout.leftMargin: Kirigami.Units.gridUnit
        Layout.rightMargin: Kirigami.Units.gridUnit
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.Wrap
    }

    Paragraph {
        text: root.introduction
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
        text: i18nd("keyhold", "If you forget the PIN, or the phone has a defect, only this code gets you back to your data.")
    }
    Paragraph {
        text: i18nd("keyhold", "Keep it apart from the phone. It is not shown again, and an earlier code is no longer valid.")
        font.weight: Font.DemiBold
    }
}
