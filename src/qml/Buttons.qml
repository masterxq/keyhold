// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

// The main button and another one: side by side where both fit, else below each other
GridLayout {
    id: root

    property string mainText
    property string mainIcon
    property bool mainEnabled: true
    property string otherText
    property string otherIcon

    signal mainClicked()
    signal otherClicked()

    readonly property bool narrow: mainText !== "" && otherText !== "" && main.implicitWidth + other.implicitWidth + columnSpacing > width

    columns: narrow || otherText === "" || mainText === "" ? 1 : 2
    columnSpacing: Kirigami.Units.largeSpacing
    rowSpacing: Kirigami.Units.largeSpacing

    component FormButton: QQC2.Button {
        topPadding: Kirigami.Units.largeSpacing
        bottomPadding: Kirigami.Units.largeSpacing
        leftPadding: Kirigami.Units.gridUnit
        rightPadding: Kirigami.Units.gridUnit
        Layout.fillWidth: root.narrow || root.otherText === "" || root.mainText === ""
    }

    FormButton {
        id: other
        visible: text !== ""
        text: root.otherText
        icon.name: root.otherIcon
        Layout.row: root.narrow ? 1 : 0
        Layout.column: 0
        onClicked: root.otherClicked()
    }
    FormButton {
        id: main
        visible: text !== ""
        text: root.mainText
        icon.name: root.mainIcon
        enabled: root.mainEnabled
        highlighted: true
        Layout.row: 0
        Layout.column: root.columns - 1
        Layout.alignment: Qt.AlignRight
        onClicked: root.mainClicked()
    }
}
