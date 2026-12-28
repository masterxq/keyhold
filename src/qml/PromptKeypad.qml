// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

// The keys of the lock screen in the colours of a window
GridLayout {
    id: root

    property real keyLength: Kirigami.Units.gridUnit * 3.5

    signal digit(string character)
    signal backspace()
    signal clear()
    signal enter()
    signal pressed()

    columns: 3
    columnSpacing: Kirigami.Units.gridUnit
    rowSpacing: Kirigami.Units.largeSpacing
    opacity: enabled ? 1 : 0.4

    Repeater {
        model: ["1", "2", "3", "4", "5", "6", "7", "8", "9", "R", "0", "E"]

        delegate: QQC2.AbstractButton {
            id: key

            required property string modelData
            readonly property bool isDigit: modelData !== "R" && modelData !== "E"

            implicitWidth: root.keyLength
            implicitHeight: root.keyLength
            text: isDigit ? modelData : modelData === "R" ? i18nd("keyhold", "Delete") : i18nd("keyhold", "OK")
            focusPolicy: Qt.NoFocus

            onPressedChanged: if (pressed) root.pressed()
            onClicked: isDigit ? root.digit(modelData) : modelData === "R" ? root.backspace() : root.enter()
            onPressAndHold: if (modelData === "R") root.clear()

            background: Rectangle {
                radius: width
                color: Kirigami.Theme.textColor
                opacity: key.down ? 0.3 : key.isDigit ? 0.1 : 0
            }
            contentItem: Item {
                QQC2.Label {
                    anchors.centerIn: parent
                    visible: key.isDigit
                    text: key.modelData
                    font.pointSize: 18
                    Accessible.ignored: true
                }
                Kirigami.Icon {
                    anchors.centerIn: parent
                    visible: !key.isDigit
                    width: Kirigami.Units.iconSizes.small
                    height: width
                    source: key.modelData === "R" ? "edit-clear" : "go-next"
                }
            }
        }
    }
}
