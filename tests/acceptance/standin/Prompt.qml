// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

Window {
    visible: view.s.visible
    visibility: view.s.visible ? Window.Maximized : Window.Hidden
    title: "Unlock"
    color: "#203040"
    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 16
        Label { text: view.s.app; color: "white"; font.pointSize: 18; Layout.alignment: Qt.AlignHCenter }
        Label { text: view.s.reason; color: "white"; wrapMode: Text.Wrap; Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter }
        Label { text: view.s.hint; color: "#c0d0e0"; wrapMode: Text.Wrap; Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter }
        Label { text: view.s.message; color: "#ffb0a0"; wrapMode: Text.Wrap; Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter }
        Label { text: "•".repeat(view.s.pin.length); color: "white"; font.pointSize: 18; Layout.alignment: Qt.AlignHCenter; Layout.preferredHeight: 30 }
        TextField { id: code; visible: view.s.method === "code"; Layout.fillWidth: true; Accessible.name: view.words.code; placeholderText: view.words.code; onAccepted: { view.submitCode(text); text = "" } }
        GridLayout {
            visible: view.s.method === "pin"
            columns: 3
            columnSpacing: 18; rowSpacing: 18
            Layout.alignment: Qt.AlignHCenter
            Repeater {
                model: ["1", "2", "3", "4", "5", "6", "7", "8", "9", "", "0", "✓"]
                Button {
                    required property string modelData
                    implicitWidth: 72; implicitHeight: 72
                    opacity: modelData ? 1 : 0
                    enabled: modelData !== ""
                    text: modelData
                    onClicked: modelData === "✓" ? view.submit() : view.digit(modelData)
                }
            }
        }
        Button { text: view.words.cancel; Layout.alignment: Qt.AlignHCenter; onClicked: view.cancel() }
    }
}
