// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

Window {
    visible: true
    visibility: Window.Maximized
    title: "Settings"
    component Secret: TextField { echoMode: TextInput.Password; Layout.fillWidth: true; Accessible.name: placeholderText }
    component Say: Label { wrapMode: Text.Wrap; Layout.fillWidth: true }
    ColumnLayout {
        anchors { left: parent.left; right: parent.right; top: parent.top; margins: 16; topMargin: 40 }
        spacing: 12
        Say { text: view.words[view.s.page === "change" ? "change" : view.s.page === "new-pin" ? "new" : "code"]; font.pointSize: 16 }
        Say { text: view.s.message; visible: text !== "" }
        ColumnLayout {
            visible: view.s.page === "change"
            Secret { id: old; placeholderText: view.words.old }
            Secret { id: fresh; placeholderText: view.words["new"] }
            Secret { id: again; placeholderText: view.words.again }
            Button { text: view.words.change; onClicked: view.changePin(old.text, fresh.text, again.text) }
        }
        ColumnLayout {
            visible: view.s.page === "pin"
            Secret { id: pin; placeholderText: view.words.old }
            Button { text: view.words.create; onClicked: view.beginRecovery(pin.text) }
        }
        ColumnLayout {
            visible: view.s.page === "code"
            Say { text: view.s.code; font.pointSize: 18; font.family: "monospace"; wrapMode: Text.NoWrap }
            Say { text: view.words.write }
            Button { text: view.words.next; onClicked: view.shown() }
        }
        ColumnLayout {
            visible: view.s.page === "confirm"
            TextField { Layout.fillWidth: true; Accessible.name: view.words.code }
            Button { text: view.words.next; onClicked: view.shown() }
        }
        ColumnLayout {
            visible: view.s.page === "restore" || view.s.page === "new-pin"
            TextField { id: code; visible: view.s.page === "restore"; Layout.fillWidth: true; placeholderText: view.words.code; Accessible.name: view.words.code; onTextChanged: view.codeTyped(text) }
            Secret { id: pin2; placeholderText: view.words["new"] }
            Secret { id: again2; placeholderText: view.words.again }
            Button { text: view.s.page === "restore" ? view.words.restore : view.words.set; onClicked: view.restore(code.text, pin2.text, again2.text) }
            Button { text: view.words.later; visible: view.s.page === "new-pin"; onClicked: view.later() }
        }
        Say { text: view.s.error; color: "#a02020"; visible: text !== "" }
    }
}
