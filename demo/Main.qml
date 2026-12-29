// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

Kirigami.ApplicationWindow {
    id: root

    title: i18nd("keyhold", "Keyhold Demo")
    width: 400
    height: 700

    readonly property string failure: ({
        NotInstalled: i18nd("keyhold", "This phone has no protection for keys (keyhold is not installed)."),
        NotSetUp: i18nd("keyhold", "Set a PIN and write down the recovery code first: Settings, Lock and Security."),
        Unavailable: i18nd("keyhold", "The note cannot be opened right now. Try again later."),
        Denied: i18nd("keyhold", "The request was refused. The window has to be in front."),
        Busy: i18nd("keyhold", "Another app is asking right now. Try again in a moment."),
        NotSaved: i18nd("keyhold", "The note could not be saved.")
    })[note.error] ?? (note.error === "" ? "" : i18nd("keyhold", "The note cannot be read."))

    pageStack.initialPage: Kirigami.Page {
        title: root.title

        Kirigami.PlaceholderMessage {
            anchors.centerIn: parent
            width: parent.width - Kirigami.Units.gridUnit * 2
            visible: note.state !== "open"
            icon.name: note.state === "lost" ? "emblem-warning" : "object-locked"
            text: note.state === "lost" ? i18nd("keyhold", "The key of your note is gone")
                : note.state === "closed" ? i18nd("keyhold", "Your note is locked") : i18nd("keyhold", "A note only you can open")
            explanation: note.state === "lost" ? i18nd("keyhold", "Your note is still there, but it cannot be opened. With your recovery code you can bring the key back in the settings.")
                : root.failure

            ColumnLayout {
                Layout.alignment: Qt.AlignHCenter
                enabled: !note.waiting

                QQC2.Button {
                    Layout.alignment: Qt.AlignHCenter
                    visible: note.state === "closed" || note.state === "lost"
                    text: note.state === "lost" ? i18nd("keyhold", "Try Again") : i18nd("keyhold", "Open")
                    onClicked: note.open(i18nd("keyhold", "Open your note"))
                }
                QQC2.Button {
                    Layout.alignment: Qt.AlignHCenter
                    visible: note.state === "lost"
                    text: i18nd("keyhold", "Restore…")
                    onClicked: note.restore()
                }
                QQC2.Button {
                    Layout.alignment: Qt.AlignHCenter
                    visible: note.state !== "closed"
                    text: note.state === "lost" ? i18nd("keyhold", "Give Up the Note and Start New…") : i18nd("keyhold", "Create Note")
                    onClicked: note.state === "lost" ? giveUp.open() : note.create(i18nd("keyhold", "Protect your new note"))
                }
            }
        }

        ColumnLayout {
            anchors.fill: parent
            visible: note.state === "open"
            onVisibleChanged: message.saved = false

            QQC2.TextArea {
                id: text
                Layout.fillWidth: true
                Layout.fillHeight: true
                wrapMode: TextEdit.Wrap
                text: note.text
                placeholderText: i18nd("keyhold", "Write something…")
                onTextChanged: message.saved = false
            }
            Kirigami.InlineMessage {
                id: message
                property bool saved: false
                Layout.fillWidth: true
                visible: saved || note.error !== ""
                type: saved ? Kirigami.MessageType.Positive : Kirigami.MessageType.Error
                text: saved ? i18nd("keyhold", "The note is saved.") : root.failure
            }
            RowLayout {
                Layout.alignment: Qt.AlignRight
                QQC2.Button {
                    text: i18nd("keyhold", "Lock")
                    onClicked: note.close()
                }
                QQC2.Button {
                    text: i18nd("keyhold", "Save")
                    enabled: text.text !== note.text || note.error !== ""
                    onClicked: message.saved = note.save(text.text)
                }
            }
        }

        Kirigami.PromptDialog {
            id: giveUp
            title: i18nd("keyhold", "Give up the old note?")
            subtitle: i18nd("keyhold", "It cannot be opened any more after this, not even with the recovery code.")
            standardButtons: Kirigami.Dialog.Cancel
            customFooterActions: Kirigami.Action {
                text: i18nd("keyhold", "Start New")
                onTriggered: {
                    giveUp.close();
                    note.create(i18nd("keyhold", "Protect your new note"));
                }
            }
        }
    }
}
