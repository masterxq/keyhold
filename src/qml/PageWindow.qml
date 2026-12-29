// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

// The two pages that come by themselves after unlocking: SETUP-4 and CODE-1
Kirigami.ApplicationWindow {
    id: root

    required property Settings settings
    required property string page // "code" or "new-pin"
    property string code

    signal finished()
    // the code is valid now
    property bool confirmed: false
    // another code took the place of this one; empty: there is none yet
    signal replaced(string code)
    // the keys of these applications cannot be restored
    signal lost(string names)

    width: Screen.width
    height: Screen.height
    visibility: Window.Maximized
    title: page === "code" ? i18nd("keyhold", "New: Better Protection") : i18nd("keyhold", "Set New PIN")
    onClosing: finished()

    pageStack.globalToolBar.style: Kirigami.ApplicationHeaderStyle.ToolBar
    pageStack.initialPage: page === "code" ? codePage : pinPage

    Component {
        id: codePage

        Kirigami.ScrollablePage {
            title: root.title
            leftPadding: 0
            rightPadding: 0

            ColumnLayout {
                CodeView {
                    id: view
                    Layout.fillWidth: true
                    visible: root.code !== ""
                    settings: root.settings
                    code: root.code
                    confirmText: codeButtons.mainText
                    introduction: i18nd("keyhold", "From now on your PIN protects your passwords. Write this code down for it.")
                    onConfirmed: {
                        root.confirmed = true;
                        root.finished();
                    }
                    onReplaced: code => root.replaced(code)
                    onInvalid: root.replaced("")
                }
                QQC2.Label {
                    Layout.fillWidth: true
                    Layout.margins: Kirigami.Units.gridUnit
                    visible: root.code === ""
                    wrapMode: Text.Wrap
                    horizontalAlignment: Text.AlignHCenter
                    text: root.settings.status["set-up"] ? Texts.invalid
                        : i18nd("keyhold", "The code shown before is not valid. You get a new one the next time you unlock the phone.")
                }
            }

            footer: Item {
                implicitHeight: codeButtons.implicitHeight + Kirigami.Units.gridUnit * 2
                Buttons {
                    id: codeButtons
                    anchors.fill: parent
                    anchors.margins: Kirigami.Units.gridUnit
                    mainText: i18nd("keyhold", "Done")
                    mainIcon: "dialog-ok"
                    mainEnabled: !root.settings.busy
                    onMainClicked: root.code !== "" ? view.confirm() : root.finished()
                }
            }
        }
    }

    Component {
        id: pinPage

        Kirigami.ScrollablePage {
            title: root.title
            leftPadding: 0
            rightPadding: 0

            NewPinForm {
                id: form
                settings: root.settings
                introduction: i18nd("keyhold", "You unlocked with the recovery code. Set a new PIN now.")
                onAccepted: save()
                Component.onCompleted: focusFirst()

                function save(): void {
                    if (!checked()) {
                        return;
                    }
                    root.settings.restore("", pin, result => {
                        if (result.error !== "") {
                            failed(result);
                        } else {
                            if (result.value["not-restored"] > 0) {
                                root.settings.refresh();
                                const tell = () => {
                                    root.settings.statusChanged.disconnect(tell);
                                    root.lost(root.settings.lostApplications.map(application => application.name).join(", "));
                                    root.finished();
                                };
                                root.settings.statusChanged.connect(tell);
                                return;
                            }
                            root.finished();
                        }
                    });
                }
            }

            footer: Item {
                implicitHeight: pinButtons.implicitHeight + Kirigami.Units.gridUnit * 2
                Buttons {
                    id: pinButtons
                    anchors.fill: parent
                    anchors.margins: Kirigami.Units.gridUnit
                    mainText: i18nd("keyhold", "Save PIN")
                    mainEnabled: form.complete && !root.settings.busy
                    onMainClicked: form.save()
                    // nothing to keep when the hardware forgot it
                    otherText: root.settings.status["problem"] === "lost" ? i18nd("keyhold", "Later") : i18nd("keyhold", "Keep Old PIN")
                    onOtherClicked: root.finished()
                }
            }
        }
    }
}
