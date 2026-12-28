// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import QtQuick.Window
import org.kde.kirigami as Kirigami
import org.kde.layershell as LayerShell

// The prompt above the application, which stays visible and dark behind it
Window {
    id: root

    required property Agent agent
    // the card over the whole screen instead of the lower part
    property bool fullScreen: false
    property real shown: agent.active ? 1 : 0

    signal keyPressed()

    LayerShell.Window.scope: "keyhold-prompt"
    LayerShell.Window.layer: LayerShell.Window.LayerTop
    LayerShell.Window.anchors: LayerShell.Window.AnchorTop | LayerShell.Window.AnchorBottom | LayerShell.Window.AnchorLeft | LayerShell.Window.AnchorRight
    LayerShell.Window.exclusionZone: 0
    LayerShell.Window.keyboardInteractivity: LayerShell.Window.KeyboardInteractivityExclusive

    width: Screen.width
    height: Screen.height
    color: "transparent"
    title: i18nd("keyhold", "Unlock")
    visible: shown > 0

    Behavior on shown {
        NumberAnimation {
            duration: Kirigami.Units.longDuration
            easing.type: Easing.OutCubic
        }
    }

    Connections {
        target: root.agent

        function onActiveChanged(): void {
            if (root.agent.active) {
                card.begin();
            } else {
                Qt.inputMethod.hide();
            }
        }
    }
    Component.onCompleted: card.begin()

    Rectangle {
        anchors.fill: parent
        color: "black"
        opacity: 0.6 * root.shown

        TapHandler {
            onTapped: root.agent.cancel()
        }
    }

    Rectangle {
        readonly property real keyboardHeight: Qt.inputMethod.visible ? Math.max(0, root.height - Qt.inputMethod.keyboardRectangle.y) : 0
        readonly property real available: root.height - keyboardHeight
        readonly property bool wide: root.width > available

        Kirigami.Theme.inherit: false
        Kirigami.Theme.colorSet: Kirigami.Theme.Window

        anchors.horizontalCenter: parent.horizontalCenter
        width: Math.min(parent.width, Kirigami.Units.gridUnit * (wide ? 40 : 30))
        height: root.fullScreen ? available : Math.min(available, card.implicitHeight)
        y: available - height * root.shown
        color: Kirigami.Theme.backgroundColor
        topLeftRadius: root.fullScreen ? 0 : Kirigami.Units.gridUnit
        topRightRadius: topLeftRadius

        // the keyboard and the gap below never show the application
        Rectangle {
            anchors.top: parent.bottom
            width: parent.width
            height: root.height
            color: parent.color
        }

        TapHandler {}

        Flickable {
            anchors.fill: parent
            clip: true
            contentHeight: Math.max(height, card.implicitHeight)
            interactive: contentHeight > height

            PromptCard {
                id: card
                focus: true
                width: parent.width
                height: parent.height
                agent: root.agent
                wide: parent.parent.parent.wide
                onKeyPressed: root.keyPressed()
            }
        }
    }
}
