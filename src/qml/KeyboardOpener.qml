// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick

// For a page that is there to type something: the keyboard comes without a tap. The compositor shows it only once the
// window is active and the field takes text input, so this asks until it is there.
Timer {
    id: root

    property Item field: null
    property int attempts: 0

    function openFor(item: Item): void {
        field = item;
        attempts = 0;
        item.forceActiveFocus();
        restart();
    }

    interval: 150
    repeat: true
    onTriggered: {
        if (Qt.inputMethod.visible || ++attempts > 15 || !field?.visible) {
            stop();
        } else if (field.Window.active) {
            field.forceActiveFocus();
            Qt.inputMethod.show();
        }
    }
}
