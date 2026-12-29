// SPDX-License-Identifier: GPL-3.0-or-later
pragma Singleton
import QtQuick

// How the user types a PIN: with digits, or with a keyboard that has letters. Only a button for it changes this. Plasma Mobile
// keeps the last choice, which is also the one of its lock screen; without it the choice lasts as long as the program.
QtObject {
    id: root

    readonly property bool letters: shell?.settings.pinKeyboard ?? choice

    property bool choice: false
    property QtObject shell: null

    function toggle(): void {
        choice = !letters;
        if (shell?.settings.pinKeyboard !== undefined) {
            shell.settings.pinKeyboard = choice;
        }
    }

    Component.onCompleted: {
        try {
            shell = Qt.createQmlObject("import QtQml\nimport org.kde.plasma.private.mobileshell.shellsettingsplugin as Shell\n"
                + "QtObject { readonly property var settings: Shell.Settings }", root, "PinInput");
        } catch (error) {
            // not Plasma Mobile
        }
    }
}
