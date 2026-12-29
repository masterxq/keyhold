// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

// What it means to protect the PIN without the security chip, before anybody decides for it
ColumnLayout {
    spacing: Kirigami.Units.gridUnit

    component Words: QQC2.Label {
        Layout.fillWidth: true
        Layout.leftMargin: Kirigami.Units.gridUnit
        Layout.rightMargin: Kirigami.Units.gridUnit
        wrapMode: Text.Wrap
    }

    Kirigami.Icon {
        Layout.alignment: Qt.AlignHCenter
        implicitWidth: Kirigami.Units.iconSizes.huge
        implicitHeight: implicitWidth
        source: "security-low-symbolic"
    }
    Words {
        text: i18nd("keyhold", "Without the security chip only your PIN protects your passwords and the keys of your apps.")
    }
    Words {
        text: i18nd("keyhold", "The chip lets nobody try many PINs. Without it, whoever reads out the storage of this phone can try all PINs on a PC and then has everything. A long PIN or a password makes that harder.")
    }
    Words {
        text: i18nd("keyhold", "Apps then always ask for the PIN instead of a fingerprint. Unlocking the phone with a fingerprint is not changed by this.")
    }
}
