// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import org.kde.kirigamiaddons.formcard as FormCard

// What the user can do while the security chip does not work, or once it works again
FormCard.FormCard {
    id: root

    required property Settings settings
    // undefined: nobody knows yet
    property var works: undefined
    property bool mayLeave: true
    property bool mayReturn: false

    signal retry()
    signal leave()
    signal returnToChip()

    enabled: !settings.busy

    FormCard.FormButtonDelegate {
        visible: root.works !== true
        icon.name: "view-refresh-symbolic"
        text: root.settings.busy ? i18nd("keyhold", "Checking the security chip…") : root.mayLeave ? i18nd("keyhold", "Try Again")
            : i18nd("keyhold", "Check Security Chip Again")
        onClicked: root.retry()
    }
    FormCard.FormDelegateSeparator {
        visible: root.mayLeave && root.works === false
    }
    FormCard.FormButtonDelegate {
        visible: root.mayLeave && root.works === false
        icon.name: "security-low-symbolic"
        text: i18nd("keyhold", "Protect Without Security Chip…")
        description: i18nd("keyhold", "Weaker, but independent of the chip.")
        onClicked: root.leave()
    }
    FormCard.FormButtonDelegate {
        visible: root.mayReturn && root.works === true
        icon.name: "security-high-symbolic"
        text: i18nd("keyhold", "Use Security Chip…")
        description: i18nd("keyhold", "The chip of this phone works and protects better.")
        onClicked: root.returnToChip()
    }
}
