// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.kirigamiaddons.formcard as FormCard

// SET-1: PIN, fingerprints and recovery code; and what is lost, with the way out
ColumnLayout {
    id: root

    property bool fingerprintReader: false
    property int fingerprints: 0

    // change-pin, new-code, restore or start-over: one of the pages of SecurityPage
    signal openPage(string page)
    signal openFingerprints()

    readonly property bool isSetUp: !!settings.status["set-up"]
    readonly property bool canSetUp: !!settings.status["can-set-up"]
    readonly property string problem: settings.status["problem"] ?? ""
    readonly property Settings service: settings
    readonly property bool withoutChip: !!settings.status["without-chip"]
    // undefined: not known yet, or no question
    property var chipWorks: undefined
    readonly property bool asksForChip: isSetUp && (withoutChip || problem !== "")
    onAsksForChipChanged: if (asksForChip) look()

    function look(): void {
        settings.tryBackend(result => {
            chipWorks = result.error === "" ? result.value : undefined;
            settings.refresh();
        });
    }

    readonly property bool lost: settings.status["problem"] === "lost"
    readonly property string lostNames: settings.lostApplications.map(application => application.name).join(", ")

    spacing: 0

    Settings {
        id: settings
    }

    component Message: Kirigami.InlineMessage {
        Layout.fillWidth: true
        Layout.margins: Kirigami.Units.gridUnit
        Layout.bottomMargin: 0
    }

    Message {
        type: Kirigami.MessageType.Warning
        visible: root.lost
        text: root.lostNames === "" ? i18nd("keyhold", "Your PIN no longer opens your passwords. The recovery code brings them back.")
            : i18nd("keyhold", "Your PIN no longer opens your passwords and the protected data of these apps: %1. The recovery code brings them back.", root.lostNames)
        actions: Kirigami.Action {
            text: i18nd("keyhold", "Restore…")
            icon.name: "edit-undo"
            enabled: !!settings.status["new-pin"]
            onTriggered: root.openPage("restore")
        }
    }
    Message {
        type: Kirigami.MessageType.Warning
        visible: !root.lost && root.lostNames !== ""
        text: i18nd("keyhold", "The keys of these apps are lost and cannot be restored: %1. The apps have to be set up again.", root.lostNames)
        actions: Kirigami.Action {
            text: i18nd("keyhold", "Remove Lost Keys…")
            icon.name: "edit-delete"
            onTriggered: root.openPage("start-over")
        }
    }
    Message {
        type: Kirigami.MessageType.Warning
        visible: root.isSetUp && root.problem === "hardware"
        text: i18nd("keyhold", "The security chip does not answer. Until it does, the recovery code unlocks your phone.")
    }
    Message {
        visible: !root.isSetUp && text !== ""
        text: root.isSetUp ? "" : Texts.noChip(root.problem)
    }
    Message {
        visible: root.withoutChip && !root.lost
        text: i18nd("keyhold", "Protected without the security chip: only your PIN protects your passwords, and apps ask for it instead of a fingerprint.")
    }

    ChipButtons {
        Layout.topMargin: Kirigami.Units.gridUnit
        Layout.fillWidth: true
        settings: root.service
        // of an account that is set up GetStatus does not say whether the chip itself is broken
        works: root.isSetUp ? root.chipWorks : root.canSetUp || root.problem === ""
        mayLeave: !root.withoutChip
        mayReturn: root.withoutChip && !root.lost
        visible: settings.ready && (root.withoutChip || (root.isSetUp ? root.problem !== "" && works === false : !works))
        onRetry: root.look()
        onLeave: root.openPage(root.isSetUp ? "restore" : "new-code")
        onReturnToChip: root.openPage("restore")
    }

    FormCard.FormCard {
        // empty without both
        visible: root.isSetUp || root.canSetUp || root.fingerprintReader
        Layout.topMargin: Kirigami.Units.gridUnit
        Layout.fillWidth: true
        enabled: settings.ready

        FormCard.FormButtonDelegate {
            visible: root.canSetUp
            icon.name: "security-high-symbolic"
            text: i18nd("keyhold", "Set Up Protection")
            description: i18nd("keyhold", "Your PIN protects your passwords, and you get a recovery code.")
            onClicked: root.openPage("new-code")
        }
        FormCard.FormButtonDelegate {
            visible: root.isSetUp
            icon.name: "lock-symbolic"
            text: i18nd("keyhold", "Change PIN")
            onClicked: root.openPage("change-pin")
        }
        FormCard.FormDelegateSeparator {
            visible: root.fingerprintReader && (root.isSetUp || root.canSetUp)
        }
        FormCard.FormButtonDelegate {
            visible: root.fingerprintReader
            icon.name: "fingerprint-symbolic"
            text: i18nd("keyhold", "Fingerprints")
            description: root.fingerprints === 0 ? i18nd("keyhold", "None set up")
                : i18ndp("keyhold", "%1 set up", "%1 set up", root.fingerprints)
            onClicked: root.openFingerprints()
        }
        FormCard.FormDelegateSeparator {
            visible: root.isSetUp
        }
        FormCard.FormButtonDelegate {
            visible: root.isSetUp
            icon.name: "documentation-symbolic"
            text: i18nd("keyhold", "Recovery Code")
            description: i18nd("keyhold", "Created on %1", Qt.formatDate(new Date(Number(settings.status["recovery-created"] ?? 0) * 1000), Qt.locale(), Locale.ShortFormat))
            onClicked: root.openPage("new-code")
        }
    }

    FormCard.FormSectionText {
        visible: root.isSetUp || root.canSetUp
        text: i18nd("keyhold", "The recovery code gets you back in when you forget the PIN or the phone has a defect.")
    }
}
