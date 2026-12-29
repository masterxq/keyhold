// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.kirigamiaddons.formcard as FormCard
import org.kde.plasma.mobileinitialstart.initialstart
import io.github.masterxq.keyhold as Keyhold

// SETUP-1 to SETUP-3: choose a PIN, repeat it, write down the code. A PIN that was entered to unlock is not asked again.
InitialStartModule {
    id: root

    // pin, repeat, code, done; none: not on this phone. While the security chip does not work: chip, which says so and may be
    // left with the button for the next page, and warning, before a PIN without it
    property string stage: "pin"
    property bool withoutChip: false
    property string pin
    property string code
    property string error
    // the phone has a PIN that keyhold did not see yet
    property bool existing: false

    name: stage === "pin" && existing ? i18nd("keyhold", "Enter PIN")
        : stage === "pin" ? i18nd("keyhold", "Set PIN")
        : stage === "repeat" ? i18nd("keyhold", "Repeat PIN")
        : stage === "code" ? i18nd("keyhold", "Write Down This Code")
        : stage === "warning" ? i18nd("keyhold", "Protect Without Security Chip")
        : i18nd("keyhold", "PIN")
    available: false
    nextEnabled: !settings.busy && (stage === "pin" || stage === "repeat" ? field.text.length >= 4 : true)

    onEntered: if (field.visible) keyboard.openFor(field)

    function next(): bool {
        error = "";
        switch (stage) {
        case "warning":
            withoutChip = true;
            existing = !!settings.status["has-pin"];
            stage = "pin";
            keyboard.openFor(field);
            return true;
        case "pin":
            pin = field.text;
            if (existing) {
                begin();
            } else {
                stage = "repeat";
                field.clear();
                field.forceActiveFocus();
            }
            return true;
        case "repeat":
            if (field.text !== pin) {
                error = i18nd("keyhold", "This is not the same PIN.");
                field.selectAll();
                field.forceActiveFocus();
            } else {
                begin();
            }
            return true;
        case "code":
            view.confirm();
            return true;
        }
        return false;
    }

    function back(): bool {
        if (stage === "warning" || stage === "pin" && withoutChip) {
            withoutChip = false;
            stage = "chip";
            error = "";
            field.clear();
            return true;
        }
        if (stage === "repeat" || stage === "code" && !settings.status["prepared"]) {
            if (code !== "") {
                settings.cancelRecovery(code);
            }
            stage = "pin";
            code = error = "";
            field.clear();
            return true;
        }
        return false;
    }

    function begin(): void {
        const then = result => {
            if (result.error === "WrongPin") {
                existing = true;
                stage = "pin";
                field.forceActiveFocus();
                error = i18nd("keyhold", "This phone has a PIN already. Enter that one.");
            } else {
                shown(result);
            }
            field.clear();
        };
        if (withoutChip) {
            settings.beginWithoutChip(pin, then);
        } else {
            settings.beginRecovery(pin, then);
        }
        pin = "";
    }

    function shown(result: var): void {
        error = Keyhold.Texts.error(result);
        if (error === "") {
            Qt.inputMethod.hide();
            code = result.value;
            stage = "code";
        } else if (result.error === "Unsupported") {
            stage = "none";
        } else if (result.error === "ChipWorks") {
            withoutChip = false;
            stage = "pin";
        }
    }

    readonly property Keyhold.Settings settings: Keyhold.Settings {
        property bool asked: false // once: every answer changes the status, a refusal too
        onStatusChanged: {
            if (!ready || status["set-up"]) {
                return;
            }
            if (root.stage === "pin" && !root.withoutChip && !status["can-set-up"] && !status["starting"]) {
                root.stage = "chip";
            } else if (root.stage === "chip" && status["can-set-up"]) {
                root.stage = "pin";
            }
            if (root.stage === "pin" && !busy) {
                root.existing = !!status["has-pin"];
            }
            root.available = true;
            // the wizard may be there before the first unlock, which is where keyhold sees the PIN
            if (status["prepared"] && root.stage === "pin" && !root.withoutChip && !busy && !asked) {
                asked = root.existing = true;
                beginPreparedSetup(result => root.shown(result));
            }
        }
    }

    contentItem: Flickable {
        id: content

        contentHeight: column.implicitHeight + Kirigami.Units.gridUnit * 2
        clip: true
        interactive: contentHeight > height

        Keyhold.KeyboardOpener {
            id: keyboard
        }

        ColumnLayout {
            id: column
            y: Kirigami.Units.gridUnit
            width: content.width
            spacing: Kirigami.Units.gridUnit

            Keyhold.ChipWarning {
                Layout.fillWidth: true
                visible: root.stage === "warning"
            }
            QQC2.Label {
                Layout.fillWidth: true
                Layout.leftMargin: Kirigami.Units.gridUnit
                Layout.rightMargin: Kirigami.Units.gridUnit
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.Wrap
                visible: root.stage !== "code" && root.stage !== "warning"
                text: root.stage === "chip" ? Keyhold.Texts.noChipYet(root.settings.status["problem"] ?? "", !!root.settings.status["has-pin"])
                    : root.stage === "pin" && !root.existing ? i18nd("keyhold", "The PIN unlocks your phone. It also protects your saved passwords.")
                    : root.stage === "repeat" ? i18nd("keyhold", "Enter the same PIN once more.")
                    : root.stage === "done" ? i18nd("keyhold", "The PIN is set, and the recovery code is written down.") : ""
            }

            Keyhold.ChipButtons {
                Layout.fillWidth: true
                maximumWidth: content.width - Kirigami.Units.gridUnit * 2
                visible: root.stage === "chip"
                settings: root.settings
                works: false
                onRetry: root.settings.tryBackend(() => root.settings.refresh())
                onLeave: root.stage = "warning"
            }

            FormCard.FormCard {
                Layout.fillWidth: true
                maximumWidth: content.width - Kirigami.Units.gridUnit * 2
                // not field.visible, which stays false as soon as the card is hidden
                visible: root.stage === "pin" || root.stage === "repeat"

                Keyhold.PinField {
                    id: field
                    Layout.margins: Kirigami.Units.gridUnit
                    placeholderText: i18nd("keyhold", "PIN")
                    onAccepted: if (root.nextEnabled) root.next()
                }
            }

            Keyhold.CodeView {
                id: view
                Layout.fillWidth: true
                visible: root.stage === "code"
                settings: root.settings
                code: root.code
                confirmText: i18nd("keyhold", "Next")
                onConfirmed: {
                    root.stage = "done";
                    root.code = "";
                    root.finished();
                }
                onReplaced: code => root.code = code
                onInvalid: {
                    root.code = "";
                    root.stage = "pin";
                    root.error = Keyhold.Texts.askAgain;
                }
                introduction: "" // the title says it
            }

            Kirigami.InlineMessage {
                Layout.fillWidth: true
                Layout.leftMargin: Kirigami.Units.gridUnit
                Layout.rightMargin: Kirigami.Units.gridUnit
                type: Kirigami.MessageType.Error
                text: root.error
                visible: text !== ""
            }
        }
    }
}
