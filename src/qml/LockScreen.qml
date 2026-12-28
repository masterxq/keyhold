// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick

// The state of keyhold for a lock screen, with the words for it
LockState {
    readonly property string lockedOutText: lockedOut > 0 ? Texts.lockedOut(lockedOut) : ""
    readonly property string forgotten: i18nd("keyhold", "Forgot PIN?")
    readonly property string enterCode: i18nd("keyhold", "Enter recovery code")
    readonly property string enterCodeHint: i18nd("keyhold", "You wrote it down when you set up the phone.")
    readonly property string codeNeededText: i18nd("keyhold", "The PIN cannot be checked right now.")
    readonly property string codeNeededHint: i18nd("keyhold", "Enter your recovery code.")
    readonly property string wrongCode: i18nd("keyhold", "This is not the right recovery code.")
    // what pam_keyhold says when it has to pass the login on; it translates that itself
    readonly property string pamCannotCheck: i18nd("keyhold", "The PIN cannot be checked right now. Enter the recovery code.")
}
