// SPDX-License-Identifier: GPL-3.0-or-later
pragma Singleton

import QtQuick

// What the errors of the service mean for the user
QtObject {
    function error(result: var): string {
        switch (result.error) {
        case "":
            return "";
        case "WrongPin":
            return i18nd("keyhold", "Wrong PIN");
        case "LockedOut":
            return i18nd("keyhold", "Too many attempts. Try again in %1.", duration(Number(result.message)));
        case "BadCode":
            return i18nd("keyhold", "There is a typing mistake in the recovery code.");
        case "WrongCode":
            return i18nd("keyhold", "This is not the right recovery code.");
        case "InvalidArgument":
            return i18nd("keyhold", "The PIN needs at least 4 characters.");
        case "Unavailable":
            return i18nd("keyhold", "This does not work right now because the security chip does not answer. Try again later.");
        case "NotSetUp":
            return i18nd("keyhold", "There is no recovery code yet.");
        }
        console.warn("keyhold:", result.error, result.message);
        return i18nd("keyhold", "That did not work. Try again later.");
    }

    function duration(seconds: int): string {
        return seconds < 120 ? i18ndp("keyhold", "%1 second", "%1 seconds", seconds)
                             : i18ndp("keyhold", "%1 minute", "%1 minutes", Math.ceil(seconds / 60));
    }

    function lockedOut(seconds: int): string {
        return i18nd("keyhold", "Too many attempts. %1 left.", duration(seconds));
    }
}
