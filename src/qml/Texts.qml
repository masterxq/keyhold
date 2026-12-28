// SPDX-License-Identifier: GPL-3.0-or-later
pragma Singleton

import QtQuick
import org.kde.ki18n

// What the errors of the service mean for the user
QtObject {
    // a singleton does not see the functions of the engine it runs in (the settings set them for each page)
    readonly property KLocalizedQmlContext words: KLocalizedQmlContext {}

    // the code the user saw will never be valid, and he may have it on paper already
    readonly property string invalid: words.i18nd("keyhold", "The code shown before is not valid.")
    readonly property string askAgain: words.i18nd("keyhold", "The code shown before is not valid. Enter your PIN to get a new one.")
    readonly property string replaced: words.i18nd("keyhold", "The code shown before is not valid. Write this one down instead.")

    function error(result: var): string {
        switch (result.error) {
        case "":
            return "";
        case "WrongPin":
            return words.i18nd("keyhold", "Wrong PIN");
        case "LockedOut":
            return words.i18nd("keyhold", "Too many attempts. Try again in %1.", duration(Number(result.message)));
        case "BadCode":
            return words.i18nd("keyhold", "There is a typing mistake in the recovery code.");
        case "WrongCode":
            return words.i18nd("keyhold", "This is not the right recovery code.");
        case "InvalidArgument":
            return words.i18nd("keyhold", "The PIN needs at least 4 characters.");
        case "Unavailable":
            return words.i18nd("keyhold", "This does not work right now because the security chip does not answer. Try again later.");
        case "Unsupported":
            return words.i18nd("keyhold", "Nothing was changed, and your PIN works as before. The protection cannot be set up because the login of this phone was changed by hand.");
        case "NotSetUp":
            return words.i18nd("keyhold", "There is no recovery code yet.");
        }
        console.warn("keyhold:", result.error, result.message);
        return words.i18nd("keyhold", "That did not work. Try again later.");
    }

    function duration(seconds: int): string {
        return seconds < 120 ? words.i18ndp("keyhold", "%1 second", "%1 seconds", seconds)
                             : words.i18ndp("keyhold", "%1 minute", "%1 minutes", Math.ceil(seconds / 60));
    }

    function lockedOut(seconds: int): string {
        return words.i18nd("keyhold", "Too many attempts. %1 left.", duration(seconds));
    }
}
