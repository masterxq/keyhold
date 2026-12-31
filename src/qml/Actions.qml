// SPDX-License-Identifier: GPL-3.0-or-later
pragma Singleton

import QtQuick
import org.kde.ki18n

// The actions of polkit in words for the user: what happens after the finger or the PIN
QtObject {
    readonly property KLocalizedQmlContext words: KLocalizedQmlContext {}

    function known(action: string): string {
        switch (action) {
        case "org.freedesktop.packagekit.package-install":
        case "org.freedesktop.packagekit.package-reinstall":
        case "org.freedesktop.packagekit.package-downgrade":
            return words.i18nd("keyhold", "Install software");
        case "org.freedesktop.packagekit.package-install-untrusted":
            return words.i18nd("keyhold", "Install software from an unknown source");
        case "org.freedesktop.packagekit.package-remove":
            return words.i18nd("keyhold", "Remove software");
        case "org.freedesktop.packagekit.repair-system":
            return words.i18nd("keyhold", "Repair an installation that was interrupted");
        case "org.freedesktop.packagekit.system-sources-configure":
            return words.i18nd("keyhold", "Change where software comes from");
        case "org.freedesktop.packagekit.system-trust-signing-key":
            return words.i18nd("keyhold", "Trust a new source of software");
        case "org.freedesktop.packagekit.system-update":
        case "org.freedesktop.packagekit.upgrade-system":
        case "org.freedesktop.packagekit.trigger-offline-update":
        case "org.freedesktop.packagekit.trigger-offline-upgrade":
            return words.i18nd("keyhold", "Update the software of the phone");
        case "org.freedesktop.packagekit.cancel-foreign":
            return words.i18nd("keyhold", "Stop an installation that another app started");
        case "net.reactivated.fprint.device.enroll":
            return words.i18nd("keyhold", "Add or delete a fingerprint");
        case "org.freedesktop.timedate1.set-ntp":
        case "org.freedesktop.timedate1.set-time":
        case "org.freedesktop.timedate1.set-local-rtc":
            return words.i18nd("keyhold", "Change date and time");
        case "org.freedesktop.timedate1.set-timezone":
            return words.i18nd("keyhold", "Change the time zone");
        case "org.freedesktop.locale1.set-locale":
        case "org.freedesktop.locale1.set-keyboard":
        case "org.kde.localegenhelper.enableLocales":
            return words.i18nd("keyhold", "Change the language of the system");
        case "org.kde.powerdevil.chargethresholdhelper.setthreshold":
        case "org.kde.powerdevil.chargethresholdhelper.setconservationmode":
            return words.i18nd("keyhold", "Change how far the battery is charged");
        case "org.kde.plasma.networkmanagement.show-sim-pin":
            return words.i18nd("keyhold", "Show the stored PIN of a SIM card");
        }
        return "";
    }

    function asRoot(details: var): bool {
        return details["action"] === "org.freedesktop.policykit.exec" || details["command"] !== "";
    }

    function purpose(details: var): string {
        if (asRoot(details)) {
            const user = details["user"];
            return user !== "" && user !== "root" ? words.i18nd("keyhold", "Run “%1” as the user %2", details["command"], user)
                : words.i18nd("keyhold", "Run “%1” with full rights over the system", details["command"]);
        }
        const text = known(details["action"]);
        if (text === "") {
            console.warn("keyhold: no words for the action", details["action"], "of", details["program"]);
            return words.i18nd("keyhold", "Change something in the system");
        }
        return text;
    }

    function about(details: var): string {
        return [
            words.i18nd("keyhold", "Program: %1", details["program"] || words.i18nd("keyhold", "unknown")),
            words.i18nd("keyhold", "Action: %1", details["action"]),
            details["message"],
            asRoot(details) ? words.i18nd("keyhold", "Rights: the command itself gets them.")
                : words.i18nd("keyhold", "Rights: only this action. A service of the system does it, the app itself gets no rights.")
        ].filter(line => line !== "").join("\n");
    }
}
