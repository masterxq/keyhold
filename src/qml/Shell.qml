// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import org.kde.notification as KNotification
import org.kde.taskmanager as TaskManager

// Everything keyhold shows in the session. The shell creates it once and tells it about the lock screen.
Item {
    id: root

    // the screen is locked
    property bool locked: true
    // the initial setup of the phone is still to come: it has the pages of its own
    property bool initialSetup: false
    // a key of the prompt was pressed, for haptic feedback
    signal keyPressed()
    // the prompt is above an application; back in the navigation bar closes it
    readonly property bool promptOpen: promptAgent.active || polkitAgent.active
    function closePrompt(): void {
        promptAgent.cancel();
        polkitAgent.cancel();
    }

    Agent {
        id: promptAgent
        // not only a binding: the process id of a new window may come after the window
        activePid: tasks.pidOf(tasks.activeTask)
        onLooking: activePid = Qt.binding(() => tasks.pidOf(tasks.activeTask))
    }

    // ---- questions of polkit, on a phone
    PolkitAgent {
        id: polkitAgent
        locked: root.locked
        onAsked: {
            const window = tasks.windowOf(details["pid"]);
            describe({
                "app-name": window ? tasks.data(window, TaskManager.AbstractTasksModel.AppName) : i18nd("keyhold", "System"),
                "icon": window ? tasks.data(window, Qt.DecorationRole) : "preferences-system",
                "reason": Actions.purpose(details),
                "pin-hint": details["pin-only"] ? i18nd("keyhold", "This needs the PIN, a fingerprint is not enough.") : "",
                "about": Actions.about(details)
            });
        }
    }
    Loader {
        id: polkitPrompt
        property bool wanted: polkitAgent.active
        onWantedChanged: if (wanted) active = true
        active: false
        sourceComponent: PromptWindow {
            agent: polkitAgent
            onKeyPressed: root.keyPressed()
        }
    }

    // ---- which application is in front
    TaskManager.TasksModel {
        id: tasks
        groupMode: TaskManager.TasksModel.GroupDisabled
        filterByScreen: false
        filterByVirtualDesktop: false
        filterByActivity: false
        filterHidden: false

        function pidOf(index: var): int {
            return index.valid ? data(index, TaskManager.AbstractTasksModel.AppPid) ?? 0 : 0;
        }
        function windowOf(pid: int): var {
            for (let i = 0; i < count; i++) {
                const index = makeModelIndex(i);
                if (pid !== 0 && pidOf(index) === pid) {
                    return index;
                }
            }
            return null;
        }
        // the prompt has the focus now, so the window of the application is not the active one
        function follow(): void {
            if (!promptAgent.active) {
                return;
            }
            const owner = promptAgent.details["pid"];
            const other = pidOf(activeTask);
            let visible = false;
            for (let i = 0; i < count && !visible; i++) {
                const index = makeModelIndex(i);
                visible = pidOf(index) === owner && !data(index, TaskManager.AbstractTasksModel.IsMinimized);
            }
            if (!visible || other !== 0 && other !== owner) {
                promptAgent.cancel();
            }
        }
        onActiveTaskChanged: Qt.callLater(follow)
        onDataChanged: Qt.callLater(follow)
        onCountChanged: Qt.callLater(follow)
    }

    Loader {
        id: prompt
        property bool wanted: promptAgent.active
        onWantedChanged: if (wanted) active = true
        active: false
        sourceComponent: PromptWindow {
            agent: promptAgent
            onKeyPressed: root.keyPressed()
        }
    }

    // ---- the page that is due after unlocking
    Settings {
        id: keyholdSettings
        onStatusChanged: {
            // a new unlock with the code asks again; one with a finger does not
            if (!status["code-known"] || root.locked) {
                window.answered = false;
            }
            later.restart();
        }
        onReturned: outage.check()
    }

    onLockedChanged: {
        if (locked) {
            // nothing half typed or shown stays behind the lock screen; a code comes back after it, as it may be on paper already
            window.active = false;
            again.active = false;
            window.refused = false;
        } else {
            keyholdSettings.refresh();
            later.restart();
        }
    }
    onInitialSetupChanged: later.restart()

    Timer {
        id: later
        interval: 300 // the screen opens first
        onTriggered: root.look()
    }

    function look(): void {
        const status = keyholdSettings.status;
        if (locked || initialSetup || !keyholdSettings.ready || keyholdSettings.busy || window.active) {
            return;
        }
        if (status["set-up"]) {
            window.code = ""; // confirmed, or set up in another place meanwhile
        }
        if (!status["set-up"] && (window.code !== "" || status["prepared"])) {
            // the settings say why; nobody is asked for what cannot work
            if (!status["can-set-up"]) {
                return;
            }
            if (window.refused) {
                return;
            }
            if (window.code !== "") {
                window.show("code", window.code);
                return;
            }
            keyholdSettings.beginPreparedSetup(result => {
                if (result.error !== "") {
                    window.refused = true;
                } else if (root.locked) {
                    keyholdSettings.cancelRecovery(result.value);
                } else {
                    window.show("code", result.value);
                }
            });
        } else if (status["code-known"] && status["new-pin"] && !window.answered) {
            window.show("new-pin", "");
        } else if (status["code-known"] && status["problem"] === "hardware" && !status["starting"] && !silent.told) {
            silent.told = true;
            silent.active = true;
        }
    }

    Loader {
        id: window

        property string page
        property string code // stays the same until it is confirmed, however often the page comes
        property bool refused: false // no code until the next unlock; every answer changes the status, a refusal too
        property bool answered: false // the question for a new PIN comes once for each unlock with the code

        function show(which: string, text: string): void {
            page = which;
            code = text;
            active = true;
        }

        active: false
        sourceComponent: PageWindow {
            settings: keyholdSettings
            page: window.page
            code: window.code
            onLost: names => {
                again.what = names;
                again.active = true;
            }
            onReplaced: code => window.code = code
            onFinished: Qt.callLater(() => {
                window.answered = window.page === "new-pin";
                if (window.page !== "code" || confirmed) {
                    window.code = "";
                } else {
                    window.refused = true; // closed: it comes back with the next unlock
                }
                window.active = false;
            })
        }
    }

    // ---- the chip does not answer, and the user typed the code because of it
    Loader {
        id: silent
        property bool told: false // once
        readonly property bool over: keyholdSettings.ready && keyholdSettings.status["problem"] !== "hardware"
        onOverChanged: if (over) active = false
        active: false
        sourceComponent: KNotification.Notification {
            componentName: "plasma_workspace"
            eventId: "notification"
            iconName: "security-low-symbolic"
            title: i18nd("keyhold", "The security chip does not answer")
            text: i18nd("keyhold", "Until it does, the recovery code unlocks your phone. The settings show what you can do.")
            urgency: KNotification.Notification.HighUrgency
            defaultAction: KNotification.NotificationAction {
                label: i18nd("keyhold", "Lock and Security")
                onActivated: Qt.openUrlExternally("systemsettings:kcm_keyhold")
            }
            actions: KNotification.NotificationAction {
                label: i18nd("keyhold", "Lock and Security")
                onActivated: Qt.openUrlExternally("systemsettings:kcm_keyhold")
            }
            Component.onCompleted: sendEvent()
            Component.onDestruction: close()
        }
    }

    // ---- keyhold was away at the unlock, so nothing it opens is open
    Timer {
        id: outage
        interval: 2000
        function check(): void {
            restart();
        }
        onTriggered: {
            if (!root.locked && keyholdSettings.ready && keyholdSettings.status["set-up"] && !keyholdSettings.status["unlocked"]) {
                again.active = true;
            }
        }
    }
    Loader {
        id: again
        property string what // applications whose keys did not come back; empty: unlock once more
        active: false
        onActiveChanged: if (!active) what = ""
        sourceComponent: KNotification.Notification {
            componentName: "plasma_workspace"
            eventId: "notification"
            iconName: "object-locked-symbolic"
            title: again.what === "" ? i18nd("keyhold", "Unlock Once More") : i18nd("keyhold", "Set Up Apps Again")
            text: again.what === "" ? i18nd("keyhold", "Lock the phone and unlock it with the PIN, so that all apps get their passwords.")
                : i18nd("keyhold", "The keys of these apps could not be restored: %1.", again.what)
            urgency: KNotification.Notification.HighUrgency
            Component.onCompleted: sendEvent()
            Component.onDestruction: close()
        }
    }
}
