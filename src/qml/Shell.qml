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

    Agent {
        id: agent
        activePid: tasks.pidOf(tasks.activeTask)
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
        // the prompt has the focus now, so the window of the application is not the active one
        function follow(): void {
            if (!agent.active) {
                return;
            }
            const owner = agent.details["pid"];
            const other = pidOf(activeTask);
            let visible = false;
            for (let i = 0; i < count && !visible; i++) {
                const index = makeModelIndex(i);
                visible = pidOf(index) === owner && !data(index, TaskManager.AbstractTasksModel.IsMinimized);
            }
            if (!visible || other !== 0 && other !== owner) {
                agent.cancel();
            }
        }
        onActiveTaskChanged: Qt.callLater(follow)
        onDataChanged: Qt.callLater(follow)
        onCountChanged: Qt.callLater(follow)
    }

    Loader {
        id: prompt
        property bool wanted: agent.active
        onWantedChanged: if (wanted) active = true
        active: false
        sourceComponent: PromptWindow {
            agent: agent
            onKeyPressed: root.keyPressed()
        }
    }

    // ---- the page that is due after unlocking
    Settings {
        id: settings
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
            // nothing half typed or shown stays behind the lock screen
            window.active = false;
            again.active = false;
            settings.cancelRecovery();
        } else {
            settings.refresh();
        }
    }
    onInitialSetupChanged: later.restart()

    Timer {
        id: later
        interval: 300 // the screen opens first
        onTriggered: root.look()
    }

    function look(): void {
        const status = settings.status;
        if (locked || initialSetup || !settings.ready || window.active) {
            return;
        }
        if (!status["set-up"] && status["prepared"]) {
            settings.beginPreparedSetup(result => {
                if (result.error === "" && !root.locked) {
                    window.show("code", result.value);
                }
            });
        } else if (status["code-known"] && status["new-pin"] && !window.answered) {
            window.show("new-pin", "");
        }
    }

    Loader {
        id: window

        property string page
        property string code
        property bool answered: false // the question for a new PIN comes once for each unlock with the code

        function show(which: string, text: string): void {
            page = which;
            code = text;
            active = true;
        }

        active: false
        sourceComponent: PageWindow {
            settings: settings
            page: window.page
            code: window.code
            onLost: names => {
                again.what = names;
                again.active = true;
            }
            onFinished: Qt.callLater(() => {
                window.answered = window.page === "new-pin";
                window.code = "";
                window.active = false;
            })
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
            if (!root.locked && settings.ready && settings.status["set-up"] && !settings.status["unlocked"]) {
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
