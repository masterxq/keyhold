# Questions of polkit

polkit asks who is in front of the screen before a service of the system does something for an application, such as
installing software. On a phone (`PLASMA_PLATFORM` has `phone`) keyhold asks in the place of the password dialog of the
desktop, with the prompt that applications get for their keys. Elsewhere the agent of the desktop stays.

| Part | |
|---|---|
| `PolkitAgent` (QML, in the shell) | is the agent of the session. Shows who asks and for what, takes finger or PIN, refuses while the screen is locked. Decides nothing |
| `polkit-agent-helper.socket` (polkit) | checks the PIN through PAM (`polkit-1`), so with keyhold and with the waiting times of the lock screen; tells polkit |
| `keyhold-finger.socket` | the same helper once more, with the PAM rules `/etc/pam.d/kde-fingerprint` of the lock screen in the place of `polkit-1`. `keyhold-connected` ends it with the prompt, which frees the sensor |
| `keyhold-program.socket` | tells a rule of polkit which program a process runs |

Both helpers wait at the same time, the first one that succeeds answers. No finger is asked for when a fingerprint is
to be added or deleted: a finger must not let in the next one. An account that keyhold does not protect works the same way.

The words for the actions are in `src/qml/Actions.qml`. An action without words there is shown as a change of the system,
with a line in the journal; "Details" always has the program, the action and what the application gets.

## Which program asks

polkit gives its rules only the number of a process, and polkitd may not look further. A rule can ask:

```js
polkit.addRule(function (action, subject) {
	if (action.id == "org.freedesktop.timedate1.set-ntp" && subject.local && subject.active &&
	    polkit.spawn(["/usr/libexec/keyhold/keyhold-program", String(subject.pid)]) == "/usr/bin/plasma-settings") {
		return polkit.Result.YES;
	}
});
```

It gets the path of a program that belongs to root in a place where only root can write, otherwise nothing. `spawn` throws when
the service is not there. This keeps out programs that ask for what is not theirs. It does not stop an attack from within the
session: there, a program can start the allowed one with code of its own, or become it after it asked. Use it only for what is easy to
take back.
