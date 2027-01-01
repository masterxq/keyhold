# Programs that start with the session

After the phone was switched on, the wallet stays closed until the first PIN. Programs that start by themselves ask for their
passwords long before that, and most of them give up after a while: 25 s is the usual limit of a D-Bus call. So with keyhold
they start after the first unlock, except the few a user would miss before it.

Nothing changes for programs that somebody opens, for the parts of Plasma, and for accounts without keyhold.

## The lists

`/usr/lib/keyhold/autostart.d/*.conf` and `/etc/keyhold/autostart.d/*.conf`. All files add up; a file in `/etc` takes the place
of the one with the same name in `/usr/lib`. So a device brings a file of its own, and an administrator adds one or replaces
`10-default.conf`.

| Key | Meaning |
|---|---|
| `Start=` | names of files in `/etc/xdg/autostart`, without `.desktop`, that do not wait. All others wait, also ones that nobody knows |
| `Wait=` | services of the user (`name.service`) that wait as well, although nothing in `/etc/xdg/autostart` starts them |

On the `Start=` list belongs what would be lost or missed before the first unlock, and only if it works without the wallet: calls,
messages, alarms, reminders. A change is valid from the next start of the phone.

A service that is started over D-Bus and has a `SystemdService=` waits as well when it is listed; the caller has its answer after
the unlock, or an error of the bus after two minutes. A program that D-Bus starts directly (`Exec=` alone) does not wait.
So a service that starts programs this way has to wait itself, as the push service does.

## How it works

`keyhold-autostart-generator`, a generator of the systemd user manager, writes a drop-in for each unit that waits:

    [Unit]
    ConditionPathExists=%t/keyhold-first-unlock

systemd skips a unit whose condition fails. It is no failed unit and no waiting job, so neither the start of the session nor its
end takes longer. `keyhold-first-unlock.service` waits, and then makes that file and starts what was skipped. The file stays
until the user manager ends, so a crash, an update or a restart after that never waits again.

It lets the programs go

- when the lock screen opens, by whatever: PIN, recovery code, also when keyhold itself is gone;
- 3 s after the wallet was opened, when the screen stays locked: a new login while the wallet is open;
- at once when the account is not set up;
- 10 s after the start of the session when nothing ever locked it.

## The home screen comes first

After the unlock the programs wait until the shell answers three questions in a row within 50 ms, at most 3 s. Then they start one
after the other: the next when the one before uses less than a fifth of a CPU core, at most 3 s later. Meanwhile `session.slice`
(compositor, shell, sound) has ten times the share of the CPU, and the new programs read from the disk only when nobody else
does. Both end with the last program.

A program that somebody opened meanwhile is not started a second time. It is known by its units
(`app-<name>@….service`, `app-<name>-….scope`) or by its name on the session bus.

## Looking at it

    systemctl --user status keyhold-first-unlock
    systemctl --user list-units --all 'app-*@autostart.service'
    systemctl --user cat 'app-org.example.app@autostart.service'
