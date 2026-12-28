# SPDX-License-Identifier: GPL-3.0-or-later
"""The list of cases and what a case gets."""
import json
import os
import re

import setup
from phone import Failure, Phone, wait_until

CASES = {}
BROKEN_QML = re.compile(r"(keyhold|/lockscreen/).*(ReferenceError|TypeError|is not a type|is not a function|Cannot assign|Unable to assign)")


class Case:
    def __init__(self, function, name, flow, title, mistakes, languages, needs, seconds, breaks):
        self.breaks = breaks
        self.function, self.name, self.flow, self.title = function, name, flow, title
        self.mistakes, self.languages, self.needs, self.seconds = mistakes, languages, needs, seconds


def case(name, title, mistakes=(), languages=("en_US",), needs="", seconds=60, breaks=None):
    """mistakes: wrong behaviours of the stand-ins with which the case has to fail.
    needs: "packages" for a case that only makes sense with the real packages, "standin-red" for one that the stand-ins
    cannot fulfil because a part of the unmodified KDE is still in them, "ui" for one that looks at the real screens.
    breaks: for those, name and shell command that breaks the installed parts, so that the case has to fail."""
    def add(function):
        CASES[name] = Case(function, name, re.match(r"[A-Z]+\d*", name).group(), title, mistakes, languages, needs, seconds, breaks or {})
        return function
    return add


class Bench:
    """Phones for one case; all are gone afterwards."""

    def __init__(self, name, language, output, mistake=None):
        self.name, self.language, self.output, self.mistake = name, language, output, mistake
        self.phones, self.notes, self.broken = [], [], None

    def phone(self, tag="a", prepare=(), keyhold=True, session=True, set_up=True, uid=None):
        phone_class = setup.KeyholdPhone if keyhold else Phone
        p = phone_class("%s-%s" % (self.name, tag), self.language, self.output)
        p.uid = uid or p.uid
        self.phones.append(p)
        p.create(prepare, (*(setup.commands(self.mistake) if keyhold else ()), *([self.broken] if self.broken else ())), packages=keyhold)
        if keyhold and set_up:
            p.set_up()
        if session:
            p.start_session()
        return p

    def unlocked_phone(self, tag="a", prepare=(), **more):
        p = self.phone(tag, prepare, **more)
        p.unlock()
        return p

    def check_journals(self):
        """What must not happen in any case, also when it is green otherwise."""
        for p in self.phones:
            journal = p.root("journalctl -b --no-pager -o cat", check=False).stdout
            expect("attempt too soon" not in journal, "the lock screen tries a login within the waiting time of KDE")
            broken = sorted({line for line in journal.splitlines() if BROKEN_QML.search(line)})
            expect(not broken, "the screens have no errors in the journal", broken[:5])

    def note(self, text):
        self.notes.append(text)

    def close(self, failed):
        for p in self.phones:
            if failed and self.output:
                for name, command in (("journal", "journalctl -b --no-pager -o short-precise"),):
                    try:
                        text = p.root(command, check=False).stdout
                        with open(os.path.join(self.output, "%s-%s.txt" % (p.name, name)), "w") as f:
                            f.write(text)
                        p.screenshot("at-the-end")
                    except Exception:  # only extra information
                        pass
            p.remove()


def expect(condition, message, value=None):
    if not condition:
        raise Failure(message + ("" if value is None else ": %s" % json.dumps(value, default=str)[:600]))


def ok(job, message, seconds=10):
    """The result of a program, which has to be good and in time."""
    r = job.result(seconds)
    expect(r is not None, "%s: no answer within %g s" % (message, seconds))
    expect(r["result"] == "ok", message, r)
    return r


def error(job, name, message, seconds=10):
    r = job.result(seconds)
    expect(r is not None, "%s: no answer within %g s" % (message, seconds))
    expect(r["result"] == "error" and r["error"] in ((name,) if isinstance(name, str) else name), message + ", expected %s" % (name,), r)
    return r


__all__ = ["case", "expect", "ok", "error", "wait_until", "Failure", "CASES", "Bench"]
