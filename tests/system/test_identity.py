# SPDX-License-Identifier: GPL-3.0-or-later
import os
import shutil
import subprocess
import sys

from harness import AGENTS, APPS, HERE, WALLET, check, equal, error, install, main, write_entry


def asks(client):
    """Whether the application gets as far as its (missing) key."""
    return error(client.wait(client.begin_key("GetKey")))


def installed_application(system):
    system.unlock()
    equal(asks(system.client()), "NotFound")


def program_without_an_identity(system):
    system.unlock()
    home = "/home/user"
    install("testapp", None, home)
    os.chown(f"{home}/testapp", 1000, 1000)
    write_entry("org.test.home", f"{home}/testapp")
    # the user may write what he likes about himself
    write_entry("org.test.noentry", "/usr/bin/noentry", directory=f"{home}/.local/share/applications")
    os.makedirs("/opt/open", exist_ok=True)
    install("testapp", "org.test.open", "/opt/open")
    os.chmod("/opt/open", 0o777)
    install("root-of-user", "org.test.rootofuser")
    os.chown("/usr/bin/root-of-user", 1000, 1000)
    for program in (f"{home}/testapp", "/usr/bin/noentry", "/opt/open/testapp", "/usr/bin/root-of-user",
                    os.path.realpath(sys.executable)):
        equal(asks(system.client(program)), "Denied", program)


def interpreter_with_an_entry(system):
    system.unlock()
    write_entry("org.test.python", os.path.realpath(sys.executable))
    equal(asks(system.client(os.path.realpath(sys.executable))), "Denied")


def entry_of_the_user_does_not_count(system):
    system.unlock()
    path = "/usr/share/applications/org.test.foreign.desktop"
    write_entry("org.test.foreign", "/usr/bin/noentry")
    os.chown(path, 1000, 1000)
    equal(asks(system.client("/usr/bin/noentry")), "Denied")
    os.chown(path, 0, 0)
    equal(asks(system.client("/usr/bin/noentry")), "NotFound")
    os.unlink(path)


def program_mounted_over_another(system):
    system.unlock()
    script = "mount --bind /usr/bin/noentry /usr/bin/testapp && exec setpriv --reuid=1000 --regid=1000 --clear-groups \"$@\""
    prefix = ["sh", "-c", script, "sh"]
    # a mount namespace of its own, as any user can have with a user namespace
    client = as_root(system, ["unshare", "-m", *prefix], "/usr/bin/testapp")
    equal(asks(client), "Denied")
    client = as_root(system, ["unshare", "-m", "setpriv", "--reuid=1000", "--regid=1000", "--clear-groups"], "/usr/bin/testapp")
    equal(asks(client), "NotFound", "a sandbox that shows the same file")


def as_root(system, prefix, program):
    import harness

    class Prefixed(harness.Process):
        def __init__(self):
            original = subprocess.Popen

            def popen(command, **options):
                for key in ("user", "group", "extra_groups"):
                    options.pop(key, None)
                return original(command, **options)
            subprocess.Popen = popen
            try:
                super().__init__(program, 1000, prefix)
            finally:
                subprocess.Popen = original
    client = Prefixed()
    system.clients.append(client)
    return client


def update_while_it_runs(system):
    system.unlock()
    install("updated", "org.test.updated")
    client = system.client("/usr/bin/updated")
    sandboxed = as_root(system, ["unshare", "-m", "setpriv", "--reuid=1000", "--regid=1000", "--clear-groups"],
                        "/usr/bin/updated")
    install("updated", "org.test.updated")
    check(os.readlink(f"/proc/{client.process.pid}/exe").endswith("(deleted)"))
    equal(asks(client), "NotFound")
    equal(asks(sandboxed), "Denied")
    os.unlink("/usr/bin/updated")
    equal(asks(client), "Denied", "after its removal")


def wrapper_and_moved_program(system):
    system.unlock()
    agent = system.agent()
    os.makedirs("/usr/lib/wrapped", exist_ok=True)
    install("real", None, "/usr/lib/wrapped")
    write_entry("org.test.wrapped", "/usr/bin/some-script", "X-Keyhold-Executable=/usr/lib/wrapped/real\n")
    client = system.client("/usr/lib/wrapped/real")
    number = client.begin_key("CreateKey")
    equal(agent.approve()["app-id"], "org.test.wrapped")
    key = client.key(number)
    client.close()
    shutil.move("/usr/lib/wrapped/real", "/usr/bin/moved")
    write_entry("org.test.wrapped", "env A=B /usr/bin/moved")
    client = system.client("/usr/bin/moved")
    number = client.begin_key("GetKey")
    agent.approve()
    equal(client.key(number), key)


def two_entries_for_one_program(system):
    system.unlock()
    agent = system.agent()
    install("twice", "org.test.twice")
    client = system.client("/usr/bin/twice")
    number = client.begin_key("CreateKey")
    agent.approve()
    key = client.key(number)
    write_entry("org.test.a", "/usr/bin/twice")
    number = client.begin_key("GetKey")
    equal(agent.approve()["app-id"], "org.test.twice")
    equal(client.key(number), key)


def applications_do_not_see_each_other(system):
    system.unlock()
    system.set_up("2222", 1001)
    agent = system.agent()
    app = system.client()
    number = app.begin_key("CreateKey")
    agent.approve()
    app.key(number)
    other = system.client("/usr/bin/otherapp")
    equal(asks(other), "NotFound")
    equal(other.call(APPS, "ListKeys")["result"], [[]])
    keys = app.call(APPS, "ListKeys")["result"][0]
    equal([(name, info["type"], info["recoverable"], info["lost"]) for name, info in keys], [("vault", "secret", True, False)])
    # another user with the same application
    equal(system.login("2222", 1001, user="other")[0], 0)
    equal(asks(system.client(uid=1001)), "NotFound")


def special_roles_need_special_programs(system):
    system.unlock()
    app = system.client()
    equal(error(app.call(WALLET, "GetPassword")), "Denied")
    equal(error(app.call(AGENTS, "RegisterAgent", "(o)", "/agent")), "Denied")
    copy = install("testwallet", None, "/home/user")
    equal(error(system.client(copy).call(WALLET, "GetPassword")), "Denied")


def odd_arguments(system):
    system.unlock()
    app = system.client()
    for name in ("", "UPPER", "a/b", "a" * 65, "ä"):
        equal(error(app.wait(app.begin_key("GetKey", name))), "InvalidArgument", name)
    for reason in ("a" * 201, "two\nlines", "\u202eright to left"):
        equal(error(app.wait(app.begin_key("GetKey", "vault", reason))), "InvalidArgument", repr(reason))


main([installed_application, program_without_an_identity, interpreter_with_an_entry, entry_of_the_user_does_not_count,
      program_mounted_over_another, update_while_it_runs, wrapper_and_moved_program, two_entries_for_one_program,
      applications_do_not_see_each_other, special_roles_need_special_programs, odd_arguments], sys.argv[1:])
