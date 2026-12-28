// SPDX-License-Identifier: GPL-3.0-or-later
// keyhold-first-unlock: waits for the first unlock of the session, and starts the units that were held back until then
// (generator.cpp). Then it ends; its flag stays, so nothing is held back a second time.
//
// The screen counts, and the wallet: so the programs start when the user gets in, whatever happens to keyholdd, and soon
// where the wallet is open already or nothing is locked.
//
// The screen of the user comes first: the programs start when the home screen answers, one after the other, each when
// the one before has done most of its start, and until the last one has, the session has more of the CPU and the disk.
#include "autostart.h"

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <linux/ioprio.h>
#include <string>
#include <sys/syscall.h>
#include <thread>
#include <utility>
#include <vector>

#include <systemd/sd-bus.h>
#include <systemd/sd-event.h>

using namespace keyhold::autostart;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

namespace
{
constexpr const char *Manager = "org.freedesktop.systemd1";
constexpr const char *ManagerPath = "/org/freedesktop/systemd1";
constexpr const char *ManagerInterface = "org.freedesktop.systemd1.Manager";
constexpr const char *UnitInterface = "org.freedesktop.systemd1.Unit";
constexpr const char *ServiceInterface = "org.freedesktop.systemd1.Service";
constexpr const char *Keyhold = "io.github.masterxq.Keyhold1";
constexpr const char *KeyholdPath = "/io/github/masterxq/Keyhold1";
constexpr const char *KeyholdSettings = "io.github.masterxq.Keyhold1.Settings";
constexpr const char *Screen = "org.freedesktop.ScreenSaver";

// the wallet is open, the screen should be soon
constexpr uint64_t ScreenOpensUs = 3000000;
// Until the lock screen of a new session is there, it says that nothing is locked
constexpr uint64_t ScreenLocksUs = 10000000;
// the home screen answers this fast, so many times in a row, when it has nothing else to do
constexpr auto Quick = 50ms;
constexpr int QuickAnswers = 3;
constexpr auto AskAgain = 150ms;
constexpr auto HomeScreenLimit = 3s;
// a program has started when it uses less than a fifth of a core
constexpr auto Look = 250ms;
constexpr auto StartLimit = 3s;
constexpr const char *Session = "session.slice"; // compositor, shell, sound
constexpr uint64_t SessionWeight = 1000;
constexpr uint64_t NoWeight = UINT64_MAX;

struct State {
    sd_event *loop = nullptr;
    sd_bus *session = nullptr;
    sd_bus *system = nullptr;
    sd_event_source *limit = nullptr;
    bool walletOpen = false;
};

std::string flagPath()
{
    const char *directory = getenv("XDG_RUNTIME_DIR");
    return (directory ? directory : "/run/user/" + std::to_string(getuid())) + "/" + Flag;
}

// ---- waiting

int limitReached(sd_event_source *, uint64_t, void *data)
{
    return sd_event_exit(static_cast<State *>(data)->loop, 0);
}

void endWithin(State *state, uint64_t us)
{
    state->limit = sd_event_source_disable_unref(state->limit);
    sd_event_add_time_relative(state->loop, &state->limit, CLOCK_MONOTONIC, us, 0, limitReached, state);
}

bool saysLocked(sd_bus_message *message)
{
    int active = 0;
    return !sd_bus_message_is_method_error(message, nullptr) && sd_bus_message_read(message, "b", &active) >= 0 && active;
}

int screenAnswers(sd_bus_message *message, void *data, sd_bus_error *)
{
    if (!saysLocked(message))
        endWithin(static_cast<State *>(data), ScreenLocksUs);
    return 0;
}

int screenChanges(sd_bus_message *message, void *data, sd_bus_error *)
{
    auto *state = static_cast<State *>(data);
    if (!saysLocked(message))
        return sd_event_exit(state->loop, 0);
    if (!state->walletOpen)
        state->limit = sd_event_source_disable_unref(state->limit);
    return 0;
}

int walletAnswers(sd_bus_message *message, void *data, sd_bus_error *)
{
    auto *state = static_cast<State *>(data);
    if (sd_bus_message_is_method_error(message, nullptr) || sd_bus_message_enter_container(message, 'a', "{sv}") < 0)
        return 0; // then the screen alone tells
    while (sd_bus_message_enter_container(message, 'e', "sv") > 0) {
        const char *key = nullptr;
        int open = 0;
        if (sd_bus_message_read(message, "s", &key) < 0)
            break;
        if (strcmp(key, "unlocked") != 0)
            sd_bus_message_skip(message, "v");
        else if (sd_bus_message_read(message, "v", "b", &open) >= 0 && open && !std::exchange(state->walletOpen, true))
            endWithin(state, ScreenOpensUs);
        sd_bus_message_exit_container(message);
    }
    return 0;
}

int askWallet(sd_bus_message *, void *data, sd_bus_error *)
{
    auto *state = static_cast<State *>(data);
    sd_bus_call_method_async(state->system, nullptr, Keyhold, KeyholdPath, KeyholdSettings, "GetStatus", walletAnswers, state, nullptr);
    return 0;
}

void waitForUnlock()
{
    State state;
    if (sd_event_default(&state.loop) < 0 || sd_bus_open_user(&state.session) < 0
        || sd_bus_attach_event(state.session, state.loop, 0) < 0)
        return;
    if (sd_bus_open_system(&state.system) >= 0 && sd_bus_attach_event(state.system, state.loop, 0) >= 0) {
        // the name, not its owner now: it may start again meanwhile
        sd_bus_match_signal(state.system, nullptr, Keyhold, KeyholdPath, KeyholdSettings, "StatusChanged", askWallet, &state);
        askWallet(nullptr, &state, nullptr);
    }
    sd_bus_match_signal(state.session, nullptr, Screen, nullptr, Screen, "ActiveChanged", screenChanges, &state);
    if (sd_bus_call_method_async(state.session, nullptr, Screen, "/ScreenSaver", Screen, "GetActive", screenAnswers, &state, nullptr) >= 0)
        sd_event_loop(state.loop);
    sd_bus_flush_close_unref(state.system);
    sd_bus_flush_close_unref(state.session);
}

void waitForHomeScreen(sd_bus *bus)
{
    const auto begin = Clock::now();
    for (int quick = 0; quick < QuickAnswers && Clock::now() - begin < HomeScreenLimit;) {
        const auto asked = Clock::now();
        sd_bus_message *call = nullptr;
        // a question that the thread answers which draws
        if (sd_bus_message_new_method_call(bus, &call, "org.kde.plasmashell", "/PlasmaShell", "org.kde.PlasmaShell", "color") < 0)
            return;
        sd_bus_message_set_auto_start(call, 0);
        const int answer = sd_bus_call(bus, call, 500000, nullptr, nullptr);
        sd_bus_message_unref(call);
        if (answer < 0 && answer != -ETIMEDOUT)
            return; // another desktop
        quick = answer >= 0 && Clock::now() - asked < Quick ? quick + 1 : 0;
        std::this_thread::sleep_for(AskAgain);
    }
}

// ---- starting

struct Listed {
    std::string name;
    std::string path;
};

std::vector<Listed> units(sd_bus *bus, const char *state)
{
    std::vector<Listed> result;
    sd_bus_message *reply = nullptr;
    sd_bus_error error = SD_BUS_ERROR_NULL;
    if (sd_bus_call_method(bus, Manager, ManagerPath, ManagerInterface, "ListUnitsFiltered", &error, &reply, "as", 1, state) < 0
        || sd_bus_message_enter_container(reply, 'a', "(ssssssouso)") < 0)
        fprintf(stderr, "The list of units: %s\n", error.message ? error.message : "not understood");
    const char *name = nullptr;
    const char *path = nullptr;
    while (reply
           && sd_bus_message_read(reply, "(ssssssouso)", &name, nullptr, nullptr, nullptr, nullptr, nullptr, &path, nullptr, nullptr, nullptr) > 0)
        result.push_back({name, path});
    sd_bus_message_unref(reply);
    sd_bus_error_free(&error);
    return result;
}

/// It was to start, and our condition kept it from that.
bool isHeldBack(sd_bus *bus, const Listed &unit)
{
    int passed = 1;
    uint64_t when = 0;
    if (!unit.name.ends_with(".service")
        || sd_bus_get_property_trivial(bus, Manager, unit.path.c_str(), UnitInterface, "ConditionResult", nullptr, 'b', &passed) < 0 || passed
        || sd_bus_get_property_trivial(bus, Manager, unit.path.c_str(), UnitInterface, "ConditionTimestampMonotonic", nullptr, 't', &when) < 0
        || !when)
        return false;
    sd_bus_message *reply = nullptr;
    bool ours = false;
    if (sd_bus_get_property(bus, Manager, unit.path.c_str(), UnitInterface, "Conditions", nullptr, &reply, "a(sbbsi)") >= 0
        && sd_bus_message_enter_container(reply, 'a', "(sbbsi)") >= 0) {
        const char *type = nullptr;
        const char *parameter = nullptr;
        while (sd_bus_message_read(reply, "(sbbsi)", &type, nullptr, nullptr, &parameter, nullptr) > 0)
            ours = ours || (!strcmp(type, "ConditionPathExists") && flagPath() == parameter);
    }
    sd_bus_message_unref(reply);
    return ours;
}

/// Somebody opened the program already: as app-<id>@<random>.service or app-<id>-<random>.scope, or over D-Bus.
bool isOpen(sd_bus *bus, const std::string &unit)
{
    constexpr std::string_view Begin = "app-";
    constexpr std::string_view End = "@autostart.service";
    if (!unit.starts_with(Begin) || !unit.ends_with(End))
        return false;
    const std::string stem = unit.substr(0, unit.size() - End.size());
    for (const char *state : {"active", "activating"}) {
        for (const Listed &other : units(bus, state)) {
            if (other.name.starts_with(stem + "@") || (other.name.starts_with(stem + "-") && other.name.ends_with(".scope")))
                return true;
        }
    }
    int owned = 0;
    sd_bus_message *reply = nullptr;
    if (sd_bus_call_method(bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner", nullptr, &reply, "s",
                           stem.substr(Begin.size()).c_str()) >= 0)
        sd_bus_message_read(reply, "b", &owned);
    sd_bus_message_unref(reply);
    return owned;
}

void setWeight(sd_bus *bus, const char *unit, uint64_t weight)
{
    sd_bus_call_method(bus, Manager, ManagerPath, ManagerInterface, "SetUnitProperties", nullptr, nullptr, "sba(sv)", unit, 1, 1, "CPUWeight",
                       "t", weight);
}

uint64_t weight(sd_bus *bus, const char *unit)
{
    sd_bus_message *reply = nullptr;
    const char *path = nullptr;
    uint64_t value = NoWeight;
    if (sd_bus_call_method(bus, Manager, ManagerPath, ManagerInterface, "LoadUnit", nullptr, &reply, "s", unit) >= 0
        && sd_bus_message_read(reply, "o", &path) >= 0)
        sd_bus_get_property_trivial(bus, Manager, path, "org.freedesktop.systemd1.Slice", "CPUWeight", nullptr, 't', &value);
    sd_bus_message_unref(reply);
    return value;
}

std::string cgroupOf(sd_bus *bus, const std::string &unitPath)
{
    char *group = nullptr;
    sd_bus_get_property_string(bus, Manager, unitPath.c_str(), ServiceInterface, "ControlGroup", nullptr, &group);
    const std::string path = group && *group ? std::string("/sys/fs/cgroup") + group : std::string();
    free(group);
    return path;
}

/// Threads that come later have it from the one that makes them. Returns what the first one had.
int setDiskPriority(const std::string &cgroup, int priority)
{
    int before = -1;
    std::ifstream threads(cgroup + "/cgroup.threads");
    for (pid_t thread = 0; threads >> thread;) {
        if (before < 0)
            before = int(syscall(SYS_ioprio_get, IOPRIO_WHO_PROCESS, thread));
        syscall(SYS_ioprio_set, IOPRIO_WHO_PROCESS, thread, priority);
    }
    return before;
}

std::chrono::microseconds cpuTime(const std::string &cgroup)
{
    std::ifstream stat(cgroup + "/cpu.stat");
    std::string key;
    long long value = 0;
    while (stat >> key >> value) {
        if (key == "usage_usec")
            return std::chrono::microseconds(value);
    }
    return 0us;
}

void waitForStart(const std::string &cgroup)
{
    const auto begin = Clock::now();
    auto used = cpuTime(cgroup);
    do {
        std::this_thread::sleep_for(Look);
        const auto now = cpuTime(cgroup);
        if (now - used < Look / 5)
            return;
        used = now;
    } while (Clock::now() - begin < StartLimit);
}

void startHeldBack(sd_bus *bus)
{
    struct Started {
        std::string cgroup;
        int priority;
    };
    std::vector<Started> started;
    uint64_t before = weight(bus, Session);
    if (before == SessionWeight)
        before = NoWeight; // a start of this program that did not get to its end
    for (const Listed &unit : units(bus, "inactive")) {
        if (!isHeldBack(bus, unit))
            continue;
        if (isOpen(bus, unit.name)) {
            printf("%s: already open\n", unit.name.c_str());
            continue;
        }
        if (started.empty())
            setWeight(bus, Session, SessionWeight);
        sd_bus_error error = SD_BUS_ERROR_NULL;
        if (sd_bus_call_method(bus, Manager, ManagerPath, ManagerInterface, "StartUnit", &error, nullptr, "ss", unit.name.c_str(), "fail") < 0)
            fprintf(stderr, "%s: %s\n", unit.name.c_str(), error.message);
        sd_bus_error_free(&error);
        std::string cgroup;
        for (int i = 0; i < 20 && cgroup.empty(); ++i) {
            std::this_thread::sleep_for(5ms);
            cgroup = cgroupOf(bus, unit.path);
        }
        if (cgroup.empty())
            continue; // over already
        started.push_back({cgroup, setDiskPriority(cgroup, IOPRIO_PRIO_VALUE(IOPRIO_CLASS_IDLE, 0))});
        waitForStart(cgroup);
    }
    for (const Started &unit : started)
        setDiskPriority(unit.cgroup, unit.priority < 0 ? 0 : unit.priority);
    setWeight(bus, Session, before);
}
}

int main()
{
    const std::string flag = flagPath();
    const bool waited = access(flag.c_str(), F_OK) != 0 && isSetUp();
    if (waited)
        waitForUnlock();
    // before the list: a unit that starts right now either sees the flag or is in the list
    const int fd = open(flag.c_str(), O_CREAT | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        fprintf(stderr, "%s: %s\n", flag.c_str(), strerror(errno));
        return 1;
    }
    close(fd);
    sd_bus *bus = nullptr;
    if (const int error = sd_bus_open_user(&bus); error < 0) {
        fprintf(stderr, "The bus of the session: %s\n", strerror(-error));
        return 1;
    }
    if (waited)
        waitForHomeScreen(bus);
    startHeldBack(bus);
    sd_bus_flush_close_unref(bus);
    return 0;
}
