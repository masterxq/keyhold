// SPDX-License-Identifier: GPL-3.0-or-later
#include "identity.h"

#include <fnmatch.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <climits>
#include <cstdlib>
#include <filesystem>
#include <fstream>

namespace fs = std::filesystem;

namespace keyhold::identity
{
namespace
{
constexpr char Deleted[] = " (deleted)";

const std::vector<std::string> EntryDirectories = {"/usr/share/applications", "/usr/local/share/applications"};
const std::vector<std::string> ProgramDirectories = {"/usr/local/bin", "/usr/bin", "/bin", "/usr/games", "/usr/sbin", "/sbin"};

// Programs that run whatever they are told to. With one of them every script would be the same application.
const std::vector<std::string> Interpreters = {
    "python*", "pypy*",  "perl*", "ruby*",   "lua*", "luajit*", "node",  "nodejs",  "deno",   "bun",     "java",     "sh",
    "bash",    "dash",   "zsh",   "fish",    "ksh*", "mksh*",   "tcsh",  "csh",     "busybox", "php*",    "gjs*",     "cjs*",
    "qml", "qml6", "qmlscene*", "guile*", "tclsh*", "wish*",  "mono*", "dotnet", "electron*", "wine*", "env",  "R",       "Rscript",  "flatpak",
    "bwrap",   "gdb*",   "lldb*", "xterm",   "ld*.so*", "ld-*", "awk", "gawk", "mawk", "expect*", "octave*", "julia*"};

bool rootOnly(const struct stat &info)
{
    return info.st_uid == 0 && !(info.st_mode & S_IWOTH) && (!(info.st_mode & S_IWGRP) || info.st_gid == 0);
}

// the file and every directory above it, links not followed
bool rootOnlyPath(const std::string &path)
{
    struct stat info;
    if (path.empty() || path[0] != '/')
        return false;
    for (std::string part = path; !part.empty(); part.erase(part.rfind('/'))) {
        if (lstat(part.c_str(), &info) != 0 || S_ISLNK(info.st_mode) || !rootOnly(info))
            return false;
    }
    return stat("/", &info) == 0 && rootOnly(info);
}

std::string canonical(const std::string &path)
{
    char *resolved = realpath(path.c_str(), nullptr);
    if (!resolved)
        return {};
    const std::string result = resolved;
    free(resolved);
    return result;
}

bool sameMounts(pid_t pid)
{
    struct stat theirs;
    struct stat system;
    return stat(("/proc/" + std::to_string(pid) + "/ns/mnt").c_str(), &theirs) == 0 && stat("/proc/1/ns/mnt", &system) == 0
        && theirs.st_dev == system.st_dev && theirs.st_ino == system.st_ino;
}

bool alive(int pidfd)
{
    pollfd wait{pidfd, POLLIN, 0};
    return pidfd >= 0 && poll(&wait, 1, 0) == 0;
}

// The program an Exec line starts: quotes and "env A=B" are looked through, the rest does not matter.
std::string programOf(const std::string &exec)
{
    std::vector<std::string> words;
    std::string word;
    bool quoted = false;
    bool any = false;
    for (size_t i = 0; i <= exec.size(); ++i) {
        const char c = i < exec.size() ? exec[i] : ' ';
        if (quoted && c == '\\' && i + 1 < exec.size()) {
            word += exec[++i];
        } else if (c == '"' && i < exec.size()) {
            quoted = !quoted;
            any = true;
        } else if (c == ' ' && (!quoted || i == exec.size())) {
            if (any || !word.empty())
                words.push_back(word);
            word.clear();
            any = false;
        } else {
            word += c;
        }
    }
    size_t at = 0;
    if (!words.empty() && fs::path(words[0]).filename() == "env") {
        for (at = 1; at < words.size() && words[at].find('=') != std::string::npos;)
            ++at;
    }
    if (at >= words.size())
        return {};
    if (words[at][0] == '/')
        return canonical(words[at]);
    if (words[at].find('/') != std::string::npos)
        return {};
    for (const std::string &directory : ProgramDirectories) {
        const std::string path = directory + '/' + words[at];
        if (access(path.c_str(), X_OK) == 0)
            return canonical(path);
    }
    return {};
}

struct Entry {
    Application application;
    std::string program;
    bool hidden = false;
};

bool readEntry(const std::string &path, Entry &entry)
{
    std::ifstream in(path);
    std::string line;
    bool inside = false;
    bool isApplication = false;
    std::string exec;
    std::string executable;
    while (std::getline(in, line)) {
        if (!line.empty() && line[0] == '[') {
            if (inside)
                break;
            inside = line.rfind("[Desktop Entry]", 0) == 0;
            continue;
        }
        const size_t equals = line.find('=');
        if (!inside || equals == std::string::npos)
            continue;
        std::string key = line.substr(0, equals);
        key.erase(key.find_last_not_of(" \t") + 1);
        std::string value = line.substr(std::min(line.find_first_not_of(" \t", equals + 1), line.size()));
        value.erase(value.find_last_not_of(" \t\r") + 1);
        if (key == "Type")
            isApplication = value == "Application";
        else if (key == "Name")
            entry.application.name = value;
        else if (key == "Icon")
            entry.application.icon = value;
        else if (key == "Exec")
            exec = value;
        else if (key == "X-Keyhold-Executable")
            executable = value;
        else if (key == "Hidden" && value == "true")
            return false;
        else if (key == "NoDisplay")
            entry.hidden = value == "true";
    }
    entry.program = executable.empty() ? programOf(exec) : canonical(executable);
    return isApplication && !entry.program.empty() && !entry.application.name.empty();
}
}

std::string executableOf(pid_t pid, int pidfd)
{
    const std::string link = "/proc/" + std::to_string(pid) + "/exe";
    char buffer[PATH_MAX];
    struct stat running;
    const ssize_t size = readlink(link.c_str(), buffer, sizeof buffer);
    if (size <= 0 || size_t(size) >= sizeof buffer || stat(link.c_str(), &running) != 0)
        return {};
    std::string path(buffer, size_t(size));
    if (running.st_nlink == 0 && path.ends_with(Deleted)) {
        // Replaced by an update. The path of a file that is gone proves something only among the mounts of the system;
        // elsewhere another program of root may have been mounted there before it was replaced.
        path.resize(path.size() - (sizeof Deleted - 1));
        if (!rootOnly(running) || !sameMounts(pid))
            return {};
    } else {
        struct stat system;
        if (stat(path.c_str(), &system) != 0 || system.st_dev != running.st_dev || system.st_ino != running.st_ino)
            return {};
    }
    if (!rootOnlyPath(path) || !alive(pidfd))
        return {};
    return path;
}

std::vector<Application> applicationsOf(const std::string &executable)
{
    if (executable.empty())
        return {};
    const std::string program = fs::path(executable).filename();
    for (const std::string &pattern : Interpreters) {
        if (fnmatch(pattern.c_str(), program.c_str(), 0) == 0)
            return {};
    }
    std::vector<Entry> found;
    for (const std::string &directory : EntryDirectories) {
        std::error_code error;
        for (fs::recursive_directory_iterator it(directory, error), end; !error && it != end; it.increment(error)) {
            const std::string path = it->path();
            if (it->path().extension() != ".desktop" || !rootOnlyPath(path))
                continue;
            Entry entry;
            if (!readEntry(path, entry) || entry.program != executable)
                continue;
            std::string id = path.substr(directory.size() + 1);
            id.resize(id.size() - std::string(".desktop").size());
            std::replace(id.begin(), id.end(), '/', '-');
            entry.application.id = id;
            found.push_back(std::move(entry));
        }
    }
    std::sort(found.begin(), found.end(), [](const Entry &a, const Entry &b) {
        return a.hidden != b.hidden ? !a.hidden : a.application.id < b.application.id;
    });
    std::vector<Application> result;
    for (Entry &entry : found)
        result.push_back(std::move(entry.application));
    return result;
}

bool matches(const std::string &executable, const std::vector<std::string> &patterns)
{
    return !executable.empty() && std::any_of(patterns.begin(), patterns.end(), [&](const std::string &pattern) {
        return fnmatch(pattern.c_str(), executable.c_str(), FNM_PATHNAME) == 0;
    });
}
}
