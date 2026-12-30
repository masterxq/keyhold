// SPDX-License-Identifier: GPL-3.0-or-later
// keyhold-program: tells polkit which program a process runs. The rules of polkit know the process only by its number,
// and polkitd is not allowed to look itself.
//   keyhold-program PID   for a rule (polkit.spawn): asks the service, prints the path or nothing
//   keyhold-program       one question on standard input, as systemd starts it with the rights to look
#include "identity.h"

#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <charconv>
#include <cstdio>
#include <cstring>
#include <string>

namespace
{
constexpr char Socket[] = "/run/keyhold/program.sock";

std::string receive(int fd)
{
    char buffer[4097];
    const ssize_t size = recv(fd, buffer, sizeof buffer, 0);
    return size > 0 && size_t(size) < sizeof buffer ? std::string(buffer, size_t(size)) : std::string();
}

int answer()
{
    const timeval limit{2, 0};
    setsockopt(STDIN_FILENO, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
    const std::string text = receive(STDIN_FILENO);
    pid_t pid = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), pid);
    if (error != std::errc() || end != text.data() + text.size() || pid <= 0)
        return 1;
    const int process = int(syscall(SYS_pidfd_open, pid, 0));
    if (process < 0)
        return 0;
    const std::string path = keyhold::identity::executableOf(pid, process);
    // nothing is said by the end of the connection
    return path.empty() || send(STDIN_FILENO, path.data(), path.size(), MSG_NOSIGNAL) == ssize_t(path.size()) ? 0 : 1;
}

int ask(const char *pid)
{
    const int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    memcpy(address.sun_path, Socket, sizeof Socket);
    const timeval limit{5, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
    if (fd < 0 || connect(fd, reinterpret_cast<const sockaddr *>(&address), sizeof address) != 0
        || send(fd, pid, strlen(pid), MSG_NOSIGNAL) != ssize_t(strlen(pid))) {
        perror("keyhold-program");
        return 1;
    }
    const std::string path = receive(fd);
    fwrite(path.data(), 1, path.size(), stdout);
    return 0;
}
}

int main(int argc, char **argv)
{
    return argc == 2 ? ask(argv[1]) : argc == 1 ? answer() : 2;
}
