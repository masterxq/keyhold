// SPDX-License-Identifier: GPL-3.0-or-later
// keyhold-connected PROGRAM [ARGUMENT...]: runs a program on the connection it has as standard input, and ends it when the
// other side goes away. The helper of polkit does not notice that while it waits for a finger, and would keep the sensor.
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>

int main(int argc, char **argv)
{
    if (argc < 2)
        return 64;
    const pid_t child = fork();
    if (child == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        execv(argv[1], argv + 1);
        perror(argv[1]);
        _exit(127);
    }
    const int process = child > 0 ? int(syscall(SYS_pidfd_open, child, 0)) : -1;
    if (process < 0) {
        perror("keyhold-connected");
        if (child > 0)
            kill(child, SIGKILL);
        return 1;
    }
    pollfd waits[] = {{process, POLLIN, 0}, {STDIN_FILENO, POLLRDHUP, 0}};
    while (poll(waits, 2, -1) < 0 && errno == EINTR) { }
    const bool left = !(waits[0].revents & POLLIN);
    if (left)
        kill(child, SIGKILL);
    int status = 0;
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) { }
    return left ? 0 : WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
