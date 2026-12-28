// SPDX-License-Identifier: GPL-3.0-or-later
// keyhold-account: checks the password of an account and puts the hash of the recovery code in its place, for keyholdd
// only. It is the one part that may write /etc, and lives for one request.
//   keyhold-account                 one connection on standard input, as systemd starts it
//   keyhold-account --listen PATH   takes connections itself, for tests
#include "channel.h"
#include "crashpoint.h"
#include "files.h"

#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <security/pam_appl.h>
#include <shadow.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

using namespace keyhold;
using wire::Message;
using wire::Status;
using wire::Tag;
using wire::Type;

namespace
{
constexpr char Service[] = "keyhold"; // /etc/pam.d/keyhold

// answers every question of PAM with the one password
int answer(int count, const pam_message **messages, pam_response **responses, void *data)
{
    const auto *password = static_cast<const Secret *>(data);
    auto *out = static_cast<pam_response *>(calloc(size_t(count), sizeof(pam_response)));
    if (!out)
        return PAM_BUF_ERR;
    for (int i = 0; i < count; ++i) {
        if (messages[i]->msg_style == PAM_PROMPT_ECHO_OFF) // PAM wipes and frees it
            out[i].resp = strndup(reinterpret_cast<const char *>(password->data()), password->size());
    }
    *responses = out;
    return PAM_SUCCESS;
}

Status check(const char *user, const Secret &password)
{
    const pam_conv conversation{answer, const_cast<Secret *>(&password)};
    pam_handle_t *pam = nullptr;
    if (pam_start(Service, user, &conversation, &pam) != PAM_SUCCESS)
        return Status::Unavailable;
    const int result = pam_authenticate(pam, PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK);
    pam_end(pam, result);
    switch (result) {
    case PAM_SUCCESS:
        return Status::Ok;
    case PAM_AUTH_ERR:
    case PAM_USER_UNKNOWN:
    case PAM_MAXTRIES:
        return Status::WrongPin;
    default:
        syslog(LOG_WARNING, "PAM: %s", pam_strerror(nullptr, result));
        return Status::Unavailable;
    }
}

// Replaces the password field of the user in a file like /etc/shadow; every other byte stays. A file that does not
// exist or does not know the user is as good as done.
bool replaceHash(const char *path, const std::string &user, const std::string &hash)
{
    const Fd in(open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (!in)
        return errno == ENOENT;
    struct stat info;
    if (fstat(in.get(), &info) != 0 || !S_ISREG(info.st_mode))
        return false;
    std::string text(size_t(info.st_size), '\0');
    if (pread(in.get(), text.data(), text.size(), 0) != ssize_t(text.size()))
        return false;
    size_t line = 0;
    while (line < text.size() && text.compare(line, user.size() + 1, user + ':') != 0) {
        const size_t end = text.find('\n', line);
        line = end == std::string::npos ? text.size() : end + 1;
    }
    if (line >= text.size())
        return true;
    const size_t begin = line + user.size() + 1;
    const size_t end = text.find_first_of(":\n", begin);
    if (end == std::string::npos || text[end] != ':')
        return false;
    // an account that was locked stays locked
    const std::string wanted = text[begin] == '!' || text[begin] == '*' ? '!' + hash : hash;
    if (text.compare(begin, end - begin, wanted) == 0)
        return true;
    text.replace(begin, end - begin, wanted);

    const std::string fresh = std::string(path) + ".keyhold";
    unlink(fresh.c_str());
    Fd out(open(fresh.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    const bool good = out && fchown(out.get(), info.st_uid, info.st_gid) == 0
        && write(out.get(), text.data(), text.size()) == ssize_t(text.size()) && fchmod(out.get(), info.st_mode & 07777) == 0
        && fsync(out.get()) == 0 && rename(fresh.c_str(), path) == 0;
    if (!good) {
        syslog(LOG_ERR, "%s: %m", path);
        unlink(fresh.c_str());
        return false;
    }
    return syncDirectoryOf(path);
}

Status setLogin(const std::string &user, const std::string &hash)
{
    // a hash of crypt(), nothing that could add a field or a line, or open the account
    if (hash.size() < 20 || hash[0] != '$' || hash.find_first_of(":\n") != std::string::npos)
        return Status::Invalid;
    if (lckpwdf() != 0)
        return Status::Unavailable;
    CRASH_POINT("login-begin");
    const bool changed = replaceHash("/etc/shadow", user, hash);
    CRASH_POINT("login-changed");
    bool copies = true;
    if (changed) {
        for (const char *copy : {"/etc/shadow-", "/var/backups/shadow.bak", "/var/backups/shadow-"})
            copies = replaceHash(copy, user, hash) && copies;
    }
    ulckpwdf();
    return changed && copies ? Status::Ok : Status::Unavailable;
}

// what PAM can take: text without a zero byte
bool usable(const Secret *password)
{
    return password && !password->empty() && password->size() < PAM_MAX_RESP_SIZE
        && !memchr(password->data(), 0, password->size());
}

Message handle(const Message &request)
{
    const auto fail = [&](Status status) {
        return Message::reply(request, status);
    };
    const auto uid = request.number(Tag::User);
    const passwd *entry = uid ? getpwuid(*uid) : nullptr;
    if (!entry)
        return fail(Status::Invalid);
    const std::string user = entry->pw_name;

    if (request.is(Type::AccountState)) {
        const spwd *shadow = getspnam(user.c_str());
        if (!shadow)
            return fail(Status::Unavailable);
        // only an empty field means no password; "!" and "*" are for accounts that nobody may enter with one
        const bool has = !shadow->sp_pwdp || *shadow->sp_pwdp;
        Message reply = Message::reply(request, Status::Ok);
        reply.add(Tag::HasPassword, has ? 1u : 0u);
        return reply;
    }
    if (request.is(Type::AccountCheck)) {
        const Secret *password = request.find(Tag::Pin);
        return fail(usable(password) ? check(user.c_str(), *password) : Status::WrongPin);
    }
    if (request.is(Type::AccountHasLogin)) {
        const spwd *shadow = getspnam(user.c_str());
        if (!shadow || !shadow->sp_pwdp)
            return fail(Status::Unavailable);
        const View hash = request.get(Tag::Hash);
        const char *present = shadow->sp_pwdp + (*shadow->sp_pwdp == '!');
        return fail(std::string(hash.begin(), hash.end()) == present ? Status::Ok : Status::WrongPin);
    }
    if (request.is(Type::AccountLogin)) {
        const View hash = request.get(Tag::Hash);
        return fail(setLogin(user, std::string(hash.begin(), hash.end())));
    }
    return fail(Status::Invalid);
}

int serveOne(Fd fd)
{
    if (peerOf(fd.get()).uid != 0)
        return 1;
    Channel channel(std::move(fd));
    const auto request = channel.receive(5000);
    return request && channel.send(handle(*request)) ? 0 : 1;
}
}

int main(int argc, char **argv)
{
    if (!initSecrets())
        return 1;
    openlog("keyhold-account", LOG_PID, LOG_AUTHPRIV);
    if (argc == 1)
        return serveOne(Fd(STDIN_FILENO));
    if (argc != 3 || strcmp(argv[1], "--listen") != 0) {
        fprintf(stderr, "usage: keyhold-account [--listen PATH]\n");
        return 2;
    }
    signal(SIGCHLD, SIG_IGN);
    const Fd listener = listenAt(argv[2], 0600, nullptr);
    if (!listener)
        return 1;
    for (;;) {
        pollfd wait{listener.get(), POLLIN, 0};
        poll(&wait, 1, -1);
        Fd fd(accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC));
        if (fd && fork() == 0) {
            signal(SIGCHLD, SIG_DFL); // pam_unix waits for its helper
            _exit(serveOne(std::move(fd)));
        }
    }
}
