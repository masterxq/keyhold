// SPDX-License-Identifier: GPL-3.0-or-later
// keyhold-account: checks and changes the password of an account through PAM, for keyholdd only. It is the one part that
// may write /etc, and lives for one request.
//   keyhold-account                 one connection on standard input, as systemd starts it
//   keyhold-account --listen PATH   takes connections itself, for tests
#include "channel.h"
#include "crashpoint.h"

#include <poll.h>
#include <pwd.h>
#include <security/pam_appl.h>
#include <shadow.h>
#include <signal.h>
#include <sys/socket.h>
#include <syslog.h>
#include <unistd.h>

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

Status run(const char *user, const Secret &password, int (*call)(pam_handle_t *, int), int flags)
{
    const pam_conv conversation{answer, const_cast<Secret *>(&password)};
    pam_handle_t *pam = nullptr;
    if (pam_start(Service, user, &conversation, &pam) != PAM_SUCCESS)
        return Status::Unavailable;
    const int result = call(pam, flags | PAM_SILENT);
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
        // empty: no password; "!" and "*" in front: none that could ever be typed
        const char *hash = shadow->sp_pwdp;
        const bool has = hash && *hash && *hash != '!' && *hash != '*';
        Message reply = Message::reply(request, Status::Ok);
        reply.add(Tag::HasPassword, has ? 1u : 0u);
        return reply;
    }
    const Secret *pin = request.find(Tag::Pin);
    if (request.is(Type::AccountCheck))
        return fail(usable(pin) ? run(user.c_str(), *pin, pam_authenticate, PAM_DISALLOW_NULL_AUTHTOK) : Status::WrongPin);
    if (request.is(Type::AccountChange)) {
        const Secret *old = request.find(Tag::OldPin);
        if (!usable(pin) || !usable(old))
            return fail(Status::Invalid);
        const Status allowed = run(user.c_str(), *old, pam_authenticate, PAM_DISALLOW_NULL_AUTHTOK);
        if (allowed != Status::Ok)
            return fail(allowed);
        CRASH_POINT("account-before");
        const Status changed = run(user.c_str(), *pin, pam_chauthtok, 0);
        CRASH_POINT("account-after");
        // WrongPin is about the old one only
        return fail(changed == Status::WrongPin ? Status::Unavailable : changed);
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
