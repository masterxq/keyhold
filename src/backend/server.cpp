// SPDX-License-Identifier: GPL-3.0-or-later
#include "backend.h"
#include "channel.h"

#include <poll.h>
#include <signal.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <systemd/sd-daemon.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <map>
#include <mutex>
#include <new>
#include <thread>

namespace keyhold::backend
{
using wire::Message;
using wire::Tag;
using wire::Type;

namespace
{
constexpr size_t MaxOperations = 8;
constexpr int MaxConnections = 16;

class Connection
{
public:
    Connection(Backend &backend, std::mutex &lock, Channel channel)
        : m_backend(backend)
        , m_lock(lock)
        , m_channel(std::move(channel))
    {
    }

    ~Connection()
    {
        const std::lock_guard guard(m_lock);
        m_operations.clear();
    }

    void run()
    {
        while (m_channel) {
            if (!waitForRequest())
                continue;
            const auto request = m_channel.receive(0);
            if (!request)
                return;
            if (!m_channel.send(answerSafely(*request)))
                return;
        }
    }

private:
    // passes on finger events meanwhile; false: look again
    bool waitForRequest()
    {
        pollfd fds[2] = {{m_channel.fd(), POLLIN, 0}, {-1, POLLIN, 0}};
        const auto waiting = m_operations.find(m_waiting);
        if (waiting != m_operations.end())
            fds[1].fd = waiting->second->fingerFd();
        if (poll(fds, 2, -1) < 0)
            return false;
        if (fds[1].revents) {
            FingerEvent event;
            {
                const std::lock_guard guard(m_lock);
                event = waiting->second->readFinger();
            }
            if (event != FingerEvent::None) {
                Message message(Type::FingerEvent);
                message.add(Tag::Operation, m_waiting).add(Tag::Event, uint32_t(event));
                if (!m_channel.send(message))
                    m_channel.close();
                if (event == FingerEvent::Matched || event == FingerEvent::Unavailable)
                    m_waiting = 0;
            }
            return false;
        }
        return fds[0].revents != 0;
    }

    Message answerSafely(const Message &request)
    {
        try {
            return answer(request);
        } catch (const std::bad_alloc &) {
            return Message::reply(request, Status::Unavailable);
        }
    }

    Message answer(const Message &request)
    {
        const std::lock_guard guard(m_lock);
        const auto operationId = request.number(Tag::Operation).value_or(0);
        const auto operation = m_operations.find(operationId);
        const auto invalid = [&] {
            return Message::reply(request, Status::Invalid);
        };
        const auto outcome = [&](const Outcome &result) {
            Message reply = Message::reply(request, result.status);
            if (result.status == Status::LockedOut)
                reply.add(Tag::Seconds, result.seconds);
            return reply;
        };
        switch (Type(request.type())) {
        case Type::Capabilities: {
            const Capabilities capabilities = m_backend.capabilities();
            Message reply = Message::reply(request, Status::Ok);
            reply.add(Tag::PinLevel, uint32_t(capabilities.pin)).add(Tag::FingerLevel, uint32_t(capabilities.finger));
            reply.add(Tag::FingerState, uint32_t(capabilities.fingerState));
            return reply;
        }
        case Type::EnrollPin: {
            const Secret *pin = request.find(Tag::Pin);
            const auto account = request.number(Tag::User);
            if (!pin || pin->empty() || !account)
                return invalid();
            Bytes credential;
            Message reply = outcome(m_backend.enrollPin(*account, *pin, request.get(Tag::Credential), credential));
            if (reply.status() == Status::Ok)
                reply.add(Tag::Credential, credential);
            return reply;
        }
        case Type::RetirePin:
            if (request.get(Tag::Credential).empty())
                return invalid();
            return Message::reply(request, m_backend.retirePin(request.get(Tag::Credential), request.get(Tag::CurrentCredential)));
        case Type::Seal: {
            const Secret *payload = request.find(Tag::Payload);
            const auto method = Method(request.number(Tag::Method).value_or(0));
            if (!payload || payload->empty() || (method != Method::Pin && method != Method::Finger))
                return invalid();
            Bytes blob;
            Message reply = Message::reply(request, m_backend.seal(method, request.get(Tag::Credential), *payload, blob));
            if (reply.status() == Status::Ok)
                reply.add(Tag::Blob, blob);
            return reply;
        }
        case Type::Begin: {
            if (m_operations.size() >= MaxOperations)
                return Message::reply(request, Status::Busy);
            std::unique_ptr<Operation> made;
            Message reply = Message::reply(request, m_backend.begin(request.get(Tag::Blob), made));
            if (reply.status() == Status::Ok) {
                m_operations.emplace(++m_lastId, std::move(made));
                reply.add(Tag::Operation, m_lastId);
            }
            return reply;
        }
        case Type::AuthorizePin: {
            const Secret *pin = request.find(Tag::Pin);
            if (operation == m_operations.end() || !pin)
                return invalid();
            return outcome(operation->second->authorizePin(request.get(Tag::Credential), *pin));
        }
        case Type::AwaitFinger: {
            if (operation == m_operations.end())
                return invalid();
            if (m_waiting)
                return Message::reply(request, Status::Busy);
            const Status status = operation->second->startFinger();
            if (status == Status::Ok)
                m_waiting = operationId;
            return Message::reply(request, status);
        }
        case Type::Finish: {
            if (operation == m_operations.end())
                return invalid();
            Secret secret;
            const Status status = operation->second->finish(secret);
            Message reply = Message::reply(request, status);
            if (status == Status::Ok)
                reply.add(Tag::Payload, secret);
            if (status != Status::NotApproved)
                drop(operationId);
            return reply;
        }
        case Type::CancelOperation:
            drop(operationId);
            return Message::reply(request, Status::Ok);
        default:
            return invalid();
        }
    }

    void drop(uint32_t id)
    {
        if (m_waiting == id)
            m_waiting = 0;
        m_operations.erase(id);
    }

    Backend &m_backend;
    std::mutex &m_lock;
    Channel m_channel;
    std::map<uint32_t, std::unique_ptr<Operation>> m_operations;
    uint32_t m_lastId = 0;
    uint32_t m_waiting = 0;
};
}

int serve(Backend &backend, const std::string &socketPath)
{
    sigset_t stop;
    sigemptyset(&stop);
    sigaddset(&stop, SIGTERM);
    sigaddset(&stop, SIGINT);
    pthread_sigmask(SIG_BLOCK, &stop, nullptr);
    const Fd signals(signalfd(-1, &stop, SFD_CLOEXEC));
    const Fd listener = listenAt(socketPath, 0600, "backend");
    if (!listener) {
        fprintf(stderr, "cannot listen on %s\n", socketPath.c_str());
        return 1;
    }
    sd_notify(0, "READY=1");

    std::mutex lock;
    std::atomic<int> connections = 0;
    for (;;) {
        pollfd fds[2] = {{listener.get(), POLLIN, 0}, {signals.get(), POLLIN, 0}};
        if (poll(fds, 2, -1) < 0)
            continue;
        if (fds[1].revents)
            _exit(0); // connections end with the process, nothing is written outside of a request
        Fd fd(accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK));
        if (!fd)
            continue;
        const uid_t uid = peerOf(fd.get()).uid;
        if ((uid != 0 && uid != geteuid()) || connections >= MaxConnections)
            continue;
        ++connections;
        std::thread([&backend, &lock, &connections, channel = Channel(std::move(fd))]() mutable {
            Connection(backend, lock, std::move(channel)).run();
            --connections;
        }).detach();
    }
}
}
