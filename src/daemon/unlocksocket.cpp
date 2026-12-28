// SPDX-License-Identifier: GPL-3.0-or-later
#include "unlocksocket.h"

#include <sys/socket.h>

namespace keyhold
{
using wire::Message;
using wire::Tag;
using wire::Type;

/// One request; ends with its answer, or when nothing comes.
class UnlockSocket::Connection : public QObject
{
public:
    Connection(UnlockSocket *socket, Fd fd, Peer peer)
        : QObject(socket)
        , m_socket(socket)
        , m_fd(std::move(fd))
        , m_peer(peer)
        , m_notifier(m_fd.get(), QSocketNotifier::Read)
    {
        ++m_socket->m_connections;
        connect(&m_notifier, &QSocketNotifier::activated, this, [this] {
            m_notifier.setEnabled(false);
            m_limit.stop();
            receive();
        });
        connect(&m_limit, &QTimer::timeout, this, &QObject::deleteLater);
        m_limit.setSingleShot(true);
        m_limit.start(5000);
    }
    ~Connection() override { --m_socket->m_connections; }

private:
    void receive()
    {
        Secret data(2048);
        const ssize_t size = recv(m_fd.get(), data.data(), data.size(), MSG_DONTWAIT | MSG_TRUNC);
        auto message = size > 0 && size_t(size) <= data.size() ? Message::parse(View(data).first(size_t(size))) : std::nullopt;
        const auto uid = message ? message->number(Tag::User) : std::nullopt;
        if (!uid || message->get(Tag::Pin).empty() || (m_peer.uid != 0 && m_peer.uid != *uid)
            || !(message->is(Type::Login) || message->is(Type::ChangePin) || message->is(Type::Prepare))) {
            deleteLater();
            return;
        }
        send(Message(Type::Working, message->id()));
        const uint16_t type = message->type();
        const uint32_t id = message->id();
        m_socket->m_handler(*uid, std::move(*message), [self = QPointer<Connection>(this), type, id](const Reply &result) {
            if (!self)
                return;
            Message reply = Message::reply(Message(Type(type), id), result.status);
            if (result.seconds)
                reply.add(Tag::Seconds, result.seconds);
            self->send(reply);
            self->deleteLater();
        });
    }

    void send(const Message &message)
    {
        const Secret data = message.encode();
        // if nobody is there any more, nobody needs it
        ::send(m_fd.get(), data.data(), data.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
    }

    UnlockSocket *m_socket;
    Fd m_fd;
    Peer m_peer;
    QSocketNotifier m_notifier;
    QTimer m_limit;
};

UnlockSocket::UnlockSocket(Fd listener, IsLockScreen isLockScreen, Handler handler, QObject *parent)
    : QObject(parent)
    , m_listener(std::move(listener))
    , m_isLockScreen(std::move(isLockScreen))
    , m_handler(std::move(handler))
{
    auto *notifier = new QSocketNotifier(m_listener.get(), QSocketNotifier::Read, this);
    connect(notifier, &QSocketNotifier::activated, this, &UnlockSocket::accept);
}

void UnlockSocket::accept()
{
    Fd fd(accept4(m_listener.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK));
    if (!fd)
        return;
    const Peer peer = peerOf(fd.get());
    if (m_connections >= MaxConnections)
        return;
    if (peer.uid == 0 || m_isLockScreen(peer)) {
        new Connection(this, std::move(fd), peer);
        return;
    }
    // others get the same answer whatever they would ask, and at once
    const Secret refusal = Message::reply(Message(Type::Login), wire::Status::Unavailable).encode();
    ::send(fd.get(), refusal.data(), refusal.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
}
}
