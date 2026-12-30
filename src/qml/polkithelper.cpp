// SPDX-License-Identifier: GPL-3.0-or-later
#include "polkithelper.h"

#include <pwd.h>
#include <unistd.h>

using namespace Qt::StringLiterals;

namespace
{
// the reverse of g_strescape
QString unescape(const QByteArray &text)
{
    QByteArray result;
    for (qsizetype i = 0; i < text.size(); ++i) {
        if (text[i] != '\\' || i + 1 == text.size()) {
            result += text[i];
            continue;
        }
        const char next = text[++i];
        if (next >= '0' && next <= '7') {
            int code = next - '0';
            for (int digits = 1; digits < 3 && i + 1 < text.size() && text[i + 1] >= '0' && text[i + 1] <= '7'; ++digits)
                code = code * 8 + (text[++i] - '0');
            result += char(code);
        } else {
            result += next == 'n' ? '\n' : next == 't' ? '\t' : next == 'r' || next == 'b' || next == 'f' || next == 'v' ? ' ' : next;
        }
    }
    return QString::fromUtf8(result).trimmed();
}
}

PolkitHelper::PolkitHelper(const QString &socket, const QString &cookie, QObject *parent)
    : QObject(parent)
{
    connect(&m_socket, &QLocalSocket::connected, this, [this, cookie] {
        const passwd *user = getpwuid(getuid());
        m_socket.write(QByteArray(user ? user->pw_name : "") + '\n' + cookie.toUtf8() + '\n');
    });
    connect(&m_socket, &QLocalSocket::readyRead, this, &PolkitHelper::read);
    connect(&m_socket, &QLocalSocket::disconnected, this, [this] {
        read();
        end(false);
    });
    connect(&m_socket, &QLocalSocket::errorOccurred, this, [this](QLocalSocket::LocalSocketError error) {
        if (error != QLocalSocket::PeerClosedError)
            end(false);
    }, Qt::QueuedConnection); // it may come from within connectToServer
    m_socket.connectToServer(socket);
}

void PolkitHelper::setAnswer(const QString &answer)
{
    m_answer = answer;
}

void PolkitHelper::read()
{
    while (!m_over && m_socket.canReadLine()) {
        const QByteArray line = m_socket.readLine().chopped(1);
        const qsizetype space = line.indexOf(' ');
        const QByteArray kind = space < 0 ? line : line.first(space);
        const QString text = space < 0 ? QString() : unescape(line.sliced(space + 1));
        if (kind == "SUCCESS" || kind == "FAILURE") {
            end(kind == "SUCCESS");
        } else if (kind == "PAM_TEXT_INFO") {
            Q_EMIT info(text);
        } else if (kind == "PAM_ERROR_MSG") {
            Q_EMIT problem(text);
        } else if (kind.startsWith("PAM_PROMPT_ECHO")) {
            if (m_answer.isEmpty()) {
                end(false);
                return;
            }
            QByteArray data = m_answer.toUtf8() + '\n';
            m_answer.fill(u'\0');
            m_answer.clear();
            m_asked = true;
            m_socket.write(data);
            m_socket.flush();
            data.fill('\0');
        }
    }
}

void PolkitHelper::end(bool success)
{
    if (std::exchange(m_over, true))
        return;
    m_socket.abort();
    Q_EMIT finished(success, m_asked);
}
