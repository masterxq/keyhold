// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <QLocalSocket>
#include <QObject>

/**
 * One check of the user by the helper of polkit, which runs as root behind a socket: it goes through PAM and tells polkit
 * itself when it succeeds. Destroying this ends the check.
 */
class PolkitHelper : public QObject
{
    Q_OBJECT
public:
    PolkitHelper(const QString &socket, const QString &cookie, QObject *parent);

    /// For the first question of PAM, now or when it comes. Without one the first question ends the check
    void setAnswer(const QString &answer);

Q_SIGNALS:
    void info(const QString &text);
    void problem(const QString &text);
    /// Once. asked: PAM got the answer, so the answer was wrong when it did not succeed
    void finished(bool success, bool asked);

private:
    void read();
    void end(bool success);

    QLocalSocket m_socket;
    QString m_answer;
    bool m_asked = false;
    bool m_over = false;
};
