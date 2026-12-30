// SPDX-License-Identifier: MIT
// A client for the Vault API of keyhold, to copy into an application. Needs only Qt D-Bus. See docs/applications.md.
#pragma once

#include <QByteArray>
#include <QObject>
#include <QStringList>

#include <functional>

class Vault : public QObject
{
    Q_OBJECT

public:
    enum Error {
        None,
        NotInstalled, ///< there is no keyhold on this system
        NotSetUp, ///< the user has no PIN or no recovery code yet
        NotFound, ///< there never was a key of this name
        KeyLost, ///< there was one and it is gone; only the recovery code of the user may bring it back
        Unavailable, ///< try again later
        Cancelled, ///< by the user, by locking the phone, or by cancel()
        Denied, ///< not an installed application, or its window is not in front
        Busy, ///< another prompt is open
        Exists, ///< there is a key of this name, and nothing takes its place
        NotSupported, ///< this version of keyhold does not know the call
        Failed, ///< everything else, a mistake in the application
    };
    Q_ENUM(Error)

    /// key: 32 bytes, empty after an error. Wipe it when it is not needed any more.
    using Answer = std::function<void(Error error, QByteArray key)>;

    explicit Vault(QObject *parent = nullptr);

    /// reason: one line for the user, why the application asks now.
    /// replaceLost: only after the user agreed to give up what the lost key protected.
    void createKey(const QString &name, const QString &reason, bool replaceLost, const Answer &answer);
    /// Hands over a key the application made itself: 32 random bytes. Asks nothing and returns nothing. None: it is on the disk
    /// for good. After any other answer but Exists look at ListKeys; NotSupported: a version without it, use createKey().
    void storeKey(const QString &name, const QByteArray &key, const Answer &answer);
    void getKey(const QString &name, const QString &reason, const Answer &answer);
    void deleteKey(const QString &name, const Answer &answer);
    /// The names of the keys of this application; asks nothing.
    void listKeys(const std::function<void(Error error, QStringList names)> &answer);
    /// Takes the open request back
    void cancel();

Q_SIGNALS:
    /// The screen was locked: drop the key and everything decrypted
    void locked();

private:
    void call(const QString &method, QVariantList arguments, QVariantMap options, const Answer &answer);

    int m_request = 0;
};
