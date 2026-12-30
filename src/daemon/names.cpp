// SPDX-License-Identifier: GPL-3.0-or-later
#include "names.h"

using namespace Qt::StringLiterals;

namespace keyhold
{
QString errorName(Refusal refusal)
{
    switch (refusal) {
    case Refusal::Denied:
        return ErrorPrefix + u"Denied"_s;
    case Refusal::Cancelled:
        return ErrorPrefix + u"Cancelled"_s;
    case Refusal::Busy:
        return ErrorPrefix + u"Busy"_s;
    case Refusal::Unavailable:
        return ErrorPrefix + u"Unavailable"_s;
    case Refusal::InvalidArgument:
        return ErrorPrefix + u"InvalidArgument"_s;
    }
    return {};
}

QString errorName(Result result)
{
    switch (result) {
    case Result::Ok:
        return {};
    case Result::Exists:
        return ErrorPrefix + u"Exists"_s;
    case Result::NotFound:
        return ErrorPrefix + u"NotFound"_s;
    case Result::KeyLost:
        return ErrorPrefix + u"KeyLost"_s;
    case Result::Waiting:
    case Result::Unavailable:
        return ErrorPrefix + u"Unavailable"_s;
    case Result::NotSetUp:
        return ErrorPrefix + u"NotSetUp"_s;
    case Result::InvalidArgument:
        return ErrorPrefix + u"InvalidArgument"_s;
    case Result::WrongPin:
        return ErrorPrefix + u"WrongPin"_s;
    case Result::LockedOut:
        return ErrorPrefix + u"LockedOut"_s;
    case Result::BadCode:
        return ErrorPrefix + u"BadCode"_s;
    case Result::WrongCode:
        return ErrorPrefix + u"WrongCode"_s;
    case Result::Denied:
        return ErrorPrefix + u"Denied"_s;
    case Result::Unsupported:
        return ErrorPrefix + u"Unsupported"_s;
    case Result::ChipWorks:
        return ErrorPrefix + u"ChipWorks"_s;
    case Result::TooMany:
        return ErrorPrefix + u"TooMany"_s;
    }
    return ErrorPrefix + u"Unavailable"_s;
}

static QString textOf(Result result)
{
    switch (result) {
    case Result::Exists:
        return u"There is one already"_s;
    case Result::NotFound:
        return u"There is nothing with this name"_s;
    case Result::KeyLost:
        return u"The key is there but can never be opened again; only the recovery code helps"_s;
    case Result::NotSetUp:
        return u"The account is not set up for keyhold"_s;
    case Result::InvalidArgument:
        return u"Invalid argument"_s;
    case Result::WrongPin:
        return u"Wrong PIN"_s;
    case Result::BadCode:
        return u"Not a recovery code; look for a typing error"_s;
    case Result::WrongCode:
        return u"Not the recovery code of this store"_s;
    case Result::Denied:
        return u"Not for this program"_s;
    case Result::Unsupported:
        return u"Nothing was changed: the login of this system does not ask keyhold, so the PIN would stop working. "
               "See pam_keyhold.so in /etc/pam.d/common-auth and pam-auth-update --force"_s;
    case Result::ChipWorks:
        return u"The backend of this device works, so nothing leaves it"_s;
    case Result::TooMany:
        return u"This application has too many keys"_s;
    default:
        return u"Not available right now"_s;
    }
}

QDBusMessage errorReply(const QDBusMessage &call, const Answer &answer)
{
    return call.createErrorReply(errorName(answer.result),
                                 answer.result == Result::LockedOut ? QString::number(answer.seconds) : textOf(answer.result));
}

QDBusMessage errorReply(const QDBusMessage &call, Refusal refusal, const QString &text)
{
    return call.createErrorReply(errorName(refusal), text);
}

QString hintName(FingerHint hint)
{
    switch (hint) {
    case FingerHint::None:
        return u"none"_s;
    case FingerHint::FirstPin:
        return u"first-pin"_s;
    case FingerHint::Changed:
        return u"changed"_s;
    case FingerHint::NoFinger:
        return u"no-finger"_s;
    case FingerHint::Sensor:
        return u"sensor"_s;
    }
    return {};
}
}
