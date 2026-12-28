// SPDX-License-Identifier: GPL-3.0-or-later
#include "prompt.h"

#include <QCoreApplication>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QPointer>
#include <QUuid>

#include <thread>

using namespace Qt::StringLiterals;

namespace keyhold
{
using backend::FingerEvent;

struct Prompt::Finger {
    explicit Finger(const std::string &socket)
        : client(socket)
    {
    }
    backend::Client client;
    std::atomic<bool> stopped = false;
};

Prompt::Prompt(Request request, Worker &worker, QDBusConnection bus, Done done, QObject *parent)
    : QObject(parent)
    , m_request(std::move(request))
    , m_worker(worker)
    , m_bus(std::move(bus))
    , m_done(std::move(done))
    , m_id(QUuid::createUuid().toString(QUuid::WithoutBraces))
{
    m_lockout.setSingleShot(true);
    connect(&m_lockout, &QTimer::timeout, this, [this] {
        tell(u"waiting"_s);
    });
}

Prompt::~Prompt()
{
    if (m_finger) {
        m_finger->stopped = true;
        m_finger->client.interrupt();
    }
}

void Prompt::start(std::function<Agent()> agent)
{
    m_worker.run(
        this,
        [uid = m_request.uid, key = m_request.key](Vault &vault) {
            return vault.prepare(uid, key);
        },
        [this, agent = std::move(agent)](Vault::Plan plan) {
            if (!m_done)
                return;
            if (!plan.answer.ok()) {
                end({plan.answer, {}, {}, {}});
                return;
            }
            m_agent = agent();
            if (m_agent.first.isEmpty()) {
                cancel(Refusal::Unavailable, u"There is nothing that could ask the user"_s);
                return;
            }
            show(plan);
        });
}

void Prompt::show(const Vault::Plan &plan)
{
    static constexpr const char *Actions[] = {"create", "get", "delete"};
    m_code = plan.code;
    const QVariantMap details{
        {u"app-id"_s, QString::fromStdString(m_request.application.id)},
        {u"app-name"_s, QString::fromStdString(m_request.application.name)},
        {u"icon"_s, QString::fromStdString(m_request.application.icon)},
        {u"pid"_s, m_request.pid},
        {u"action"_s, QString::fromLatin1(Actions[m_request.key.action])},
        {u"key"_s, QString::fromStdString(m_request.key.name)},
        {u"reason"_s, m_request.reason},
        {u"method"_s, plan.code ? u"code"_s : u"pin"_s},
        {u"finger"_s, !plan.fingerBlob.empty()},
        {u"finger-hint"_s, hintName(plan.hint)},
    };
    auto call = QDBusMessage::createMethodCall(m_agent.first, m_agent.second, AgentInterface, u"Begin"_s);
    call << m_id << details;
    m_shown = true; // from here on the agent has to hear of the end
    auto *watcher = new QDBusPendingCallWatcher(m_bus.asyncCall(call, 10000), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, plan, watcher] {
        watcher->deleteLater();
        const QDBusPendingReply<bool> reply = *watcher;
        if (!m_done)
            return;
        if (reply.isError()) {
            cancel(Refusal::Unavailable, u"The prompt did not appear"_s);
        } else if (!reply.value()) {
            m_shown = false;
            cancel(Refusal::Denied, u"The application is not in the foreground"_s);
        } else if (!plan.fingerBlob.empty()) {
            startFinger(plan);
        }
    });
}

void Prompt::startFinger(const Vault::Plan &plan)
{
    m_finger = std::make_shared<Finger>(plan.backendSocket);
    // The thread owns nothing of the prompt: it may end later, when the backend is slow to let go.
    std::thread([finger = m_finger, blob = plan.fingerBlob, self = QPointer<Prompt>(this), context = QCoreApplication::instance()] {
        const auto post = [&](auto call) {
            QMetaObject::invokeMethod(context, [self, finger, call = std::move(call)] {
                if (self && !finger->stopped)
                    call(*self);
            });
        };
        uint32_t operation = 0;
        bool good = finger->client.begin(blob, operation) == wire::Status::Ok
            && finger->client.awaitFinger(operation) == wire::Status::Ok;
        while (good && !finger->stopped) {
            const FingerEvent event = finger->client.nextEvent(-1);
            if (event == FingerEvent::NotRecognised) {
                post([](Prompt &prompt) {
                    prompt.tell(u"finger-not-recognised"_s);
                });
            } else if (event == FingerEvent::Matched) {
                auto wrappingKey = std::make_shared<Secret>();
                good = finger->client.finish(operation, *wrappingKey) == wire::Status::Ok;
                if (good) {
                    post([wrappingKey](Prompt &prompt) {
                        prompt.fingerMatched(wrappingKey);
                    });
                    return;
                }
            } else if (event == FingerEvent::Unavailable) {
                good = false;
            }
        }
        post([](Prompt &prompt) {
            prompt.tell(u"finger-unavailable"_s, {{u"finger-hint"_s, hintName(FingerHint::Sensor)}});
        });
    }).detach();
}

void Prompt::submitPin(Secret pin)
{
    if (!m_done || m_checking || pin.empty() || m_lockout.isActive())
        return;
    tell(u"checking"_s);
    approve(
        [pin = std::move(pin), code = m_code](Vault &vault, const Request &request, Secret &key) {
            return vault.approveWithPin(request.uid, request.key, pin, code, key);
        },
        [this](const Approval &approval) {
            const Result result = approval.answer.result;
            if (result != Result::Ok && m_fingerKey) {
                fingerMatched(std::exchange(m_fingerKey, nullptr));
            } else if (result == Result::WrongPin || result == Result::WrongCode) {
                tell(u"pin-wrong"_s);
            } else if (result == Result::LockedOut) {
                tell(u"locked-out"_s, {{u"seconds"_s, approval.answer.seconds}});
                m_lockout.start(int(std::min<uint32_t>(approval.answer.seconds, 86400)) * 1000);
            } else {
                end({approval.answer, {}, {}, approval.secret});
            }
        });
}

// Runs an approval. When the prompt ended meanwhile, a key it made is taken back: nobody would know of it.
template<typename Job, typename Then>
void Prompt::approve(Job job, Then then)
{
    m_checking = true;
    m_worker.run(
        &m_worker,
        [request = m_request, job = std::move(job)](Vault &vault) mutable {
            Approval approval{{}, std::make_shared<Secret>()};
            approval.answer = job(vault, request, *approval.secret);
            return approval;
        },
        [self = QPointer<Prompt>(this), worker = &m_worker, request = m_request, then = std::move(then)](Approval approval) {
            if (self && self->m_done) {
                self->m_checking = false;
                then(approval);
            } else if (approval.answer.ok() && request.key.action == KeyRequest::Create) {
                worker->run(
                    worker,
                    [request](Vault &vault) {
                        vault.takeBack(request.uid, request.key);
                        return Answer{};
                    },
                    [](Answer) {
                    });
            }
        });
}

void Prompt::fingerMatched(std::shared_ptr<Secret> wrappingKey)
{
    if (!m_done)
        return;
    if (m_checking) {
        m_fingerKey = std::move(wrappingKey);
        return;
    }
    approve(
        [wrappingKey](Vault &vault, const Request &request, Secret &key) {
            const Answer answer = vault.approveWithFinger(request.uid, request.key, *wrappingKey, key);
            *wrappingKey = {};
            return answer;
        },
        [this](const Approval &approval) {
            end({approval.answer, {}, {}, approval.secret});
        });
}

void Prompt::cancel(Refusal refusal, const QString &text)
{
    if (m_done)
        end({{}, refusal, text, {}});
}

void Prompt::tell(const QString &state, const QVariantMap &details)
{
    if (!m_shown || !m_done)
        return;
    auto call = QDBusMessage::createMethodCall(m_agent.first, m_agent.second, AgentInterface, u"Update"_s);
    call << m_id << state << details;
    call.setAutoStartService(false);
    m_bus.send(call);
}

void Prompt::end(Outcome outcome)
{
    if (m_shown) {
        auto call = QDBusMessage::createMethodCall(m_agent.first, m_agent.second, AgentInterface, u"End"_s);
        call << m_id << (outcome.ok() ? u"ok"_s : outcome.refusal == Refusal::Cancelled ? u"cancelled"_s : u"failed"_s);
        m_bus.send(call);
        m_shown = false;
    }
    if (m_finger) {
        m_finger->stopped = true;
        m_finger->client.interrupt();
    }
    m_fingerKey.reset();
    const Done done = std::exchange(m_done, nullptr);
    deleteLater();
    done(std::move(outcome));
}
}
