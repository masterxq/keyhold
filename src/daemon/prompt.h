// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "identity.h"
#include "names.h"
#include "worker.h"

#include <QDBusConnection>
#include <QObject>
#include <QTimer>

#include <atomic>

namespace keyhold
{
/// One question to the user: from the check whether there is anything to ask, over the prompt of the shell with finger
/// and PIN side by side, to the key or the reason why there is none. Ends exactly once.
class Prompt : public QObject
{
    Q_OBJECT
public:
    struct Request {
        KeyRequest key;
        identity::Application application;
        uint32_t uid = 0;
        uint32_t pid = 0;
        QString reason;
    };
    struct Outcome {
        Answer answer;
        std::optional<Refusal> refusal;
        QString text; ///< with a refusal
        std::shared_ptr<Secret> secret;
        bool ok() const { return !refusal && answer.ok(); }
    };
    using Done = std::function<void(Outcome)>;
    /// Service and path of the agent; the service is empty when there is none.
    using Agent = std::pair<QString, QString>;

    Prompt(Request request, Worker &worker, QDBusConnection bus, Done done, QObject *parent);
    ~Prompt() override;

    /// The agent is asked for only when there is something to show.
    void start(std::function<Agent()> agent);
    void submitPin(Secret pin);
    /// Before it is over: the application gets this refusal. No effect afterwards.
    void cancel(Refusal refusal, const QString &text);

    const QString &id() const { return m_id; }
    const Agent &agent() const { return m_agent; }

private:
    void show(const Vault::Plan &plan);
    void startFinger(const Vault::Plan &plan);
    void fingerMatched(std::shared_ptr<Secret> wrappingKey);
    struct Approval {
        Answer answer;
        std::shared_ptr<Secret> secret;
    };
    template<typename Job, typename Then>
    void approve(Job job, Then then);
    void tell(const QString &state, const QVariantMap &details = {});
    void end(Outcome outcome);

    struct Finger; ///< shared with the thread that waits for it
    Request m_request;
    Worker &m_worker;
    QDBusConnection m_bus;
    Done m_done;
    QString m_id;
    Agent m_agent;
    bool m_code = false; ///< for the recovery code
    bool m_shown = false;
    bool m_checking = false; ///< an approval is on its way, a second one has to wait
    std::shared_ptr<Secret> m_fingerKey; ///< a finger that matched meanwhile
    std::shared_ptr<Finger> m_finger;
    QTimer m_lockout;
};
}
