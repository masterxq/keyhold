// SPDX-License-Identifier: GPL-3.0-or-later
// Preloaded into the unmodified ksecretd by the stand-in: fills in its password dialogs as soon as the file named in
// STANDIN_PASSWORD_FILE is there.
#include <QApplication>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFile>
#include <QLineEdit>
#include <QPushButton>
#include <QTimer>

static void answer()
{
    QFile file(qEnvironmentVariable("STANDIN_PASSWORD_FILE"));
    if (!file.open(QIODevice::ReadOnly)) {
        return;
    }
    const QString password = QString::fromUtf8(file.readAll());
    const auto windows = QApplication::topLevelWidgets();
    for (QWidget *w : windows) {
        auto *dialog = qobject_cast<QDialog *>(w);
        auto *box = w->isVisible() ? w->findChild<QDialogButtonBox *>() : nullptr;
        if (!dialog || !box || !box->button(QDialogButtonBox::Ok)) {
            continue;
        }
        const auto fields = dialog->findChildren<QLineEdit *>();
        for (QLineEdit *field : fields) {
            field->setText(password);
        }
        box->button(QDialogButtonBox::Ok)->click();
    }
}

static void start()
{
    if (qobject_cast<QApplication *>(QCoreApplication::instance())) {
        auto *timer = new QTimer(qApp);
        QObject::connect(timer, &QTimer::timeout, qApp, &answer);
        timer->start(50);
    }
}
Q_COREAPP_STARTUP_FUNCTION(start)
