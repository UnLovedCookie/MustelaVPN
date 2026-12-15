#include <QLocale>
#include <QRegularExpression>
#include <QVersionNumber>
#include <thread>
#include "diagnostics.h"
#include "icons.h"
#include <QAbstractButton>
#include <QAbstractItemModel>
#include <QAction>
#include <QApplication>
#include <QButtonGroup>
#include <QCloseEvent>
#include <QComboBox>
#include <QDebug>
#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QElapsedTimer>
#include <QEvent>
#include <QEnterEvent>
#include <QEventLoop>
#include <QProcess>
#include <QProcessEnvironment>
#include <QProgressBar>
#include <QPlainTextEdit>
#include <QGraphicsOpacityEffect>
#include <QVariantAnimation>
#include <QTextCursor>
#include <QDialog>
#include <QFrame>
#include <QFile>
#include <QFileInfo>
#include <QSaveFile>
#include <QFileDialog>
#include <QFontDatabase>
#include <QPalette>
#include <QHBoxLayout>
#include <QImage>
#include <QStyleOption>
#include <QHash>
#include <QJsonDocument>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QLockFile>
#include <QMenu>
#include <QMouseEvent>
#include <QPointer>
#include <QWindow>
#include <QMetaObject>
#include <QPainter>
#include <QStringList>
#include <QPushButton>
#include <QMap>
#include <QSettings>
#include <QSizePolicy>
#include <QSignalBlocker>
#include <QStandardPaths>
#include <QStackedWidget>
#include <QStyle>
#include <QSystemTrayIcon>
#include <QTabBar>
#include <QTimer>
#include <QTemporaryDir>
#include <QUrl>
#include <QVBoxLayout>
#include <QThreadPool>
#include <algorithm>
#include <utility>
#include <cstdio>
#include <cstring>
#ifdef _WIN32
#include <QSettings>
#include <windows.h>
#include <shellapi.h>
#else
#include <unistd.h>
#endif
#include <memory>

#ifdef _WIN32
#define MUSTELA_PROTON_HINT "Generate a WireGuard configuration in your Proton account."
#else
#define MUSTELA_PROTON_HINT "Generate a Linux WireGuard profile in your Proton account."
#endif
extern "C" {
char *mustela_request(const char *, const char *, const char *);
void mustela_free(char *);
}
static QJsonObject invoke(const QString &action, const QString &a = {}, const QString &b = {}) {
    const auto aa=action.toUtf8(), ba=a.toUtf8(), ca=b.toUtf8();
    char *raw=mustela_request(aa.constData(),ba.constData(),ca.constData());
    const auto doc=QJsonDocument::fromJson(raw ? QByteArray(raw) : QByteArray());
    mustela_free(raw);
    if (doc.isObject()) return doc.object();
    return {{"ok",false},{"message",QStringLiteral("Controller returned invalid data.")}};
}
static void qtLog(QtMsgType type, const QMessageLogContext &, const QString &text) {
    const char *level=type==QtDebugMsg ? "DEBUG" : type==QtInfoMsg ? "INFO"
        : type==QtWarningMsg ? "WARN" : type==QtCriticalMsg ? "ERROR" : "FATAL";
    diagnostics::append(level,text.toUtf8().toStdString());
}
extern "C" void mustela_log_backend(const char *level, const char *message) noexcept {
    try { if (level && message) diagnostics::append(level,message); }
    catch (...) {}
}
#ifndef _WIN32
// Only the service runs the Go MASQUE transport. These definitions satisfy the
// shared Rust core, so the desktop process carries no Go runtime.
extern "C" char *mustela_masque_endpoint() { return nullptr; }
extern "C" char *mustela_masque_start(int) { return strdup("MASQUE runs in the Mustela VPN service."); }
extern "C" void mustela_masque_stop() {}
#endif
static QLabel *label(const QString &text, const char *name = "") {
    auto *widget=new QLabel(text); widget->setObjectName(QLatin1String(name));
    widget->setTextFormat(Qt::PlainText); return widget;
}
static QFrame *panel(const char *name) { auto *w=new QFrame; w->setObjectName(QLatin1String(name)); return w; }
static void setupDialog(QDialog &dialog,const QString &title,const QString &body,bool rich=false) {
    dialog.setWindowTitle(title);
    dialog.setFixedWidth(384);
    dialog.setStyleSheet(QStringLiteral(
        "QDialog { background:palette(window); }"
        "QLabel#promptTitle { font-size:17px; font-weight:600; }"
        "QPushButton { padding:6px 14px; min-height:18px; border-radius:10px;"
        " background:palette(alternate-base); border:1px solid palette(mid); }"
        "QPushButton:default { color:#15271e; background:#9ecfb0; border-color:#9ecfb0; }"
        "QPushButton:hover { border-color:#9ecfb0; }"
        "QProgressBar { border:0; border-radius:4px; background:palette(alternate-base); }"
        "QProgressBar::chunk { border-radius:4px; background:#9ecfb0; }"));
    auto *box=new QVBoxLayout(&dialog);
    box->setContentsMargins(18,16,18,16);
    box->setSpacing(12);
    box->addWidget(label(title,"promptTitle"));
    auto *description=label(body);
    description->setWordWrap(true);
    if (rich) {
        description->setTextFormat(Qt::RichText);
        description->setOpenExternalLinks(true);
    }
    box->addWidget(description);
}

static bool prompt(QWidget *parent,const QString &title,const QString &body,
                   const QString &action={},bool rich=false,const QString &decline=QStringLiteral("Cancel")) {
    QDialog dialog(parent);
    setupDialog(dialog,title,body,rich);
    auto *buttons=new QHBoxLayout;
    buttons->addStretch();
    if (!action.isEmpty()) {
        auto *cancel=new QPushButton(decline);
        QObject::connect(cancel,&QPushButton::clicked,&dialog,&QDialog::reject);
        buttons->addWidget(cancel);
    }
    auto *primary=new QPushButton(action.isEmpty()?QStringLiteral("Done"):action);
    primary->setDefault(true);
    QObject::connect(primary,&QPushButton::clicked,&dialog,&QDialog::accept);
    buttons->addWidget(primary);
    static_cast<QVBoxLayout *>(dialog.layout())->addLayout(buttons);
    return dialog.exec()==QDialog::Accepted;
}

static const QString installedService=QStringLiteral("/usr/local/mustela/mustela-service");
static QString appImage() {
    return qEnvironmentVariable("APPIMAGE");
}

#ifndef _WIN32
static QProcessEnvironment hostEnvironment() {
    auto environment=QProcessEnvironment::systemEnvironment();
    for (const auto *name : {"LD_LIBRARY_PATH","LD_PRELOAD","QT_PLUGIN_PATH","APPIMAGE","APPDIR","TARGET_APPIMAGE","MUSTELA_APPIMAGE","APPIMAGE_EXTRACT_AND_RUN","OWD","ARGV0"}) {
        environment.remove(QLatin1String(name));
    }
    return environment;
}

static bool installAppImage(QWidget *parent) {
    QProcess process;
    auto environment=hostEnvironment();
    environment.insert(QStringLiteral("APPIMAGE"),appImage());
    process.setProcessEnvironment(environment);
    process.setProcessChannelMode(QProcess::MergedChannels);
    const auto launcher=QDir(qEnvironmentVariable("APPDIR")).filePath(QStringLiteral("AppRun"));
    process.start(launcher,{QStringLiteral("--install-gui"),QStringLiteral("--disconnect")});
    if (!process.waitForStarted()) {
        prompt(parent,QStringLiteral("Couldn’t start installation"),process.errorString());
        return false;
    }
    QDialog progress(parent);
    setupDialog(progress,QStringLiteral("Setting up Mustela VPN"),
        QStringLiteral("Approve the system service change in your desktop’s authorization prompt."));
    auto *activity=new QProgressBar;
    activity->setRange(0,0);
    activity->setTextVisible(false);
    activity->setFixedHeight(6);
    static_cast<QVBoxLayout *>(progress.layout())->addWidget(activity);
    progress.setWindowModality(Qt::ApplicationModal);
    progress.setWindowFlag(Qt::WindowCloseButtonHint,false);
    progress.show();
    if (process.state()!=QProcess::NotRunning) {
        QEventLoop finished;
        QObject::connect(&process,qOverload<int,QProcess::ExitStatus>(&QProcess::finished),&finished,&QEventLoop::quit);
        finished.exec();
    }
    progress.hide();
    if (process.exitStatus()==QProcess::NormalExit && process.exitCode()==0) return true;
    const auto message=QString::fromUtf8(process.readAll()).trimmed();
    prompt(parent,QStringLiteral("Installation stopped"),
        message.isEmpty()?QStringLiteral("Installation was cancelled or administrator authorization was unavailable."):message.right(1200));
    return false;
}

// Asks the running service to update itself to this release.
static bool updateService() {
    QDialog progress;
    setupDialog(progress,QStringLiteral("Updating Mustela VPN"),QStringLiteral("Updating the VPN service…"));
    auto *activity=new QProgressBar;
    activity->setRange(0,0);
    activity->setTextVisible(false);
    activity->setFixedHeight(6);
    static_cast<QVBoxLayout *>(progress.layout())->addWidget(activity);
    progress.setWindowFlag(Qt::WindowCloseButtonHint,false);
    progress.show();
    QJsonObject reply;
    QEventLoop finished;
    std::thread worker([&]{
        reply=invoke(QStringLiteral("service_update"));
        QMetaObject::invokeMethod(&finished,&QEventLoop::quit,Qt::QueuedConnection);
    });
    finished.exec();
    worker.join();
    progress.hide();
    if (reply.value(QStringLiteral("ok")).toBool()) return true;
    qWarning().noquote()<<"Service self-update failed:"<<reply.value(QStringLiteral("message")).toString();
    return false;
}
#endif

static bool animateUi() {
    return QGuiApplication::platformName()!=QStringLiteral("offscreen") &&
        !QCoreApplication::arguments().contains(QStringLiteral("--smoke-test"));
}

static void animateTo(QVariantAnimation &animation, const QVariant &from, const QVariant &to) {
    animation.stop();
    animation.setStartValue(from);
    animation.setEndValue(to);
    if (animateUi()) animation.start();
    else animation.setCurrentTime(animation.duration());
}

class PowerButton final : public QPushButton {
public:
    PowerButton() {
        zoom.setDuration(150);
        zoom.setEasingCurve(QEasingCurve::OutCubic);
        connect(&zoom,&QVariantAnimation::valueChanged,this,[this](const QVariant &value){
            scale=value.toReal();
            update();
        });
    }
protected:
    bool event(QEvent *event) override {
        const auto type=event->type();
        if (type==QEvent::Enter || type==QEvent::Leave || type==QEvent::EnabledChange) {
            const bool hover=isEnabled() && (type==QEvent::Enter || (type!=QEvent::Leave && underMouse()));
            animateTo(zoom,scale,hover?1.0:0.93);
        }
        return QPushButton::event(event);
    }
    void paintEvent(QPaintEvent *) override {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        const QPointF center=QRectF(rect()).center();
        painter.translate(center);
        painter.scale(scale,scale);
        painter.translate(-center);
        QStyleOptionButton option;
        initStyleOption(&option);
        style()->drawControl(QStyle::CE_PushButton,&option,&painter,this);
    }
private:
    QVariantAnimation zoom;
    qreal scale=0.93;
};

class Switch final : public QAbstractButton {
public:
    explicit Switch(const QString &name) {
        setCheckable(true); setFixedSize(48,28); setCursor(Qt::PointingHandCursor);
        setAccessibleName(name);
        slide.setDuration(125);
        slide.setEasingCurve(QEasingCurve::OutCubic);
        connect(&slide,&QVariantAnimation::valueChanged,this,[this](const QVariant &value) {
            position=value.toReal();
            update();
        });
        connect(this,&QAbstractButton::toggled,this,[this](bool checked) {
            if (isVisible() && animateUi()) animateTo(slide,position,checked?1.0:0.0);
            else {slide.stop();position=checked?1.0:0.0;update();}
        });
    }
protected:
    void enterEvent(QEnterEvent *event) override {
        QAbstractButton::enterEvent(event);
        update();
    }
    void leaveEvent(QEvent *event) override {
        QAbstractButton::leaveEvent(event);
        update();
    }
    void paintEvent(QPaintEvent *) override {
        QPainter p(this); p.setRenderHint(QPainter::Antialiasing);
        if (!isEnabled()) p.setOpacity(.65);
        const auto foreground=palette().color(QPalette::Active,QPalette::WindowText);
        const auto mint=QColor("#9ecfb0");
        const bool hover=isEnabled() && underMouse();
        const auto track=isChecked()?(hover?mint.lighter(115):mint):
            palette().color(hover?QPalette::AlternateBase:QPalette::Window);
        p.setPen(QPen(isChecked() || hover?mint:foreground,1));
        p.setBrush(track);
        p.drawRoundedRect(QRectF(1,1,46,26),13,13);
        p.setPen(Qt::NoPen);
        p.setBrush(isChecked()?QColor("#142822"):foreground);
        const qreal radius=hover?9.75:9.0;
        p.drawEllipse(QPointF(14+20*position,14),radius,radius);
    }
private:
    QVariantAnimation slide;
    qreal position=0;
};
class PillTabs final : public QTabBar {
public:
    PillTabs(const QColor &fill, const QColor &ink, const QColor &muted)
        : fill(fill), ink(ink), muted(muted) {
        setExpanding(false);
        setCursor(Qt::PointingHandCursor);
        setAccessibleName(QStringLiteral("Mustela VPN pages"));
        slide.setDuration(145);
        slide.setEasingCurve(QEasingCurve::OutCubic);
        connect(&slide,&QVariantAnimation::valueChanged,this,[this]{update();});
        connect(this,&QTabBar::currentChanged,this,[this](int index) {
            const QRect target=tabRect(index);
            const QRect from=slide.state()==QAbstractAnimation::Running?slide.currentValue().toRect():previous;
            previous=target;
            if (isVisible() && animateUi() && from.isValid() && target.isValid()) animateTo(slide,from,target);
            else {slide.stop();update();}
        });
    }
protected:
    QSize tabSizeHint(int index) const override {
        return {fontMetrics().horizontalAdvance(tabText(index))+22, 30};
    }
    void paintEvent(QPaintEvent *) override {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        const QRect selection=slide.state()==QAbstractAnimation::Running?slide.currentValue().toRect():tabRect(currentIndex());
        if (selection.isValid()) {
            painter.setPen(Qt::NoPen);
            painter.setBrush(fill);
            painter.drawRoundedRect(QRectF(selection).adjusted(1,0,-1,0),15,15);
        }
        for (int index=0; index<count(); ++index) {
            const auto bounds=tabRect(index);
            painter.setPen(selection.contains(bounds.center())?ink:muted);
            painter.drawText(bounds,Qt::AlignCenter,tabText(index));
        }
    }
private:
    QColor fill, ink, muted;
    QVariantAnimation slide;
    QRect previous;
};

class RoundedCombo final : public QComboBox {
public:
    RoundedCombo() {
        popup.setObjectName(QStringLiteral("comboPopup"));
        popup.setWindowFlag(Qt::NoDropShadowWindowHint);
        popup.setAttribute(Qt::WA_TranslucentBackground);
        connect(&popup,&QMenu::triggered,this,[this](QAction *action){
            setCurrentIndex(action->data().toInt());
        });
    }

    void showPopup() override {
        popup.clear();
        popup.setMinimumWidth(width());
        for (int index=0; index<count(); ++index) {
            auto *item=popup.addAction(itemText(index));
            item->setData(index);
            item->setCheckable(true);
            item->setChecked(index==currentIndex());
            item->setEnabled(model()->flags(model()->index(index,modelColumn(),rootModelIndex())).testFlag(Qt::ItemIsEnabled));
        }
        if (!popup.isEmpty()) popup.popup(mapToGlobal(QPoint(0,height()+4)));
    }

    void hidePopup() override {
        popup.hide();
        QComboBox::hidePopup();
    }
protected:
    void paintEvent(QPaintEvent *event) override {
        QComboBox::paintEvent(event);
        QStyleOptionComboBox option;
        initStyleOption(&option);
        const auto area=style()->subControlRect(QStyle::CC_ComboBox,&option,QStyle::SC_ComboBoxArrow,this);
        const QPointF center=area.center();
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        painter.setPen(QPen(option.palette.color(QPalette::ButtonText),1.5,Qt::SolidLine,Qt::RoundCap,Qt::RoundJoin));
        QPainterPath chevron(center+QPointF(-3,-1));
        chevron.lineTo(center+QPointF(0,2));
        chevron.lineTo(center+QPointF(3,-1));
        painter.drawPath(chevron);
    }
private:
    QMenu popup{this};
};

static QIcon brand(const char *name) {
    return QIcon(QStringLiteral(":/mustela/assets/")+QString::fromLatin1(name)+QStringLiteral(".png"));
}
static QVBoxLayout *settingsLayout(QWidget *panel) {
    auto *rows=new QVBoxLayout(panel);
    rows->setContentsMargins(12,8,12,8);
    rows->setSpacing(6);
    rows->setAlignment(Qt::AlignTop);
    return rows;
}
static QVBoxLayout *providerLayout(QWidget *page) {
    auto *box=new QVBoxLayout(page);
    box->setContentsMargins(0,12,0,0);
    box->setSpacing(8);
    return box;
}
class ProviderCard final : public QWidget {
    QColor accent, border;
    QLabel *name=nullptr;
public:
    QPushButton *choice;
    ProviderCard(const QString &title, const QIcon &icon, const QStringList &tags, const QUrl &policy,
                 const QColor &highlight, const QColor &outline, const QColor &mutedText) : accent(highlight), border(outline) {
        setObjectName(QStringLiteral("providerCard"));
        setFixedHeight(44);
        auto *row=new QHBoxLayout(this);
        row->setContentsMargins(2,2,10,2);
        row->setSpacing(5);
        choice=new QPushButton;
        choice->setObjectName(QStringLiteral("providerChoice"));
        choice->setCheckable(true);
        choice->setSizePolicy(QSizePolicy::Expanding,QSizePolicy::Expanding);
        choice->setAccessibleName(title);
        choice->setCursor(Qt::PointingHandCursor);
        auto *content=new QHBoxLayout(choice);
        content->setContentsMargins(9,0,0,0);
        content->setSpacing(7);
        auto *image=new QLabel;
        image->setAlignment(Qt::AlignCenter);
        image->setPixmap(icon.pixmap(QSize(28,28),devicePixelRatioF()));
        image->setFixedSize(32,32);
        content->addWidget(image);
        name=label(title,"providerTitle");
        if (!tags.isEmpty()) {
            name->setTextFormat(Qt::RichText);
            name->setText(title.toHtmlEscaped()+QStringLiteral("  <span style='font-size:11px; font-weight:normal; color:%1'>%2</span>")
                .arg(mutedText.name(),tags.join(QStringLiteral(" · ")).toHtmlEscaped()));
        }
        content->addWidget(name);
        content->addStretch();
        for (auto *child : choice->findChildren<QWidget *>()) child->setAttribute(Qt::WA_TransparentForMouseEvents);
        row->addWidget(choice,1);
        connect(choice,&QPushButton::toggled,this,[this]{update();});
        if (!policy.isEmpty() && policy.isValid()) {
            auto *link=new QLabel(QStringLiteral("<a href='policy'>Privacy Policy</a>"));
            link->setObjectName(QStringLiteral("privacyLink"));
            link->setTextFormat(Qt::RichText);
            link->setTextInteractionFlags(Qt::LinksAccessibleByMouse);
            link->setToolTip(QStringLiteral("Open the provider’s privacy policy in your browser."));
            connect(link,&QLabel::linkActivated,this,[policy]{QDesktopServices::openUrl(policy);});
            row->addWidget(link);
        }
    }
    void setDimmed(bool dimmed) {
        if (name->property("dimmed").toBool()==dimmed) return;
        name->setProperty("dimmed",dimmed);
        name->style()->unpolish(name);
        name->style()->polish(name);
        name->update();
        update();
    }
protected:
    void enterEvent(QEnterEvent *event) override {
        QWidget::enterEvent(event);
        update();
    }
    void leaveEvent(QEvent *event) override {
        QWidget::leaveEvent(event);
        update();
    }
    void paintEvent(QPaintEvent *) override {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        const bool selected=choice->isChecked();
        const auto outline=selected?accent:border;
        const bool highlight=choice->isEnabled() && underMouse();
        painter.setPen(QPen(highlight?outline.lighter(135):outline,1));
        painter.setBrush(palette().color(selected?QPalette::AlternateBase:QPalette::Base));
        painter.drawRoundedRect(QRectF(rect()).adjusted(.5,.5,-.5,-.5),12,12);
    }

};
class Window final : public QWidget {
public:
    Window(const QString &path,const QString &settingsPath,bool smoke) : settings(settingsPath,QSettings::IniFormat),logPath(path) {
        setWindowTitle(QStringLiteral("Mustela VPN"));
        setFixedSize(548,450); setWindowFlag(Qt::WindowMaximizeButtonHint,false);
        setAutoFillBackground(true);
        const auto colors=palette();
        const auto foreground=colors.color(QPalette::WindowText);
        const auto background=colors.color(QPalette::Window);
        accent=QColor("#9ecfb0");
        setWindowIcon(brand("mustela"));
        const auto blend=[&](int weight){
            const auto mix=[weight](int a,int b){return (a*weight+b*(100-weight))/100;};
            return QColor(mix(foreground.red(),background.red()),
                mix(foreground.green(),background.green()),mix(foreground.blue(),background.blue()));
        };
        accentInk=QColor("#15271e");
        cardBorder=blend(27);
        mutedText=blend(65);
        QFile stylesheet(QStringLiteral(":/mustela/style.qss"));
        if (stylesheet.open(QIODevice::ReadOnly)) {
            setStyleSheet(QString::fromUtf8(stylesheet.readAll())
                .replace(QStringLiteral("@muted@"),mutedText.name())
                .replace(QStringLiteral("@cardBorder@"),cardBorder.name())
                .replace(QStringLiteral("@settingsText@"),foreground.name())
                .replace(QStringLiteral("@accent@"),accent.name())
                .replace(QStringLiteral("@accentInk@"),accentInk.name()));
        }
        auto *root=new QVBoxLayout(this); root->setContentsMargins(18,14,18,12); root->setSpacing(8);
        auto *header=new QHBoxLayout; header->setSpacing(10);
        auto *pageTitle=label(QStringLiteral("Mustela VPN"),"title");
        auto *mark=new QLabel;
        mark->setPixmap(windowIcon().pixmap(QSize(24,24),devicePixelRatioF()));
        header->addWidget(mark,0,Qt::AlignVCenter);
        header->addWidget(pageTitle);
        header->addStretch();
        tabs=new PillTabs(accent,accentInk,mutedText);
        auto *navigation=panel("headerPill");
        navigation->setAttribute(Qt::WA_StyledBackground);
        auto *pill=new QHBoxLayout(navigation);
        pill->setContentsMargins(3,3,3,3);
        pill->addWidget(tabs);
        header->addWidget(navigation,0,Qt::AlignVCenter);
        root->addLayout(header);
        notice=panel("notice"); auto *noticeBox=new QHBoxLayout(notice); noticeBox->setContentsMargins(12,8,8,8);
        noticeText=label({},"muted"); noticeText->setWordWrap(true); noticeText->setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred); noticeBox->addWidget(noticeText,1);
        auto *logs=new QPushButton(QStringLiteral("Logs"));
        logs->setToolTip(QStringLiteral("Open the Mustela VPN diagnostic log."));
        connect(logs,&QPushButton::clicked,this,[this]{openLogs();});
        noticeBox->addWidget(logs,0,Qt::AlignVCenter);
        notice->setFixedHeight(52); notice->hide(); root->addWidget(notice);
        pages=new QStackedWidget;
        const auto addPage=[this](QWidget *page,const QString &name) {
            pages->addWidget(page);
            tabs->addTab(name);
        };
        addPage(connectionPage(),QStringLiteral("Connection"));
        addPage(providerPage(),QStringLiteral("VPN"));
        addPage(dnsPage(),QStringLiteral("DNS"));
        addPage(settingsPage(),QStringLiteral("Settings"));
        connect(tabs,&QTabBar::currentChanged,this,[this,pageTitle](int index) {
            slidePage(index);
            fadeText(pageTitle,index==1?QStringLiteral("VPN Settings"):
                index==2?QStringLiteral("DNS Settings"):
                index==3?QStringLiteral("Settings"):QStringLiteral("Mustela VPN"));
            if (index==1) refreshRegions();
        });
        root->addWidget(pages,1);
        for (auto *widget : findChildren<QWidget *>()) widget->setFocusPolicy(Qt::NoFocus);
        auto *trayMenu=new QMenu(this); trayMenu->addAction(QStringLiteral("Open Mustela VPN"),this,[this]{showNormal(); raise(); activateWindow(); poll();});
        trayAction=trayMenu->addAction(QStringLiteral("Connect"),this,[this]{toggleVpn();}); trayMenu->addSeparator();
        trayMenu->addAction(QStringLiteral("Open logs"),this,[this]{openLogs();});
        trayMenu->addAction(QStringLiteral("Quit"),qApp,&QApplication::quit);
        tray=new QSystemTrayIcon(windowIcon(),this); tray->setContextMenu(trayMenu);
        connect(tray,&QSystemTrayIcon::activated,this,[this](QSystemTrayIcon::ActivationReason why){
            if (why==QSystemTrayIcon::Trigger) { if(isVisible()) hide(); else {showNormal(); raise(); activateWindow(); poll();} }
        });
        if (!smoke && QSystemTrayIcon::isSystemTrayAvailable()) tray->show();
        qApp->installEventFilter(this);
        selectedProvider=settings.value(QStringLiteral("provider"),defaultProvider()).toString();
        if (!vpnCards.contains(selectedProvider) || vpnCards.value(selectedProvider)->isHidden()) selectedProvider=defaultProvider();
        selectProvider(selectedProvider);
        autoConnectPending=!smoke && settings.value(QStringLiteral("autoConnect"),false).toBool();
        autoConnectRetry.setSingleShot(true);
        connect(&autoConnectRetry,&QTimer::timeout,this,[this]{autoConnectPending=true; poll();});
        // Keep the login item pointing at this copy, for example after the AppImage moved.
        if (!smoke && startsAtLogin()) setStartAtLogin(true);
        jobs.setMaxThreadCount(2);
        connect(&timer,&QTimer::timeout,this,[this]{poll();});
        if (!smoke) { timer.start(5000); QTimer::singleShot(0,this,[this]{
            run(QStringLiteral("startup"),{},{});
            refreshRegions();
        });
            auto *updateTimer=new QTimer(this);
            updateTimer->setInterval(60000);
            connect(updateTimer,&QTimer::timeout,this,[this]{autoUpdateTick();});
            updateTimer->start();
            QTimer::singleShot(15000,this,[this]{autoUpdateTick();});
        }
        clock.setInterval(1000);
        connect(&clock,&QTimer::timeout,this,[this]{renderDuration();});
        reconnect.setSingleShot(true);
        reconnect.setInterval(250);
        connect(&reconnect,&QTimer::timeout,this,[this]{refreshConnection();});
        render();
    }
    ~Window() override {
        qApp->removeEventFilter(this);
        // A worker can still post its result to this window while the event loop is exiting.
        jobs.waitForDone();
    }
    bool smokeTest() {
        if (dnsSelection()!=QStringLiteral("quad9-h3-fallback") ||
            minimumSize()!=QSize(548,450) || maximumSize()!=minimumSize()) return false;
        auto *settingsPage=pages->widget(3);
        for (const auto *name : {"Auto update","Close to tray"}) {
            const auto controls=settingsPage->findChildren<QAbstractButton *>();
            if (std::none_of(controls.cbegin(),controls.cend(),[name](QAbstractButton *button){
                return button->accessibleName()==QLatin1String(name) && button->isChecked();
            })) return false;
        }
        if (tabs->tabText(3)!=QStringLiteral("Settings") ||
                !settingsPage->isAncestorOf(offlineLock) || !settingsPage->isAncestorOf(torSetup) ||
                torSetup->accessibleName()!=QStringLiteral("Use Tor in app")) return false;
        for (auto *button : settingsPage->findChildren<QAbstractButton *>()) {
            if (!button->isCheckable()) continue;
            const bool enabled=button->isEnabled();
            button->setEnabled(true);
            button->setAttribute(Qt::WA_UnderMouse,false);
            const auto picture=button->grab().toImage();
            const auto scale=picture.devicePixelRatio();
            if (picture.isNull() || picture.pixelColor(qRound(14*scale),qRound(14*scale))==
                    picture.pixelColor(qRound(34*scale),qRound(14*scale))) {
                qCritical()<<"A Settings switch was not visible";
                return false;
            }
            button->setAttribute(Qt::WA_UnderMouse,true);
            if (button->grab().toImage()==picture) {
                qCritical()<<"A Settings switch did not highlight on hover";
                return false;
            }
            button->setEnabled(false);
            const auto disabled=button->grab().toImage();
            button->setAttribute(Qt::WA_UnderMouse,false);
            if (button->grab().toImage()!=disabled) {
                qCritical()<<"A disabled Settings switch reacted to hover";
                return false;
            }
            button->setEnabled(enabled);
        }
        // Include the Proton setup panel and the missing-profile state in the layout check.
        latest.insert(QStringLiteral("proton"), QJsonObject{{"state","needs_setup"}});
        initialized=true;
        selectProvider(QStringLiteral("proton"));
        if (!power->property("profileMissing").toBool() || profileNotice->isHidden() ||
                stateLabel->text()!=QStringLiteral("Disconnected")) return false;
        dnsProvider=QStringLiteral("quad9");
        vpnState=QStringLiteral("connected");
        render();
        for (auto *card : dnsChoices) {
            if (!card->choice->isEnabled()) return false;
        }
        if (!dnsMode->isEnabled() || !dnsFallback->isEnabled() ||
                !offlineLock->isEnabled() || stateLabel->text()!=QStringLiteral("Applying DNS…")) return false;
        dnsSetup=DnsSetup::Confirmed;
        connectedBase=3723;
        connectedClock.start();
        render();
        if (stateLabel->text()!=QStringLiteral("Connected") || durationLabel->isHidden() ||
                durationLabel->text()!=QStringLiteral("Connected for 01:02:03")) return false;
        connectedClock.invalidate();
        dnsSetup=DnsSetup::Failed;
        render();
        if (stateLabel->text()!=QStringLiteral("VPN active") ||
                power->property("phase").toString()!=QStringLiteral("online")) return false;
        vpnState=QStringLiteral("needs_setup");
        dnsSetup=DnsSetup::Pending;
        dnsProvider=QStringLiteral("default");
        render();
        if (!dnsOptions->isHidden() || dnsChoices.size()!=3) return false;
        dnsProvider=QStringLiteral("quad9");
        render();
        if (dnsOptions->isHidden() || dnsMode->count()!=2 ||
                !dnsMode->isEnabled() || !dnsFallback->isEnabled() || !offlineLock->isEnabled()) return false;
        for (auto *card : dnsChoices) {
            if (!card->choice->isEnabled()) return false;
        }
        dnsState.insert(QStringLiteral("global_route"),true);
        render();
        if (endpoint->text()!=QStringLiteral("Proton WireGuard - Quad9 DoH3") ||
                endpoint->toolTip()!=QStringLiteral("Active resolver: System DNS")) return false;
        dnsState=QJsonObject{{"running",true},{"selected",true},{"mode",QStringLiteral("adguard-doq")}};
        dnsProvider=QStringLiteral("adguard");
        render();
        if (endpoint->text()!=QStringLiteral("Proton WireGuard - AdGuard DoH3") ||
                endpoint->toolTip()!=QStringLiteral("Active resolver: AdGuard DNS")) return false;
        for (auto *widget : pages->findChildren<QWidget *>()) {
            if (widget->focusPolicy()!=Qt::NoFocus) return false;
        }
        dnsState={};
        intent=Intent::Connect;
        render();
        if (power->property("phase").toString()!=QStringLiteral("connecting")) return false;
        for (int index=1;index<pages->count();++index) {
            auto *effect=qobject_cast<QGraphicsOpacityEffect *>(pages->widget(index)->graphicsEffect());
            if (!effect || !effect->isEnabled() || effect->opacity()>=1.0) return false;
        }
        operationBusy=true;
        render();
        if (!power->isEnabled() || power->accessibleName()!=QStringLiteral("Cancel connection")) return false;
        power->click();
        if (!cancelling || power->isEnabled() || stateLabel->text()!=QStringLiteral("Cancelling…")) return false;
        invoke(QStringLiteral("reset_cancel"));
        cancelling=false;
        operationBusy=false;
        intent=Intent::None;
        render();
        for (int index=1;index<pages->count();++index) {
            if (pages->widget(index)->graphicsEffect()->isEnabled()) return false;
        }
        // Exercise each fixed-size page with every provider's options, encrypted DNS options and the error banner.
        for(const auto *provider : {"riseup","warp","proton"}) for(bool warning : {false,true}) {
            selectProvider(QLatin1String(provider));
            noticeText->setText(QStringLiteral("A connection error appears here. Full details are available in the log."));
            notice->setVisible(warning);
            for(int index=0;index<tabs->count();++index) {
                tabs->setCurrentIndex(index); layout()->activate();
                QApplication::processEvents();
                auto *page=pages->widget(index);
                if (pages->currentWidget()!=page) return false;
                for(auto *child : page->findChildren<QWidget *>()) {
                    if(!child->isVisibleTo(page) || child->isWindow()) continue;
                    const QRect bounds(child->mapTo(page,QPoint()),child->size());
                    if(!page->rect().contains(bounds)) {
                        qCritical()<<"Page overflow:"<<index<<child->metaObject()->className()<<child->objectName()<<bounds<<page->rect();
                        return false;
                    }
                }
            }
        }
        selectProvider(QStringLiteral("proton"));
        tabs->setCurrentIndex(2);
        dnsMode->showPopup();
        QApplication::processEvents();
        auto *dnsPopup=dnsMode->findChild<QMenu *>(QStringLiteral("comboPopup"));
        if (!dnsPopup || !dnsPopup->isVisible() || dnsPopup->actions().size()!=dnsMode->count()) {
            qCritical()<<"DNS dropdown did not open its selection menu";
            return false;
        }
        const int alternate=(dnsMode->currentIndex()+1)%dnsMode->count();
        dnsPopup->actions().at(alternate)->trigger();
        dnsMode->hidePopup();
        if (dnsMode->currentIndex()!=alternate) return false;
        tabs->setCurrentIndex(3);
        QApplication::processEvents();
        const auto activeTab=tabs->tabRect(tabs->currentIndex());
        const auto navigation=tabs->grab().toImage();
        const auto dpr=navigation.devicePixelRatio();
        const auto tabPixel=[&](int x,int y){
            return navigation.pixelColor(qRound((activeTab.left()+x)*dpr),qRound((activeTab.top()+y)*dpr));
        };
        if (navigation.isNull() || tabPixel(5,activeTab.height()/2)!=accent || tabPixel(2,1)==accent) {
            qCritical()<<"Selected navigation tab did not render as a pill";
            return false;
        }
        const auto *tagLabel=dnsChoices.value(QStringLiteral("quad9"))->findChild<QLabel *>(QStringLiteral("providerTitle"));
        if (!tagLabel || !tagLabel->text().contains(QStringLiteral("color:")+mutedText.name())) {
            qCritical()<<"The provider tags did not use the muted theme text color";
            return false;
        }
        // The paint path must provide an outline even for an unselected DNS card.
        dnsChoices.value(QStringLiteral("quad9"))->choice->setChecked(true);
        for (const auto &id : {QStringLiteral("quad9"),QStringLiteral("adguard"),QStringLiteral("default")}) {
            auto *card=dnsChoices.value(id);
            if (card->choice->isChecked()) continue;
            card->setAttribute(Qt::WA_UnderMouse,false);
            const auto outline=card->grab().toImage();
            if (outline.isNull()) return false;
            const auto x=outline.width()/2;
            const auto border=outline.pixelColor(x,0);
            if (border==outline.pixelColor(x,qRound(outline.devicePixelRatio()))) return false;
            card->setAttribute(Qt::WA_UnderMouse,true);
            if (card->grab().toImage().pixelColor(x,0)==border) return false;
            card->choice->setEnabled(false);
            if (card->grab().toImage().pixelColor(x,0)!=border) return false;
            card->choice->setEnabled(true);
            card->setAttribute(Qt::WA_UnderMouse,false);
        }
        qInfo()<<"Fixed-window page layout smoke passed"; return true;
    }
protected:
    // Only empty space moves the window, so presses on controls always reach them.
    bool emptySpace(QWidget *widget) const {
        for (; widget && widget!=this; widget=widget->parentWidget()) {
            const auto *text=qobject_cast<QLabel *>(widget);
            if (qobject_cast<QAbstractButton *>(widget) || qobject_cast<QComboBox *>(widget) ||
                qobject_cast<QTabBar *>(widget) || qobject_cast<QAbstractScrollArea *>(widget) ||
                (text && text->textInteractionFlags()&Qt::LinksAccessibleByMouse)) return false;
        }
        return true;
    }
    bool eventFilter(QObject *object,QEvent *event) override {
        auto *widget=qobject_cast<QWidget *>(object);
        if (!widget || widget->window()!=this) return QWidget::eventFilter(object,event);
        switch (event->type()) {
        case QEvent::MouseButtonPress: {
            const auto *mouse=static_cast<QMouseEvent *>(event);
            if (mouse->button()!=Qt::LeftButton || !emptySpace(widget)) break;
            dragging=true;
            dragOffset=mouse->globalPosition().toPoint()-frameGeometry().topLeft();
            // Wayland and Windows move natively; X11 without a compositor move falls back to move().
            if (windowHandle() && windowHandle()->startSystemMove()) { dragging=false; return true; }
            return true;
        }
        case QEvent::MouseMove: {
            const auto *mouse=static_cast<QMouseEvent *>(event);
            if (!dragging || !(mouse->buttons() & Qt::LeftButton)) break;
            move(mouse->globalPosition().toPoint()-dragOffset);
            return true;
        }
        case QEvent::MouseButtonRelease:
        case QEvent::UngrabMouse:
        case QEvent::WindowDeactivate:
            dragging=false;
            break;
        default: break;
        }
        return QWidget::eventFilter(object,event);
    }
    void closeEvent(QCloseEvent *event) override {
        if (settings.value(QStringLiteral("closeToTray"),true).toBool() && tray->isVisible()) {
            hide(); event->ignore();
        } else event->accept();
    }
private:
    enum class Intent { None, Connect, Disconnect };
    enum class DnsSetup { Pending, Confirmed, Failed };
    QSettings settings;
    QString logPath, selectedProvider=QStringLiteral("riseup"), vpnState=QStringLiteral("unknown");
    QJsonObject latest, dnsState;
    bool operationBusy=false, polling=false, initialized=false, cancelling=false;
    bool autoConnectPending=false, autoConnecting=false, firewallArmed=false;
    int autoConnectRetries=0;
    QTimer autoConnectRetry;
    DnsSetup dnsSetup=DnsSetup::Pending;
    quint64 generation=0;
    Intent intent=Intent::None;
    QTimer timer, clock, reconnect;
    QElapsedTimer connectedClock;
    qint64 connectedBase=0;
    QVariantAnimation pageMotion;
    QPointer<QWidget> movingPage;
    QString activeProvider, activeOptions;
    bool restartAfterDisconnect=false;
    QLabel *durationLabel=nullptr;
    QPointer<QDialog> logDialog;
    QElapsedTimer updateChecked;
    QPushButton *updates=nullptr;
    QPoint dragOffset;
    bool dragging=false;

#ifdef _WIN32
    bool updating=false;
    void installUpdate(const QString &release) {
        updating=true;
        auto *progress=new QDialog(this);
        setupDialog(*progress,QStringLiteral("Updating Mustela VPN"),
            QStringLiteral("Downloading Mustela VPN %1…").arg(release.mid(1)),false);
        progress->setWindowModality(Qt::WindowModal);
        progress->setWindowFlag(Qt::WindowCloseButtonHint,false);
        progress->show();
        background([release]{return invoke(QStringLiteral("download_update"),release,QStringLiteral("windows"));},[this,progress](const QJsonObject &reply){
            progress->deleteLater();
            updating=false;
            const auto path=QDir::toNativeSeparators(reply.value(QStringLiteral("path")).toString());
            if (!reply.value(QStringLiteral("ok")).toBool() || path.isEmpty()) {
                error(reply.value(QStringLiteral("message")).toString(QStringLiteral("The update could not be downloaded.")));
                return;
            }
            const auto installer=QDir(QString::fromStdString(diagnostics::dataDirectory()))
                .filePath(QFileInfo(path).fileName());
            if (!saveUpdate(path,installer)) return;
            // ShellExecute shows the administrator prompt the installer needs;
            // CreateProcess would refuse an executable that requires elevation.
            const auto result=reinterpret_cast<quintptr>(ShellExecuteW(nullptr,L"open",reinterpret_cast<LPCWSTR>(installer.utf16()),
                L"/SILENT",nullptr,SW_SHOWNORMAL));
            if (result<=32) {
                error(QStringLiteral("The update was downloaded but not started. Approve the administrator prompt to install it."));
                return;
            }
            qApp->quit();
        });
    }
#endif
    QThreadPool jobs;
    QTabBar *tabs=nullptr;
    QStackedWidget *pages=nullptr;
    QColor accent, accentInk, cardBorder, mutedText;
    QMap<QString,ProviderCard *> vpnCards;
    QPushButton *power=nullptr;
    QComboBox *region=nullptr, *protocol=nullptr;
    QElapsedTimer regionsRefreshed;
    QString regionsProtocol, regionsRequested;
    QComboBox *dnsMode=nullptr;
    QMap<QString,ProviderCard *> dnsChoices;
    QString dnsProvider;
    bool choosingProfile=false, enrollingWarp=false;
    QStackedWidget *vpnOptions=nullptr;
    QLabel *stateLabel=nullptr, *endpoint=nullptr, *location=nullptr, *profileNotice=nullptr;
    QLabel *noticeText=nullptr;
    QFrame *notice=nullptr;
    Switch *dnsFallback=nullptr, *offlineLock=nullptr, *torSetup=nullptr;
    QWidget *dnsOptions=nullptr;
    QAction *trayAction=nullptr, *wireguardSetupAction=nullptr;
    QSystemTrayIcon *tray=nullptr;
    QLabel *protonInstructions=nullptr;
    QPushButton *protonImport=nullptr;
    static QUrl privacyPolicy(const QString &provider) {
        static const QHash<QString,QUrl> policies{
            {QStringLiteral("riseup"),QUrl(QStringLiteral("https://riseup.net/en/about-us/policy/privacy-policy"))},
            {QStringLiteral("warp"),QUrl(QStringLiteral("https://developers.cloudflare.com/warp-client/privacy/"))},
            {QStringLiteral("proton"),QUrl(QStringLiteral("https://protonvpn.com/privacy-policy"))},
            {QStringLiteral("quad9"),QUrl(QStringLiteral("https://quad9.net/privacy/policy/"))},
            {QStringLiteral("adguard"),QUrl(QStringLiteral("https://adguard-dns.io/en/privacy.html"))}
        };
        return policies.value(provider);
    }
#ifdef _WIN32
    // Windows starts per-user login items from the Run key.
    static QSettings &runKey() {
        static QSettings key(QStringLiteral("HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"),QSettings::NativeFormat);
        return key;
    }
    // The file a login item starts: the AppImage itself, not its unpacked copy.
    static QString launcher() { return appImage().isEmpty()?QCoreApplication::applicationFilePath():appImage(); }
    QString loginEntry() const { return QStringLiteral("MustelaVPN"); }
    bool startsAtLogin() const {
        // Builds released as RustVPN used that entry, for an executable an upgrade removes.
        auto &key=runKey();
        if (key.contains(QStringLiteral("RustVPN"))) {
            key.remove(QStringLiteral("RustVPN"));
            key.setValue(loginEntry(),QStringLiteral("\"%1\" --tray").arg(QDir::toNativeSeparators(launcher())));
            key.sync();
        }
        return key.contains(loginEntry());
    }
    bool setStartAtLogin(bool enabled) {
        auto &key=runKey();
        if (!enabled) key.remove(loginEntry());
        else key.setValue(loginEntry(),QStringLiteral("\"%1\" --tray").arg(QDir::toNativeSeparators(launcher())));
        key.sync();
        return key.status()==QSettings::NoError;
    }
#else
    QString loginEntry() const {
        return QDir(QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation))
            .filePath(QStringLiteral("autostart/mustela-login.desktop"));
    }
    static QString launcher() { return appImage().isEmpty()?QCoreApplication::applicationFilePath():appImage(); }
    bool startsAtLogin() const { return QFileInfo::exists(loginEntry()); }
    bool setStartAtLogin(bool enabled) {
        const auto path=loginEntry();
        if (!enabled) return !QFileInfo::exists(path) || QFile::remove(path);
        const auto executable=launcher();
        if (executable.contains(QLatin1Char('\n')) || executable.contains(QLatin1Char('\r')) ||
            !QDir().mkpath(QFileInfo(path).absolutePath())) return false;
        QString quoted;
        for (const auto ch : executable) {
            if (ch==QLatin1Char('\\')) quoted+=QStringLiteral("\\\\\\\\");
            else if (ch==QLatin1Char('%')) quoted+=QStringLiteral("%%");
            else {
                if (QStringLiteral("\"$`").contains(ch)) quoted+=QStringLiteral("\\\\");
                quoted+=ch;
            }
        }
        const auto content=QStringLiteral("[Desktop Entry]\nType=Application\nName=Mustela VPN\nExec=\"%1\" --tray\n").arg(quoted).toUtf8();
        QSaveFile file(path);
        return file.open(QIODevice::WriteOnly) && file.write(content)==content.size() && file.commit();
    }
#endif
    void slidePage(int index) {
        const int previous=pages->currentIndex();
        if (previous==index) return;
        pageMotion.stop();
        pageMotion.disconnect(this);
        if (movingPage) movingPage->move(pages->contentsRect().topLeft());
        pages->setCurrentIndex(index);
        if (!isVisible() || !animateUi()) return;
        movingPage=pages->currentWidget();
        const auto origin=pages->contentsRect().topLeft();
        pageMotion.setDuration(145);
        pageMotion.setEasingCurve(QEasingCurve::OutCubic);
        connect(&pageMotion,&QVariantAnimation::valueChanged,this,[this,origin](const QVariant &value) {
            if (movingPage) movingPage->move(origin+QPoint(value.toInt(),0));
        });
        animateTo(pageMotion,index>previous?15:-15,0);
    }
    void fadeText(QLabel *target, const QString &value) {
        if (target->text()==value) return;
        target->setText(value);
        if (!target->isVisible() || !animateUi()) return;
        auto *effect=qobject_cast<QGraphicsOpacityEffect *>(target->graphicsEffect());
        if (!effect) {
            effect=new QGraphicsOpacityEffect(target);
            target->setGraphicsEffect(effect);
        }
        auto *animation=effect->findChild<QVariantAnimation *>();
        if (!animation) {
            animation=new QVariantAnimation(effect);
            animation->setDuration(145);
            connect(animation,&QVariantAnimation::valueChanged,effect,[effect](const QVariant &opacity) {
                effect->setOpacity(opacity.toReal());
            });
        }
        animateTo(*animation,0.45,1.0);
    }
    void revealRow(QLabel *row, bool visible) {
        auto *motion=row->findChild<QVariantAnimation *>(QStringLiteral("revealRow"));
        if (!animateUi() || !row->parentWidget()->isVisible()) {
            if (motion) motion->stop();
            row->setMaximumHeight(QWIDGETSIZE_MAX);
            row->setProperty("revealed",visible);
            row->setVisible(visible);
            return;
        }
        if (row->property("revealed").isValid() && row->property("revealed").toBool()==visible) return;
        row->setProperty("revealed",visible);
        if (!motion) {
            motion=new QVariantAnimation(row);
            motion->setObjectName(QStringLiteral("revealRow"));
            motion->setEasingCurve(QEasingCurve::OutCubic);
            motion->setDuration(145);
            connect(motion,&QVariantAnimation::valueChanged,row,[row](const QVariant &height) {
                row->setMaximumHeight(height.toInt());
            });
            connect(motion,&QVariantAnimation::finished,row,[row] {
                row->setVisible(row->property("revealed").toBool());
                row->setMaximumHeight(QWIDGETSIZE_MAX);
            });
        }
        const auto height=row->isHidden()?0:row->height();
        if (visible && row->isHidden()) {row->setMaximumHeight(0);row->show();}
        if (height || visible) animateTo(*motion,height,visible?row->sizeHint().height():0);
    }
    void fadeSettings(bool dimmed) {
        for (int index=1;index<pages->count();++index) {
            auto *page=pages->widget(index);
            auto *effect=qobject_cast<QGraphicsOpacityEffect *>(page->graphicsEffect());
            if (!effect && !dimmed) continue;
            if (!effect) {
                effect=new QGraphicsOpacityEffect(page);
                effect->setOpacity(1.0);
                page->setGraphicsEffect(effect);
                auto *motion=new QVariantAnimation(effect);
                motion->setDuration(155);
                motion->setEasingCurve(QEasingCurve::OutCubic);
                connect(motion,&QVariantAnimation::valueChanged,effect,[effect](const QVariant &value) {
                    effect->setOpacity(value.toReal());
                });
                connect(motion,&QVariantAnimation::finished,effect,[effect] {
                    effect->setEnabled(effect->opacity()<1.0);
                });
            }
            if (effect->property("dimmed").toBool()==dimmed) continue;
            effect->setProperty("dimmed",dimmed);
            const qreal opacity=dimmed?0.55:1.0;
            auto *motion=effect->findChild<QVariantAnimation *>();
            if (page->isVisible() && animateUi()) {
                effect->setEnabled(true);
                animateTo(*motion,effect->opacity(),opacity);
            } else {
                motion->stop();
                effect->setOpacity(opacity);
                effect->setEnabled(dimmed);
            }
        }
    }
    void renderDuration() {
        if (!durationLabel || !connectedClock.isValid()) return;
        const qint64 seconds=connectedBase+connectedClock.elapsed()/1000;
        const auto elapsed=QStringLiteral("%1:%2:%3").arg(seconds/3600,2,10,QLatin1Char('0'))
            .arg(seconds/60%60,2,10,QLatin1Char('0')).arg(seconds%60,2,10,QLatin1Char('0'));
        if (!durationLabel->isHidden()) durationLabel->setText(QStringLiteral("Connected for %1").arg(elapsed));
    }
    QWidget *connectionPage() {
        auto *page=new QWidget; auto *box=new QVBoxLayout(page); box->setContentsMargins(0,12,0,0); box->setSpacing(14);
        auto *cardBox=new QVBoxLayout;
        cardBox->setContentsMargins(12,8,12,8);
        cardBox->setSpacing(6);
        cardBox->addStretch();
        power=new PowerButton; power->setObjectName(QStringLiteral("power")); power->setFixedSize(108,108);
        power->setIconSize({46,46}); power->setCursor(Qt::PointingHandCursor); cardBox->addWidget(power,0,Qt::AlignHCenter);
        connect(power,&QPushButton::clicked,this,[this]{toggleVpn();});
        power->setContextMenuPolicy(Qt::ActionsContextMenu);
        wireguardSetupAction=new QAction(QStringLiteral("WireGuard setup…"),power);
        power->addAction(wireguardSetupAction);
        connect(wireguardSetupAction,&QAction::triggered,this,[this]{chooseWireGuardProfile();});
        cardBox->addSpacing(14);
        stateLabel=label(QStringLiteral("Checking…"),"state"); cardBox->addWidget(stateLabel,0,Qt::AlignHCenter);
        endpoint=label({},"muted"); cardBox->addWidget(endpoint,0,Qt::AlignHCenter);
        location=label({},"muted"); location->hide(); cardBox->addWidget(location,0,Qt::AlignHCenter);
        durationLabel=label({},"muted"); durationLabel->hide();
        durationLabel->setToolTip(QStringLiteral("Time since the current VPN tunnel connected."));
        cardBox->addWidget(durationLabel,0,Qt::AlignHCenter);
        profileNotice=label(QStringLiteral("WireGuard Profile Missing"),"profileNotice");
        profileNotice->hide();
        cardBox->addWidget(profileNotice,0,Qt::AlignHCenter);
        cardBox->addStretch(); box->addLayout(cardBox,1);
        return page;
    }
    QWidget *providerPage() {
        auto *page=new QWidget;
        auto *box=providerLayout(page);
        auto *group=new QButtonGroup(page);
        const auto add=[&](const QString &id, const QString &title, const QIcon &icon, const QStringList &tags) {
            auto *card=new ProviderCard(title,icon,tags,privacyPolicy(id),accent,cardBorder,mutedText);
            vpnCards.insert(id,card);
            group->addButton(card->choice);
            box->addWidget(card);
            connect(card->choice,&QPushButton::clicked,this,[this,id]{selectProvider(id);});
        };
        add(QStringLiteral("riseup"),QStringLiteral("Riseup VPN"),brand("riseup"),
            {QStringLiteral("Open Source"),QStringLiteral("No Logs")});
        add(QStringLiteral("warp"),QStringLiteral("Cloudflare WARP"),brand("warp"),
            {QStringLiteral("Closed Source"),QStringLiteral("Minimal Logs")});
        add(QStringLiteral("proton"),QStringLiteral("Proton VPN"),brand("proton"),
            {QStringLiteral("Open Source"),QStringLiteral("No Logs")});
        vpnOptions=new QStackedWidget;
        auto *riseupOptions=new QWidget;
        auto *rows=settingsLayout(riseupOptions);
        const auto addOption=[&](const QString &name) {
            auto *row=new QHBoxLayout;
            row->addWidget(label(name,"settingsLabel"));
            row->addStretch();
            auto *combo=new RoundedCombo;
            combo->setAccessibleName(name);
            combo->setFixedSize(180,32);
            row->addWidget(combo);
            rows->addLayout(row);
            return combo;
        };
        const auto addFallback=[&](const QString &name,const QString &key,const QString &tip,bool &active) {
            auto *row=new QHBoxLayout;
            row->addWidget(label(name,"settingsLabel"));
            row->addStretch();
            auto *toggle=new Switch(name);
            toggle->setToolTip(tip);
            toggle->setChecked(settings.value(key,true).toBool());
            row->addWidget(toggle);
            rows->addLayout(row);
            connect(toggle,&QAbstractButton::toggled,this,[this,key,&active](bool enabled){
                settings.setValue(key,enabled);
                if (!enabled && std::exchange(active,false)) { render(); queueRefresh(); }
            });
        };
        region=addOption(QStringLiteral("VPN region"));
        region->setToolTip(QStringLiteral("Choose a Riseup gateway region, or let Mustela VPN rank the available gateways."));
        protocol=addOption(QStringLiteral("VPN protocol"));
        protocol->setToolTip(QStringLiteral("Choose TCP for networks that block UDP."));
        addFallback(QStringLiteral("Fallback to TCP"),QStringLiteral("riseupTcpFallback"),
            QStringLiteral("Retry over OpenVPN TCP when this network blocks UDP."),tcpFallback);
        vpnOptions->addWidget(riseupOptions);
        region->addItem(QStringLiteral("Automatic"),QStringLiteral("auto"));
        protocol->addItem(QStringLiteral("OpenVPN UDP"),QStringLiteral("udp"));
        protocol->addItem(QStringLiteral("OpenVPN TCP"),QStringLiteral("tcp"));
        region->setCurrentIndex(qMax(0,region->findData(settings.value(QStringLiteral("region")))));
        protocol->setCurrentIndex(qMax(0,protocol->findData(settings.value(QStringLiteral("riseupProtocol")))));
        connect(region,&QComboBox::currentIndexChanged,this,[this]{
            settings.setValue(QStringLiteral("region"),region->currentData()); render(); queueRefresh();
        });
        connect(protocol,&QComboBox::currentIndexChanged,this,[this]{
            settings.setValue(QStringLiteral("riseupProtocol"),protocol->currentData());
            tcpFallback=false;
            refreshRegions(); render(); queueRefresh();
        });
        auto *warpOptions=new QWidget;
        rows=settingsLayout(warpOptions);
        warpProtocol=addOption(QStringLiteral("VPN protocol"));
        warpProtocol->addItems({QStringLiteral("WireGuard"),QStringLiteral("MASQUE")});
        warpProtocol->setCurrentIndex(settings.value(QStringLiteral("warpMasque"),false).toBool()?1:0);
        connect(warpProtocol,&QComboBox::currentIndexChanged,this,[this](int index){
            settings.setValue(QStringLiteral("warpMasque"),index==1); masqueFallback=false; render(); queueRefresh();
        });
        addFallback(QStringLiteral("Fallback to Masque"),QStringLiteral("warpMasqueFallback"),
            QStringLiteral("Retry over MASQUE when this network blocks WireGuard."),masqueFallback);
        vpnOptions->addWidget(warpOptions);
        auto *protonOptions=new QWidget;
        auto *protonRows=settingsLayout(protonOptions);
        protonInstructions=label(QStringLiteral(MUSTELA_PROTON_HINT));
        protonInstructions->setWordWrap(true);
        protonRows->addWidget(protonInstructions);
        auto *protonActions=new QHBoxLayout;
        protonImport=new QPushButton(QStringLiteral("Import profile…"));
        connect(protonImport,&QPushButton::clicked,this,[this]{chooseWireGuardProfile();});
        protonActions->addWidget(protonImport);
        auto *link=new QPushButton(QStringLiteral("Generate profile ↗"));
        protonActions->addWidget(link);
        protonActions->addStretch();
        protonRows->addLayout(protonActions);
        connect(link,&QPushButton::clicked,this,[this]{
            if (!QDesktopServices::openUrl(QUrl(QStringLiteral("https://account.protonvpn.com/downloads#wireguard"))))
                error(QStringLiteral("Could not open the Proton account page."));
        });
        vpnOptions->addWidget(protonOptions);
        box->addWidget(vpnOptions);
        box->addStretch();
        return page;
    }

    QWidget *settingsPage() {
        auto *page=new QWidget;
        auto *layout=providerLayout(page);
        auto *options=new QWidget(page);
        auto *rows=settingsLayout(options);
        rows->setContentsMargins(0,0,0,0);
        const auto addToggle=[&](const QString &name,const QString &tip,bool checked) {
            auto *row=new QHBoxLayout;
            row->addWidget(label(name,"settingsLabel"));
            row->addStretch();
            auto *toggle=new Switch(name);
            toggle->setChecked(checked);
            toggle->setToolTip(tip);
            row->addWidget(toggle);
            rows->addLayout(row);
            return toggle;
        };
        offlineLock=addToggle(QStringLiteral("Kill switch"),
            QStringLiteral("Block internet access even after disconnecting and at startup. Set up provider credentials first."),false);
        connect(offlineLock,&QAbstractButton::clicked,this,[this](bool enabled){
            offlineLock->setChecked(!enabled);
            run(enabled?QStringLiteral("lock_on"):QStringLiteral("lock_off"),selectedProvider,connectionOptions());
        });
        torSetup=addToggle(QStringLiteral("Use Tor in app"),
            QStringLiteral("Use Tor for provider setup while the kill switch blocks traffic. Updates use the VPN when connected or a scoped HTTPS exception when blocked."),true);
        connect(torSetup,&QAbstractButton::clicked,this,[this](bool enabled){
            torSetup->setChecked(!enabled);
            run(enabled?QStringLiteral("tor_setup_on"):QStringLiteral("tor_setup_off"),{},{});
        });
        const bool loginItem=startsAtLogin();
        auto *autoStart=addToggle(QStringLiteral("Start at login"),
            QStringLiteral("Start Mustela VPN in the system tray when you log in."),loginItem);
        auto *autoConnect=addToggle(QStringLiteral("Auto-connect at login"),
            QStringLiteral("Start Mustela VPN when you log in and connect to the selected VPN."),
            loginItem && settings.value(QStringLiteral("autoConnect"),false).toBool());
        connect(autoStart,&QAbstractButton::clicked,this,[this,autoStart,autoConnect](bool enabled) {
            if (!setStartAtLogin(enabled)) {
                autoStart->setChecked(!enabled);
                error(QStringLiteral("Could not update the Mustela VPN autostart entry."));
                return;
            }
            if (!enabled && autoConnect->isChecked()) {
                autoConnect->setChecked(false);
                settings.setValue(QStringLiteral("autoConnect"),false);
            }
        });
        // Auto-connect needs the login item, so turning it on adds one.
        connect(autoConnect,&QAbstractButton::clicked,this,[this,autoStart,autoConnect](bool enabled) {
            if (enabled && !setStartAtLogin(true)) {
                autoConnect->setChecked(false);
                error(QStringLiteral("Could not add Mustela VPN to the apps that start at login."));
                return;
            }
            if (enabled) autoStart->setChecked(true);
            settings.setValue(QStringLiteral("autoConnect"),enabled);
            if (!enabled) { autoConnectPending=false; autoConnectRetry.stop(); }
        });
        auto *autoUpdate=addToggle(QStringLiteral("Auto update"),
#ifdef _WIN32
            QStringLiteral("Check for new versions automatically and offer to install them. Administrator approval is still required."),
#else
            QStringLiteral("Check for new versions automatically and offer to install them. The VPN service updates itself."),
#endif
            settings.value(QStringLiteral("autoUpdate"),true).toBool());
        connect(autoUpdate,&QAbstractButton::clicked,this,[this](bool enabled){
            settings.setValue(QStringLiteral("autoUpdate"),enabled);
            if (enabled) {
                updateChecked.invalidate();
                QTimer::singleShot(0,this,[this]{autoUpdateTick();});
            }
        });
        auto *closeToTray=addToggle(QStringLiteral("Close to tray"),
            QStringLiteral("Keep Mustela VPN in the system tray when the window is closed."),
            settings.value(QStringLiteral("closeToTray"),true).toBool());
        connect(closeToTray,&QAbstractButton::clicked,this,[this](bool enabled){
            settings.setValue(QStringLiteral("closeToTray"),enabled);
        });
        layout->addWidget(options);
        auto *versionRow=new QHBoxLayout;
        versionRow->addWidget(label(QStringLiteral("Mustela VPN %1").arg(QCoreApplication::applicationVersion()),"settingsLabel"));
        versionRow->addStretch();
        updates=new QPushButton(QStringLiteral("Check for updates"));
        versionRow->addWidget(updates);
        layout->addLayout(versionRow);
        connect(updates,&QPushButton::clicked,this,[this]{checkUpdates(true);});
        layout->addStretch();
        return page;
    }

    bool saveUpdate(const QString &source, const QString &destination, QFileDevice::Permissions permissions={}) {
        QFile file(source);
        QSaveFile output(destination);
        if (file.open(QIODevice::ReadOnly) && output.open(QIODevice::WriteOnly)) {
            bool complete=!permissions || output.setPermissions(permissions);
            while (complete && !file.atEnd()) {
                const auto block=file.read(256*1024);
                if (block.isEmpty() || output.write(block)!=block.size()) {complete=false;break;}
            }
            if (complete && file.error()==QFile::NoError && output.commit()) return true;
        }
        error(QStringLiteral("Could not save the update to %1.").arg(destination));
        return false;
    }
#ifndef _WIN32
    void downloadAppImage(const QString &release) {
        const auto image=appImage();
        const bool replace=!image.isEmpty();
        const QFileInfo installed(image);
        const auto filename=QStringLiteral("MustelaVPN-%1-x86_64.AppImage").arg(release);
        const auto destination=replace?installed.canonicalFilePath():
            QFileDialog::getSaveFileName(this,QStringLiteral("Save Mustela VPN update"),
                QDir(QStandardPaths::writableLocation(QStandardPaths::DownloadLocation)).filePath(filename),
                QStringLiteral("AppImage (*.AppImage)"));
        if (destination.isEmpty()) {
            if (replace) error(QStringLiteral("The installed AppImage could not be found."));
            return;
        }
        const auto previousSize=installed.size();
        const auto previousTime=installed.lastModified();
        const auto permissions=replace?installed.permissions():
            QFileDevice::Permissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner|QFileDevice::ExeOwner);
        updates->setEnabled(false);
        updates->setText(QStringLiteral("Downloading…"));
        background([release]{return invoke(QStringLiteral("download_update"),release,QStringLiteral("appimage"));},
            [this,image,destination,replace,previousSize,previousTime,permissions](const QJsonObject &reply) {
                updates->setEnabled(true);
                updates->setText(QStringLiteral("Check for updates"));
                if (!reply.value(QStringLiteral("ok")).toBool()) {
                    error(reply.value(QStringLiteral("message")).toString());
                    return;
                }
                const QFileInfo current(image);
                if (replace && (current.canonicalFilePath()!=destination || current.size()!=previousSize ||
                        current.lastModified()!=previousTime)) {
                    error(QStringLiteral("The installed AppImage changed during the download."));
                    return;
                }
                if (!saveUpdate(reply.value(QStringLiteral("path")).toString(),destination,permissions)) return;
                if (!replace) {
                    prompt(this,QStringLiteral("Update ready"),
                        QStringLiteral("Open the AppImage to install or update the system service.\n\n%1").arg(destination));
                    return;
                }
                if (!prompt(this,QStringLiteral("Update ready"),
                        QStringLiteral("Mustela VPN was updated. Restart it now to finish? The VPN service updates itself after the restart."),
                        QStringLiteral("Restart now"),false,QStringLiteral("Later"))) return;
                // The new copy updates the service without asking again.
                QProcess restart;
                restart.setProgram(destination);
                restart.setArguments({QStringLiteral("--update-service")});
                restart.setProcessEnvironment(hostEnvironment());
                if (!restart.startDetached()) {
                    error(QStringLiteral("Could not restart Mustela VPN. Quit and reopen it to finish the update."));
                    return;
                }
                qApp->quit();
            });
    }
#endif
    void autoUpdateTick() {
#ifdef _WIN32
        if (updating) return;
#endif
        if (!settings.value(QStringLiteral("autoUpdate"),true).toBool() || !updates->isEnabled()) return;
        if (!updateChecked.isValid() || updateChecked.hasExpired(6*60*60*1000)) checkUpdates(false);
    }
    void checkUpdates(bool manual) {
        updateChecked.start();
        updates->setEnabled(false);
        updates->setText(QStringLiteral("Checking…"));
        background([]{return invoke(QStringLiteral("check_updates"));},[this,manual](const QJsonObject &reply){
            updates->setEnabled(true);
            updates->setText(QStringLiteral("Check for updates"));
            const auto release=reply.value(QStringLiteral("mustela")).toString();
            const QRegularExpression tag(QStringLiteral(R"(^v[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}$)"));
            if (!tag.match(release).hasMatch()) {
                if (manual) error(reply.value(QStringLiteral("message")).toString(QStringLiteral("The release check is unavailable.")));
                return;
            }
            if (QVersionNumber::fromString(release.mid(1))<=QVersionNumber::fromString(QCoreApplication::applicationVersion())) {
                if (manual) prompt(this,QStringLiteral("Up to date"),QStringLiteral("You’re running the latest version of Mustela VPN."));
                return;
            }
            // Asked automatically once per release; Check for updates always asks.
            if (!manual && settings.value(QStringLiteral("declinedUpdate")).toString()==release) {
                updates->setText(QStringLiteral("Update available"));
                return;
            }
#ifdef _WIN32
            if (updating) return;
            if (!prompt(this,QStringLiteral("Update available"),
                QStringLiteral("Mustela VPN %1 is available. You have %2.\n\nDownload and install it now? "
                    "The VPN disconnects while it updates.").arg(release.mid(1),QCoreApplication::applicationVersion()),
                QStringLiteral("Update"))) {
                settings.setValue(QStringLiteral("declinedUpdate"),release);
                return;
            }
            installUpdate(release);
#else
            if (prompt(this,QStringLiteral("Update available"),
                (appImage().isEmpty()?QStringLiteral("Mustela VPN %1 is available. You have %2.\n\nDownload it now?"):
                    QStringLiteral("Mustela VPN %1 is available. You have %2.\n\nUpdate now? The AppImage keeps its name and location, "
                        "and the VPN disconnects while the service updates.")).arg(release.mid(1),QCoreApplication::applicationVersion()),
                appImage().isEmpty()?QStringLiteral("Download"):QStringLiteral("Update"))) downloadAppImage(release);
            else {
                settings.setValue(QStringLiteral("declinedUpdate"),release);
                updates->setText(QStringLiteral("Update available"));
            }
#endif
        });
    }

    QWidget *dnsPage() {
        auto *page=new QWidget;
        auto *box=providerLayout(page);
        dnsProvider=settings.value(QStringLiteral("dnsProfile"),QStringLiteral("quad9")).toString();
        if (!QStringList{QStringLiteral("default"),QStringLiteral("quad9"),QStringLiteral("adguard")}.contains(dnsProvider))
            dnsProvider=QStringLiteral("quad9");
        auto *dnsCards=new QButtonGroup(page);
        const auto add=[&](const QString &id,const QString &name,const QIcon &icon,const QStringList &tags) {
            auto *card=new ProviderCard(name,icon,tags,privacyPolicy(id),accent,cardBorder,mutedText);
            dnsCards->addButton(card->choice);
            dnsChoices.insert(id,card);
            card->choice->setChecked(dnsProvider==id);
            box->addWidget(card);
            connect(card->choice,&QPushButton::clicked,this,[this,id]{selectDns(id);});
        };
        add(QStringLiteral("quad9"),QStringLiteral("Quad9"),brand("quad9"),{QStringLiteral("Malware Filtering"),QStringLiteral("No Logs")});
        add(QStringLiteral("adguard"),QStringLiteral("AdGuard DNS"),brand("adguard"),{QStringLiteral("Ad Blocking"),QStringLiteral("Minimal Logs")});
        add(QStringLiteral("default"),QStringLiteral("VPN Default"),icons::get(icons::Shield),{});
        dnsChoices.value(QStringLiteral("default"))->choice->setToolTip(QStringLiteral("Use DNS from the VPN profile."));
        dnsChoices.value(QStringLiteral("quad9"))->choice->setToolTip(QStringLiteral("Use Quad9’s encrypted resolver on the Mustela VPN connection."));
        dnsChoices.value(QStringLiteral("adguard"))->choice->setToolTip(QStringLiteral("Use AdGuard’s encrypted resolver on the Mustela VPN connection."));

        dnsOptions=new QWidget;
        auto *rows=settingsLayout(dnsOptions);
        auto *row=new QHBoxLayout;
        row->addWidget(label(QStringLiteral("DNS protocol"),"settingsLabel"));
        row->addStretch();
        dnsMode=new RoundedCombo;
        dnsMode->setFixedSize(180,32);
        dnsMode->setAccessibleName(QStringLiteral("Encrypted DNS protocol"));
        dnsMode->setToolTip(QStringLiteral("DoH3 uses HTTP/3 over QUIC. DoQ sends DNS directly over QUIC."));
        dnsMode->addItem(QStringLiteral("DoH3"),QStringLiteral("h3"));
        dnsMode->addItem(QStringLiteral("DoQ"),QStringLiteral("doq"));
        row->addWidget(dnsMode);
        rows->addLayout(row);
        auto *fallback=new QHBoxLayout;
        fallback->addWidget(label(QStringLiteral("Enable Fallbacks"),"settingsLabel"));
        fallback->addStretch();
        dnsFallback=new Switch(QStringLiteral("Enable Fallbacks"));
        dnsFallback->setToolTip(QStringLiteral("Try encrypted DNS over HTTP/2 with the same provider if the preferred protocol fails."));
        dnsFallback->setChecked(settings.value(QStringLiteral("dnsFallback"),true).toBool());
        fallback->addWidget(dnsFallback);
        rows->addLayout(fallback);
        box->addWidget(dnsOptions);
        box->addStretch();
        dnsMode->setCurrentIndex(qMax(0,dnsMode->findData(settings.value(QStringLiteral("dnsMode"),QStringLiteral("h3")))));
        connect(dnsMode,&QComboBox::currentIndexChanged,this,[this]{
            settings.setValue(QStringLiteral("dnsMode"),dnsMode->currentData());
            render(); queueRefresh();
        });
        connect(dnsFallback,&QAbstractButton::toggled,this,[this](bool enabled){
            settings.setValue(QStringLiteral("dnsFallback"),enabled);
            render(); queueRefresh();
        });
        return page;
    }
    QString dnsSelection() const {
        return dnsProvider+QStringLiteral("-")+dnsMode->currentData().toString()+
            (dnsFallback->isChecked()?QStringLiteral("-fallback"):QString());
    }
    bool systemOwnsDns() const { return dnsState.value(QStringLiteral("global_route")).toBool(); }
    bool defaultDns() const { return dnsProvider==QStringLiteral("default"); }
    bool customDns() const { return dnsProvider==QStringLiteral("quad9") || dnsProvider==QStringLiteral("adguard"); }
    bool active(const QString &state) const { return state==QStringLiteral("connected") || state==QStringLiteral("connecting") || state==QStringLiteral("disconnecting"); }
    bool canEditDns() const {
        return initialized && !operationBusy && intent==Intent::None && !activeTransition();
    }
    void queueRefresh() {
        if (vpnState==QStringLiteral("connected") && !activeProvider.isEmpty()) reconnect.start();
    }
    void refreshConnection() {
        if (operationBusy || choosingProfile || vpnState!=QStringLiteral("connected") || activeProvider.isEmpty()) return;
        if (selectedProvider==activeProvider && connectionOptions()==activeOptions) return;
        if (selectedProvider==QStringLiteral("proton") &&
            latest.value(selectedProvider).toObject().value(QStringLiteral("state")).toString()==QStringLiteral("needs_setup")) {
            error(QStringLiteral("Import a Proton WireGuard profile to switch providers."));
            return;
        }
        restartAfterDisconnect=true;
        requestVpn(true);
    }
    bool dnsMatchesSelection() const {
        return dnsState.value(QStringLiteral("selected")).toBool() &&
            dnsState.value(QStringLiteral("mode")).toString()==dnsSelection();
    }
    bool usingMasque() const {
        return selectedProvider==QStringLiteral("warp") && (warpProtocol->currentIndex()==1 || masqueFallback);
    }
    // Set for this app session after UDP or WireGuard failed and the fallback connected instead.
    bool tcpFallback=false, masqueFallback=false;
    // Retries a failed connect over the fallback transport. Returns true when a new attempt started.
    bool fallBack(const QString &provider,const QString &options,const QString &message) {
        const auto transport=options.section(QLatin1Char('/'),1,1);
        if (provider==QStringLiteral("riseup") && transport==QStringLiteral("udp") &&
                message.startsWith(QStringLiteral("OpenVPN"))) {
            if (!settings.value(QStringLiteral("riseupUdpAsked"),false).toBool()) {
                settings.setValue(QStringLiteral("riseupUdpAsked"),true);
                choosingProfile=true;
                const bool masque=prompt(this,QStringLiteral("UDP is blocked"),
                    QStringLiteral("This network blocks the UDP connection to Riseup VPN. "
                                   "Use Cloudflare WARP with MASQUE instead? It's faster and more secure."),
                    QStringLiteral("Use Cloudflare MASQUE"),false,QStringLiteral("Keep Riseup"));
                choosingProfile=false;
                if (masque) {
                    warpProtocol->setCurrentIndex(1);
                    selectProvider(QStringLiteral("warp"));
                    requestVpn(false);
                    return true;
                }
            }
            if (!settings.value(QStringLiteral("riseupTcpFallback"),true).toBool()) return false;
            qInfo()<<"Riseup UDP failed; retrying over TCP";
            tcpFallback=true;
        } else if (provider==QStringLiteral("warp") && transport==QStringLiteral("wireguard") &&
                (message.contains(QStringLiteral("handshake")) || message.contains(QStringLiteral("egress")))) {
            if (!settings.value(QStringLiteral("warpMasqueFallback"),true).toBool()) return false;
            qInfo()<<"WARP WireGuard failed; retrying over MASQUE";
            masqueFallback=true;
        } else return false;
        if (selectedProvider!=provider) return false;
        requestVpn(false);
        return true;
    }
    QComboBox *warpProtocol=nullptr;
    bool usingWireGuard() const { return selectedProvider!=QStringLiteral("riseup"); }
    static QString defaultProvider() {
#ifdef _WIN32
        return QStringLiteral("warp");
#else
        return QStringLiteral("riseup");
#endif
    }
    QString providerTitle() const { return vpnCards.value(selectedProvider)->choice->accessibleName(); }
    void selectProvider(const QString &id) {
        auto *card=vpnCards.value(id);
        if (!card) return;
        const bool changed=selectedProvider!=id;
        selectedProvider=id;
        settings.setValue(QStringLiteral("provider"),id);
        card->choice->setChecked(true);
        vpnOptions->setCurrentIndex(id==QStringLiteral("proton")?2:usingWireGuard()?1:0);
        if (initialized) {
            if (id==QStringLiteral("riseup")) refreshRegions();
            if (activeProvider.isEmpty())
                vpnState=latest.value(id).toObject().value(QStringLiteral("state")).toString(QStringLiteral("unknown"));
            render();
            if (changed) queueRefresh();
        }
    }
    void render() {
        if (!power || !dnsFallback || !trayAction) return;
        QString display=vpnState;
        if (intent==Intent::Connect && display!=QStringLiteral("connected")) display=QStringLiteral("connecting");
        if (intent==Intent::Disconnect && display!=QStringLiteral("disconnected")) display=QStringLiteral("disconnecting");
        const bool online=vpnState==QStringLiteral("connected") && intent!=Intent::Disconnect;
        const bool engaged=active(vpnState) || intent!=Intent::None;
        const bool changing=activeTransition() || intent!=Intent::None || enrollingWarp || restartAfterDisconnect;
        fadeSettings(changing);
        const bool ready=initialized && vpnState!=QStringLiteral("unknown") && vpnState!=QStringLiteral("unavailable");
        QString text=enrollingWarp?QStringLiteral("Registering WARP…"):
            display==QStringLiteral("connected")?(dnsSetup==DnsSetup::Failed?QStringLiteral("VPN active"):
                dnsSetup==DnsSetup::Confirmed?QStringLiteral("Connected"):QStringLiteral("Applying DNS…")):
            display==QStringLiteral("connecting")?QStringLiteral("Connecting…"):
            display==QStringLiteral("disconnecting")?QStringLiteral("Disconnecting…"):
            (display==QStringLiteral("disconnected") || display==QStringLiteral("needs_setup"))?
                (firewallArmed?QStringLiteral("Traffic blocked"):QStringLiteral("Disconnected")):
            display==QStringLiteral("unavailable")?QStringLiteral("Service unavailable"):initialized?QStringLiteral("Status unavailable"):QStringLiteral("Checking…");
        if (restartAfterDisconnect) text=QStringLiteral("Reconnecting…");
        if (cancelling) text=QStringLiteral("Cancelling…");
        fadeText(stateLabel,text);
        revealRow(durationLabel,online && connectedClock.isValid());
        if (online && connectedClock.isValid()) {if (!clock.isActive()) clock.start();renderDuration();}
        else clock.stop();
        stateLabel->setToolTip(online && dnsSetup==DnsSetup::Failed && systemOwnsDns()?
            QStringLiteral("The system resolver owns the default DNS route."):QString());
        const bool protonMissing=selectedProvider==QStringLiteral("proton") && display==QStringLiteral("needs_setup");
        const bool connecting=enrollingWarp || display==QStringLiteral("connecting");
        const QString phase=online?QStringLiteral("online"):connecting?QStringLiteral("connecting"):
            protonMissing?QStringLiteral("missing"):QStringLiteral("idle");
        if (power->property("phase").toString()!=phase) {
            power->setProperty("phase",phase);
            power->setProperty("profileMissing",protonMissing);
            power->style()->unpolish(power);
            power->style()->polish(power);
            power->setIcon(icons::get(icons::Power,online?accentInk:connecting?QColor("#514329"):
                protonMissing?QColor("#ffe7eb"):palette().color(QPalette::ButtonText)));
        }
        profileNotice->setVisible(protonMissing);
        const bool canCancel=operationBusy && (intent==Intent::Connect || enrollingWarp) && !cancelling;
        power->setEnabled(canCancel || (!operationBusy && ready && display!=QStringLiteral("disconnecting")));
        offlineLock->setEnabled(initialized && !operationBusy && intent==Intent::None && (online || !engaged));
        torSetup->setEnabled(initialized && !operationBusy && intent==Intent::None);
        power->setAccessibleName(canCancel?QStringLiteral("Cancel connection"):
            engaged?QStringLiteral("Disconnect VPN"):QStringLiteral("Connect VPN"));
        power->setToolTip(protonMissing?QStringLiteral("Import a WireGuard profile in the VPN tab"):power->accessibleName());
        wireguardSetupAction->setVisible(selectedProvider==QStringLiteral("warp") && ready && !engaged);
        protonImport->setEnabled(!operationBusy && !activeTransition() && !choosingProfile);
        const auto protonState=latest.value(QStringLiteral("proton")).toObject().value(QStringLiteral("state")).toString();
        const bool protonReady=protonState==QStringLiteral("disconnected") || active(protonState);
        protonInstructions->setText(protonReady?QStringLiteral("Generate a new profile to change Proton servers."):
            QStringLiteral(MUSTELA_PROTON_HINT));
        protonImport->setText(protonReady?QStringLiteral("Replace profile…"):QStringLiteral("Import profile…"));
        wireguardSetupAction->setEnabled(!operationBusy && !choosingProfile);
        warpProtocol->setEnabled(!operationBusy && !activeTransition());
        region->setEnabled(!operationBusy && !activeTransition() && region->count()>1 && regionsProtocol==protocol->currentData().toString());
        protocol->setEnabled(!operationBusy && !activeTransition());
        for (auto *card : vpnCards) {
            card->choice->setEnabled(!operationBusy && !activeTransition());
            card->setDimmed(!changing && !card->choice->isEnabled());
        }
        const bool systemRoute=systemOwnsDns();
        const bool dnsOn=!systemRoute && dnsState.value(QStringLiteral("running")).toBool() && dnsState.value(QStringLiteral("selected")).toBool();
        const bool editable=canEditDns();
        dnsOptions->setVisible(customDns());
        dnsFallback->setEnabled(editable);
        for (auto *card : dnsChoices) {
            card->choice->setEnabled(editable);
            card->setDimmed(!changing && !editable);
        }
        dnsMode->setEnabled(editable && customDns());
        const auto mode=dnsState.value(QStringLiteral("mode")).toString();
        const auto activeDns=dnsOn?(mode.startsWith(QStringLiteral("adguard-"))?QStringLiteral("AdGuard DNS"):
            mode.startsWith(QStringLiteral("quad9-"))?QStringLiteral("Quad9"):QStringLiteral("Encrypted DNS")):
            defaultDns() && online && !systemRoute?QStringLiteral("VPN Default"):QStringLiteral("System DNS");
        fadeText(endpoint,online && !activeProvider.isEmpty()?routeSummary(activeProvider,activeOptions):
            routeSummary(selectedProvider,connectionOptions()));
        const auto place=online?connectedLocation():QString();
        if (!place.isEmpty()) fadeText(location,place);
        revealRow(location,!place.isEmpty());
        location->setToolTip(QStringLiteral("Where your traffic leaves the VPN"));
        endpoint->setToolTip(defaultDns()?QStringLiteral("DNS is configured by the VPN provider."):
            dnsState.isEmpty()?QStringLiteral("Checking the active resolver"):
            QStringLiteral("Active resolver: %1").arg(activeDns));
        tray->setToolTip(QStringLiteral("Mustela VPN · ")+text); trayAction->setText(canCancel?QStringLiteral("Cancel connection"):engaged?QStringLiteral("Disconnect"):QStringLiteral("Connect")); trayAction->setEnabled(power->isEnabled());
        const int interval=intent!=Intent::None || (online && dnsSetup==DnsSetup::Pending) || activeTransition()?250:isVisible()?5000:30000;
        if(timer.interval()!=interval) timer.setInterval(interval);
    }
    // "Warp Masque - Quad9 DoH3": provider and transport, then resolver and DNS protocol.
    static QString routeSummary(const QString &provider,const QString &options) {
        static const QHash<QString,QString> names{
            {"riseup","Riseup"},{"warp","Warp"},{"proton","Proton"},
            {"udp","UDP"},{"tcp","TCP"},{"masque","Masque"},{"wireguard","WireGuard"},
            {"quad9","Quad9"},{"adguard","AdGuard"},{"h3","DoH3"},{"doq","DoQ"}};
        const auto field=[](const QString &text,int index){ return text.section(QLatin1Char('/'),index,index); };
        const auto dns=field(options,2);
        const auto resolver=dns.isEmpty() || dns==QStringLiteral("default")?QStringLiteral("VPN Default"):
            names.value(dns.section(QLatin1Char('-'),0,0))+QLatin1Char(' ')+names.value(dns.section(QLatin1Char('-'),1,1));
        return QStringLiteral("%1 %2 - %3").arg(names.value(provider,provider),names.value(field(options,1)),resolver);
    }
    // Riseup reports its gateway's city; WireGuard and MASQUE report the exit
    // country and the Cloudflare data center seen by the egress check.
    QString connectedLocation() const {
        const auto provider=activeProvider.isEmpty()?selectedProvider:activeProvider;
        const auto state=latest.value(provider).toObject();
        const auto city=state.value(QStringLiteral("city")).toString();
        if (!city.isEmpty()) return QStringLiteral("Location: %1").arg(city);
        const auto code=state.value(QStringLiteral("country")).toString();
        const auto territory=code.isEmpty()?QLocale::AnyTerritory:QLocale::codeToTerritory(code);
        const auto country=territory==QLocale::AnyTerritory?code:QLocale::territoryToString(territory);
        const auto colo=state.value(QStringLiteral("colo")).toString();
        if (provider==QStringLiteral("warp") && !colo.isEmpty())
            return country.isEmpty()?QStringLiteral("Location: Cloudflare %1").arg(colo):
                QStringLiteral("Location: %1 · Cloudflare %2").arg(country,colo);
        return country.isEmpty()?QString():QStringLiteral("Location: %1").arg(country);
    }
    bool activeTransition() const { return vpnState==QStringLiteral("connecting") || vpnState==QStringLiteral("disconnecting"); }
    void error(const QString &text) {
        qWarning().noquote()<<text; noticeText->setText(text.section('\n',0,0).left(150)); noticeText->setToolTip(text); notice->show();
    }
    QString connectionOptions() const {
        const auto riseupRegion=regionsProtocol==protocol->currentData().toString()?region->currentData().toString():
            settings.value(QStringLiteral("region"),QStringLiteral("auto")).toString();
        const auto transport=usingMasque()?QStringLiteral("endpoint/masque"):usingWireGuard()?QStringLiteral("endpoint/wireguard"):
            riseupRegion+QStringLiteral("/")+(tcpFallback?QStringLiteral("tcp"):protocol->currentData().toString());
        return transport+QStringLiteral("/")+(defaultDns()?QStringLiteral("default"):dnsSelection())+
            ((offlineLock->isChecked())?QStringLiteral("/guard"):QString());
    }
    void commitDns(const QString &id) {
        if (!canEditDns()) return;
        dnsProvider=id;
        settings.setValue(QStringLiteral("dnsProfile"),id);
        dnsChoices.value(id)->choice->setChecked(true);
        render(); queueRefresh();
    }
    void selectDns(const QString &id) {
        if (!canEditDns()) return;
        if (id!=dnsProvider) commitDns(id);
    }
    void openLogs() {
        if (logDialog) {logDialog->raise();logDialog->activateWindow();return;}
        QFile file(logPath);
        if (logPath.isEmpty() || !file.open(QIODevice::ReadOnly)) {
            error(QStringLiteral("Could not read the application log: %1").arg(file.errorString()));
            return;
        }
        constexpr qint64 tail=256*1024;
        if (file.size()>tail && file.seek(file.size()-tail)) file.readLine();
        auto *dialog=new QDialog(this);
        logDialog=dialog;
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->setWindowTitle(QStringLiteral("Mustela VPN logs"));
        dialog->resize(720,440);
        auto *box=new QVBoxLayout(dialog);
        auto *contents=new QPlainTextEdit(dialog);
        contents->setReadOnly(true);
        contents->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        contents->setPlainText(QString::fromUtf8(file.read(tail)));
        contents->moveCursor(QTextCursor::End);
        box->addWidget(contents);
        dialog->show();
    }
    template <typename Work, typename Done>
    void background(Work work, Done done) {
        jobs.start([this,work=std::move(work),done=std::move(done)] {
            QMetaObject::invokeMethod(this,[reply=work(),done] { done(reply); },Qt::QueuedConnection);
        });
    }
    void refreshRegions() {
        if (!region || !protocol || selectedProvider!=QStringLiteral("riseup")) return;
        const auto transport=protocol->currentData().toString();
        if (!regionsRequested.isEmpty() || (regionsProtocol==transport && regionsRefreshed.isValid() &&
            regionsRefreshed.elapsed()<300000)) return;
        regionsRequested=transport;
        background([transport]{return invoke(QStringLiteral("riseup_regions"),transport);},[this,transport](const QJsonObject &reply){
            regionsRequested.clear();
            if (transport!=protocol->currentData().toString()) {
                refreshRegions();
                return;
            }
            if (!reply.value(QStringLiteral("ok")).toBool()) {
                region->setToolTip(reply.value(QStringLiteral("message")).toString());
                if (regionsProtocol==transport) regionsRefreshed.restart();
                return;
            }
            {
                const QSignalBlocker blocker(region);
                const auto previous=settings.value(QStringLiteral("region")).toString();
                region->clear();
                region->addItem(QStringLiteral("Automatic"),QStringLiteral("auto"));
                int selected=0;
                for (const auto &entry:reply.value(QStringLiteral("regions")).toArray()) {
                    const auto item=entry.toObject();
                    const auto id=item.value(QStringLiteral("id")).toString();
                    region->addItem(item.value(QStringLiteral("name")).toString(),id);
                    if (id==previous)
                        selected=region->count()-1;
                }
                region->setCurrentIndex(selected);
                if (selected>0) settings.setValue(QStringLiteral("region"),region->currentData());
            }
            regionsProtocol=transport;
            regionsRefreshed.restart();
            region->setToolTip(QStringLiteral("Regions advertised by Riseup for the selected protocol."));
            render();
        });
    }
    void poll() {
        if(polling || (operationBusy && intent!=Intent::None)) return;
        if (isVisible() && tabs->currentIndex()==1) refreshRegions();
        polling=true; const auto epoch=generation;
        background([]{return invoke(QStringLiteral("snapshot"));},[this,epoch](const QJsonObject &reply){
            polling=false;
            if(epoch!=generation) { QTimer::singleShot(0,this,[this]{poll();}); return; }
            if(!reply.value(QStringLiteral("ok")).toBool()) {error(reply.value(QStringLiteral("message")).toString());return;}
            latest=reply; dnsState=reply.value(QStringLiteral("dns")).toObject();
            offlineLock->setChecked(reply.value(QStringLiteral("offline_lock")).toBool() || reply.value(QStringLiteral("firewall_armed")).toBool());
            torSetup->setChecked(reply.value(QStringLiteral("tor_setup")).toBool(true));
            firewallArmed=reply.value(QStringLiteral("firewall_armed")).toBool();
            if(!initialized) {
                if (!active(latest.value(selectedProvider).toObject().value(QStringLiteral("state")).toString())) {
                    for (auto it=vpnCards.cbegin(); it!=vpnCards.cend(); ++it) {
                        if (active(latest.value(it.key()).toObject().value(QStringLiteral("state")).toString())) {
                            selectProvider(it.key());
                            break;
                        }
                    }
                }
            }
            QString connected;
            for (auto it=vpnCards.cbegin(); it!=vpnCards.cend(); ++it) {
                if (reply.value(it.key()).toObject().value(QStringLiteral("state")).toString()==QStringLiteral("connected")) {
                    connected=it.key(); break;
                }
            }
            if (connected!=activeProvider) {
                activeProvider=connected;
                activeOptions=connectionOptions();
            }
            const auto provider=activeProvider.isEmpty()?selectedProvider:activeProvider;
            const auto snapshot=reply.value(provider).toObject();
            const auto next=snapshot.value(QStringLiteral("state")).toString(QStringLiteral("unknown"));
            if (next==QStringLiteral("connected")) {
                connectedBase=snapshot.value(QStringLiteral("connected_seconds")).toInteger();
                connectedClock.start();
            } else connectedClock.invalidate();
            const bool firstOnlineSnapshot=next==QStringLiteral("connected") && vpnState!=next;
            initialized=true;
            if(next!=vpnState) qInfo().noquote()<<"VPN state:"<<selectedProvider<<next<<reply.value(selectedProvider).toObject().value(QStringLiteral("message")).toString();
            vpnState=next;
            if(next!=QStringLiteral("connected")) {
                if (intent!=Intent::Connect) dnsSetup=DnsSetup::Pending;
            } else if (defaultDns() || dnsMatchesSelection()) {
                if (dnsSetup==DnsSetup::Failed && noticeText->toolTip().startsWith(QStringLiteral("Encrypted DNS setup failed:"))) {
                    notice->hide();
                    qInfo().noquote()<<"Encrypted DNS recovered.";
                }
                dnsSetup=DnsSetup::Confirmed;
            }
            else if (dnsSetup==DnsSetup::Confirmed || firstOnlineSnapshot) dnsSetup=DnsSetup::Failed;
            render();
            if (autoConnectPending && !operationBusy && intent==Intent::None && next!=QStringLiteral("unknown")) {
                autoConnectPending=false;
                if (next==QStringLiteral("disconnected")) {
                    toggleVpn();
                    autoConnecting=operationBusy && intent==Intent::Connect;
                }
            }
        });
    }
    void run(const QString &action,const QString &a,const QString &b) {
        if(operationBusy) return;
        if (action==QStringLiteral("connect") || action.startsWith(QStringLiteral("warp_enroll")))
            invoke(QStringLiteral("reset_cancel"));
        operationBusy=true; ++generation; notice->hide();
        qInfo().noquote()<<"Request:"<<action<<a
            <<(action==QStringLiteral("wireguard_import")?QString():b);
        render();
        QElapsedTimer elapsed;
        elapsed.start();
        background([action,a,b]{return invoke(action,a,b);},[this,action,a,b,elapsed](const QJsonObject &reply){
            operationBusy=false; ++generation;
            if(action.startsWith(QStringLiteral("warp_enroll"))) enrollingWarp=false;
            const auto message=reply.value(QStringLiteral("message")).toString();
            if (cancelling) {
                cancelling=false;
                if (action==QStringLiteral("connect") && reply.value(QStringLiteral("ok")).toBool()) {
                    requestVpn(true);
                    return;
                }
                intent=Intent::None;
                qInfo().noquote()<<"Connection cancellation finished:"<<message;
                render();
                poll();
                return;
            }
            if(!reply.value(QStringLiteral("ok")).toBool()) {
                qWarning().noquote()<<action<<"failed after"<<elapsed.elapsed()<<"ms";
                intent=Intent::None;
                restartAfterDisconnect=false;
                if (action==QStringLiteral("connect") && fallBack(a,b,message)) return;
                // At login the network can come up after the app. Retry a few times before reporting it.
                if (action==QStringLiteral("connect") && std::exchange(autoConnecting,false) && ++autoConnectRetries<=4) {
                    qInfo().noquote()<<"Auto-connect failed; retrying in"<<15*autoConnectRetries<<"s:"<<message;
                    autoConnectRetry.start(15000*autoConnectRetries);
                    render(); poll();
                    return;
                }
                error(action+QStringLiteral(": ")+message);
            }
            else {
                if(action.startsWith(QStringLiteral("warp_enroll")) || (action==QStringLiteral("wireguard_import") && a==QStringLiteral("warp"))) {
                    toggleVpn(true);
                    return;
                }
                qInfo().noquote()<<action<<"succeeded in"<<elapsed.elapsed()<<"ms:"<<message;
                if(action==QStringLiteral("connect")) {
                    const auto dnsError=reply.value(QStringLiteral("dns_error")).toString();
                    dnsSetup=dnsError.isEmpty()?DnsSetup::Confirmed:DnsSetup::Failed;
                    firewallArmed=offlineLock->isChecked();
                    intent=Intent::None;
                    vpnState=QStringLiteral("connected");
                    activeProvider=a;
                    activeOptions=b;
                    connectedBase=0;
                    connectedClock.start();
                    if(!dnsError.isEmpty()) error(dnsError);
                }
                if(action==QStringLiteral("disconnect")) {
                    intent=Intent::None;
                    vpnState=QStringLiteral("disconnected");
                    latest.insert(a,QJsonObject{{"state",vpnState}});
                    activeProvider.clear();
                    connectedClock.invalidate();
                    firewallArmed=offlineLock->isChecked();
                    if (std::exchange(restartAfterDisconnect,false)) {
                        if (selectedProvider==QStringLiteral("warp") && !usingMasque() &&
                            latest.value(selectedProvider).toObject().value(QStringLiteral("state")).toString()==QStringLiteral("needs_setup")) {
                            enrollingWarp=true;
                            run(QStringLiteral("warp_enroll"),{},{});
                        } else requestVpn(false);
                        return;
                    }
                }
            }
            if (action==QStringLiteral("wireguard_import") && reply.value(QStringLiteral("ok")).toBool() &&
                    !activeProvider.isEmpty()) {
                activeOptions.clear();
                if (a!=activeProvider) latest.insert(a,QJsonObject{{"state","disconnected"}});
                queueRefresh();
            }
            render(); poll();
        });
    }
    void chooseWireGuardProfile() {
        if(operationBusy || choosingProfile || !usingWireGuard() || activeTransition()) return;
        choosingProfile=true;
        const auto provider=selectedProvider;
        const auto path=QFileDialog::getOpenFileName(this,providerTitle()+QStringLiteral(" setup"),
            {},QStringLiteral("WireGuard profiles (*.conf)"));
        choosingProfile=false;
        if(!path.isEmpty()) run(QStringLiteral("wireguard_import"),provider,path);
    }
    void requestVpn(bool down) {
        intent=down?Intent::Disconnect:Intent::Connect;
        dnsSetup=DnsSetup::Pending;
        if (down) reconnect.stop();
        run(down?QStringLiteral("disconnect"):QStringLiteral("connect"),
            down && !activeProvider.isEmpty()?activeProvider:selectedProvider,down?QString():connectionOptions());
    }
    void toggleVpn(bool profileSaved=false) {
        if (operationBusy && (intent==Intent::Connect || enrollingWarp) && !cancelling) {
            cancelling=true;
            invoke(QStringLiteral("cancel_connect"));
            render();
            return;
        }
        if(operationBusy || choosingProfile || (!profileSaved && !power->isEnabled())) return;
        autoConnectPending=false;
        autoConnecting=false;
        autoConnectRetry.stop();
        const bool down=active(vpnState) || intent==Intent::Connect;
        if(!down && usingMasque()) { requestVpn(false); return; }
        if (!down && usingWireGuard() && vpnState==QStringLiteral("needs_setup") && !profileSaved) {
            if(selectedProvider==QStringLiteral("warp")) {
                enrollingWarp=true;
                run(QStringLiteral("warp_enroll"),{},{});
            }
            else tabs->setCurrentIndex(1);
            return;
        }
        requestVpn(down);
    }
};
int main(int argc,char **argv) {
#ifdef _WIN32
    // Diagnostics and CI: run one controller request as this user and print its JSON reply.
    if(argc>2 && argc<6 && !std::strcmp(argv[1],"--request")) {
        char *raw=mustela_request(argv[2],argc>3?argv[3]:"",argc>4?argv[4]:"");
        const bool ok=raw && QJsonDocument::fromJson(QByteArray(raw)).object().value(QStringLiteral("ok")).toBool();
        std::fputs(raw?raw:"null",stdout); std::fputs("\n",stdout); std::fflush(stdout);
        mustela_free(raw);
        return ok?0:1;
    }
#else
    if(geteuid()==0) {std::fputs("Run Mustela VPN as your regular user.\n",stderr);return 1;}

#endif
    QApplication app(argc,argv);
    QApplication::setWindowIcon(brand("mustela"));
    QGuiApplication::setDesktopFileName(QStringLiteral("mustela"));
    QApplication::setFont(QFontDatabase::systemFont(QFontDatabase::GeneralFont));
    QCoreApplication::setOrganizationName(QStringLiteral("Mustela VPN"));
    QCoreApplication::setApplicationName(QStringLiteral("Mustela VPN")); QCoreApplication::setApplicationVersion(QStringLiteral(MUSTELA_VERSION));
    const bool smoke=app.arguments().contains(QStringLiteral("--smoke-test"));
    std::unique_ptr<QTemporaryDir> testSettings;
    QString location;
    if (smoke) {
        QStandardPaths::setTestModeEnabled(true);
        testSettings=std::make_unique<QTemporaryDir>();
        if (!testSettings->isValid()) return 1;
        location=testSettings->path();
    } else {
        const auto data=diagnostics::dataDirectory();
        if (!diagnostics::prepareDataDirectory(data)) {
            prompt(nullptr,QStringLiteral("Couldn’t open Mustela VPN"),QStringLiteral("The Mustela VPN data directory could not be opened safely."));
            return 1;
        }
        location=QString::fromStdString(data);
    }
    QLockFile lock(location+QStringLiteral("/instance.lock"));
    // A restart after an update waits for the previous copy to quit.
    if (!lock.tryLock(app.arguments().contains(QStringLiteral("--update-service"))?15000:0)) {std::fputs("Mustela VPN is already running in the tray.\n",stderr);return 0;}
    if (!smoke) {
        const auto legacyLock=QDir(QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation))
            .filePath(QStringLiteral("instance.lock"));
        if (QFileInfo::exists(legacyLock)) {
            QLockFile previous(legacyLock);
            if (!previous.tryLock(0)) {
                prompt(nullptr,QStringLiteral("Mustela VPN is running"),QStringLiteral("Quit the previous Mustela VPN from the tray before opening this copy."));
                return 0;
            }
        }
    }
    const auto settingsPath=location+QStringLiteral("/settings.ini");
#ifndef _WIN32
    if (!smoke && !appImage().isEmpty()) {
        QFile serviceVersion(QStringLiteral("/run/mustela-dns-version"));
        const bool registered=serviceVersion.open(QIODevice::ReadOnly) &&
            serviceVersion.read(32).trimmed()==MUSTELA_VERSION;
        if (!registered) {
            const bool upgrade=QFileInfo::exists(installedService);
            const auto detail=upgrade?QStringLiteral("Update the separate VPN service. Any active Mustela VPN connection will disconnect."):
                QStringLiteral("Install the separate system service for connections, DNS, and the kill switch.");
            // A restart from the update prompt was already approved.
            if (!(upgrade && app.arguments().contains(QStringLiteral("--update-service"))) &&
                    !prompt(nullptr,upgrade?QStringLiteral("Update VPN service"):QStringLiteral("Set up Mustela VPN"),
                        detail,upgrade?QStringLiteral("Update"):QStringLiteral("Set up"))) return 0;
            // A running service of an older release updates itself without an
            // administrator prompt. Otherwise the installer asks for approval.
            if (!(serviceVersion.isOpen() && updateService()) && !installAppImage(nullptr)) return 1;
        }
    }
#endif
    if (!smoke) {
        QSettings previous;
        const auto previousFile=previous.fileName();
#ifdef _WIN32
        // Earlier Windows builds kept settings in the registry.
        const bool hadSettings=!previous.allKeys().isEmpty();
#else
        const bool hadSettings=QFileInfo(previousFile).isFile();
#endif
        if (hadSettings && !QFileInfo::exists(settingsPath)) {
            QSettings fresh(settingsPath,QSettings::IniFormat);
            for (const auto &key : previous.allKeys()) fresh.setValue(key,previous.value(key));
            fresh.sync();
#ifdef _WIN32
            if (fresh.status()==QSettings::NoError && QFileInfo::exists(settingsPath)) previous.clear();
#else
            if (fresh.status()==QSettings::NoError && QFileInfo::exists(settingsPath)) QFile::remove(previousFile);
#endif
            QDir().rmdir(QFileInfo(previousFile).absolutePath());
        }
        auto state=qEnvironmentVariable("XDG_STATE_HOME");
        if (!QDir::isAbsolutePath(state)) state=QDir::home().filePath(QStringLiteral(".local/state"));
        const QDir oldLogs(QDir(state).filePath(QStringLiteral("mustela")));
        for (const auto *name : {"app.log","app.log.1"}) {
            const auto old=oldLogs.filePath(QLatin1String(name));
            auto destination=QDir(location).filePath(QLatin1String(name));
            if (QFileInfo::exists(destination)) destination+=QStringLiteral(".previous");
            if (QFileInfo(old).isFile() && !QFileInfo(old).isSymLink() && !QFileInfo::exists(destination))
                QFile::rename(old,destination);
        }
        QDir().rmdir(oldLogs.absolutePath());
        const auto oldData=QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
        QDir().rmdir(oldData);
        QDir().rmdir(QFileInfo(oldData).absolutePath());
    }
    const auto path=smoke?std::string():diagnostics::initialize(); qInstallMessageHandler(qtLog);
    qInfo().noquote()<<"Mustela VPN"<<QCoreApplication::applicationVersion()<<"started; PID"<<QCoreApplication::applicationPid()<<"log:"<<QString::fromStdString(path);
    Window window(QString::fromStdString(path),settingsPath,smoke);
    if(!app.arguments().contains(QStringLiteral("--tray")) || !QSystemTrayIcon::isSystemTrayAvailable()) window.show();
    if(smoke) QTimer::singleShot(0,&app,[&window]{QCoreApplication::exit(window.smokeTest()?0:1);});
    const int result=app.exec();
    qInfo()<<"Application exiting:"<<result;
    lock.unlock();
    return result;
}
