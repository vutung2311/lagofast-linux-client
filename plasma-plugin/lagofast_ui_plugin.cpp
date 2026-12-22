#include <QComboBox>
#include <QDir>
#include <QFile>
#include <QFormLayout>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QObject>
#include <QTimer>
#include <QVBoxLayout>
#include <QVariantMap>
#include <QWidget>
#include <KPluginFactory>
#include <NetworkManagerQt/VpnSetting>
#include <NetworkManagerQt/ConnectionSettings>

class SettingWidget : public QWidget
{
    Q_OBJECT
public:
    explicit SettingWidget(const NetworkManager::Setting::Ptr &setting = NetworkManager::Setting::Ptr(), QWidget *parent = nullptr, Qt::WindowFlags f = {})
        : QWidget(parent, f) {}
    ~SettingWidget() override = default;
    virtual void loadConfig(const NetworkManager::Setting::Ptr &) {}
    virtual void loadSecrets(const NetworkManager::Setting::Ptr &) {}
    virtual QVariantMap setting() const = 0;
};

class VpnUiPlugin : public QObject
{
    Q_OBJECT
public:
    explicit VpnUiPlugin(QObject *parent = nullptr, const QVariantList & = QVariantList());
    ~VpnUiPlugin() override;

    virtual SettingWidget *widget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent) = 0;
    virtual SettingWidget *askUser(const NetworkManager::VpnSetting::Ptr &setting, const QStringList &hints, QWidget *parent) = 0;
    virtual QString suggestedFileName(const NetworkManager::ConnectionSettings::Ptr &connection) const = 0;
};

class LagofastSettingWidget : public SettingWidget
{
    Q_OBJECT
public:
    explicit LagofastSettingWidget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent = nullptr)
        : SettingWidget(setting, parent)
    {
        auto *layout = new QVBoxLayout(this);

        auto *header = new QLabel(QStringLiteral(
            "<b>LagoFast Gaming Booster</b><br/>"
            "Uses your saved session (<code>lagofast login</code>). "
            "Game traffic is dynamically routed via multi-hop or the lowest-jitter node."), this);
        header->setWordWrap(true);
        layout->addWidget(header);

        m_statusLabel = new QLabel(this);
        m_statusLabel->setWordWrap(true);
        layout->addWidget(m_statusLabel);

        auto *form = new QFormLayout();

        m_gameIdEdit = new QLineEdit(this);
        m_gameIdEdit->setPlaceholderText(QStringLiteral("54758"));
        form->addRow(QStringLiteral("Game ID:"), m_gameIdEdit);

        m_zoneIdEdit = new QLineEdit(this);
        m_zoneIdEdit->setPlaceholderText(QStringLiteral("Auto (45983 for WWM)"));
        form->addRow(QStringLiteral("Zone ID:"), m_zoneIdEdit);

        m_nodeIpEdit = new QLineEdit(this);
        m_nodeIpEdit->setPlaceholderText(QStringLiteral("Auto"));
        form->addRow(QStringLiteral("Node IP:"), m_nodeIpEdit);

        m_multiHopCombo = new QComboBox(this);
        m_multiHopCombo->addItem(QStringLiteral("Auto (2 links)"), QStringLiteral(""));
        m_multiHopCombo->addItem(QStringLiteral("1 link"), QStringLiteral("1"));
        m_multiHopCombo->addItem(QStringLiteral("Off"), QStringLiteral("off"));
        form->addRow(QStringLiteral("Multi-hop:"), m_multiHopCombo);

        m_kcpCombo = new QComboBox(this);
        m_kcpCombo->addItem(QStringLiteral("Auto (KCP tunnel + adaptive dup)"), QStringLiteral("auto"));
        m_kcpCombo->addItem(QStringLiteral("Force ARQ (always-on 1x KCP)"), QStringLiteral("force"));
        m_kcpCombo->addItem(QStringLiteral("Aggressive 2x dup (lossy Wi-Fi)"), QStringLiteral("dup2"));
        m_kcpCombo->addItem(QStringLiteral("Off (UDP tunnel only)"), QStringLiteral("off"));
        form->addRow(QStringLiteral("KCP tunnel:"), m_kcpCombo);

        m_tcpMultipathCombo = new QComboBox(this);
        m_tcpMultipathCombo->addItem(QStringLiteral("Auto (1 TCP + 1 KCP/UDP)"), QStringLiteral(""));
        m_tcpMultipathCombo->addItem(QStringLiteral("Dual (2 TCP + 1 KCP/UDP)"), QStringLiteral("dual"));
        m_tcpMultipathCombo->addItem(QStringLiteral("TCP only (2 parallel TCP)"), QStringLiteral("tcp2"));
        m_tcpMultipathCombo->addItem(QStringLiteral("Off (single TCP link)"), QStringLiteral("off"));
        form->addRow(QStringLiteral("TCP multipath:"), m_tcpMultipathCombo);

        m_captureCombo = new QComboBox(this);
        m_captureCombo->addItem(QStringLiteral("Game processes only (game)"), QStringLiteral("game"));
        m_captureCombo->addItem(QStringLiteral("All processes (all)"), QStringLiteral("all"));
        form->addRow(QStringLiteral("Capture scope:"), m_captureCombo);

        m_gameNamesEdit = new QLineEdit(this);
        m_gameNamesEdit->setPlaceholderText(QStringLiteral("Optional ;-separated (e.g. wwm.exe)"));
        form->addRow(QStringLiteral("Game executables:"), m_gameNamesEdit);

        m_gamePathsEdit = new QLineEdit(this);
        m_gamePathsEdit->setPlaceholderText(QStringLiteral("Optional ;-separated paths"));
        form->addRow(QStringLiteral("Game paths:"), m_gamePathsEdit);

        layout->addLayout(form);
        layout->addStretch();

        loadConfig(setting);

        auto *timer = new QTimer(this);
        connect(timer, &QTimer::timeout, this, &LagofastSettingWidget::refreshStatus);
        timer->start(3000);
        refreshStatus();
    }
    ~LagofastSettingWidget() override = default;

    void loadConfig(const NetworkManager::Setting::Ptr &setting) override {
        m_extraData.clear();
        const NetworkManager::VpnSetting::Ptr vpnSetting = setting.dynamicCast<NetworkManager::VpnSetting>();
        if (!vpnSetting) {
            m_gameIdEdit->setText(QStringLiteral("54758"));
            m_zoneIdEdit->clear();
            m_nodeIpEdit->clear();
            m_multiHopCombo->setCurrentIndex(0);
            m_kcpCombo->setCurrentIndex(0);
            m_tcpMultipathCombo->setCurrentIndex(0);
            m_captureCombo->setCurrentIndex(0);
            m_gameNamesEdit->clear();
            m_gamePathsEdit->clear();
            return;
        }

        const NMStringMap data = vpnSetting->data();
        for (auto it = data.constBegin(); it != data.constEnd(); ++it) {
            const QString &k = it.key();
            if (k != QStringLiteral("game_id") && k != QStringLiteral("zone_id") &&
                k != QStringLiteral("node_ip") && k != QStringLiteral("multihop") &&
                k != QStringLiteral("kcp") && k != QStringLiteral("tcp_multipath") &&
                k != QStringLiteral("capture") &&
                k != QStringLiteral("game_names") && k != QStringLiteral("game_paths")) {
                m_extraData.insert(k, it.value());
            }
        }

        QString gameId = data.value(QStringLiteral("game_id")).trimmed();
        if (gameId.isEmpty()) {
            gameId = QStringLiteral("54758");
        }
        m_gameIdEdit->setText(gameId);
        m_zoneIdEdit->setText(data.value(QStringLiteral("zone_id")).trimmed());

        QString nodeIp = data.value(QStringLiteral("node_ip")).trimmed();
        if (nodeIp.compare(QStringLiteral("auto"), Qt::CaseInsensitive) == 0) {
            nodeIp.clear();
        }
        m_nodeIpEdit->setText(nodeIp);

        const QString mh = data.value(QStringLiteral("multihop")).trimmed().toLower();
        if (mh == QStringLiteral("off") || mh == QStringLiteral("0") ||
            mh == QStringLiteral("false") || mh == QStringLiteral("no")) {
            m_multiHopCombo->setCurrentIndex(m_multiHopCombo->findData(QStringLiteral("off")));
        } else if (mh == QStringLiteral("1")) {
            m_multiHopCombo->setCurrentIndex(m_multiHopCombo->findData(QStringLiteral("1")));
        } else {
            m_multiHopCombo->setCurrentIndex(0);
        }

        const QString kcp = data.value(QStringLiteral("kcp")).trimmed().toLower();
        if (kcp == QStringLiteral("false") || kcp == QStringLiteral("0") ||
            kcp == QStringLiteral("no") || kcp == QStringLiteral("off")) {
            m_kcpCombo->setCurrentIndex(m_kcpCombo->findData(QStringLiteral("off")));
        } else if (kcp == QStringLiteral("force") || kcp == QStringLiteral("always") ||
                   kcp == QStringLiteral("arq")) {
            m_kcpCombo->setCurrentIndex(m_kcpCombo->findData(QStringLiteral("force")));
        } else if (kcp == QStringLiteral("dup2") || kcp == QStringLiteral("aggressive") ||
                   kcp == QStringLiteral("lossy")) {
            m_kcpCombo->setCurrentIndex(m_kcpCombo->findData(QStringLiteral("dup2")));
        } else {
            m_kcpCombo->setCurrentIndex(m_kcpCombo->findData(QStringLiteral("auto")));
        }

        const QString tmp = data.value(QStringLiteral("tcp_multipath")).trimmed().toLower();
        if (tmp == QStringLiteral("dual") || tmp == QStringLiteral("2+1")) {
            m_tcpMultipathCombo->setCurrentIndex(m_tcpMultipathCombo->findData(QStringLiteral("dual")));
        } else if (tmp == QStringLiteral("tcp2") || tmp == QStringLiteral("tcp")) {
            m_tcpMultipathCombo->setCurrentIndex(m_tcpMultipathCombo->findData(QStringLiteral("tcp2")));
        } else if (tmp == QStringLiteral("off") || tmp == QStringLiteral("false") ||
                   tmp == QStringLiteral("0") || tmp == QStringLiteral("no")) {
            m_tcpMultipathCombo->setCurrentIndex(m_tcpMultipathCombo->findData(QStringLiteral("off")));
        } else {
            m_tcpMultipathCombo->setCurrentIndex(0);
        }

        const QString capture = data.value(QStringLiteral("capture")).trimmed().toLower();
        if (capture == QStringLiteral("all") || capture == QStringLiteral("system") ||
            capture == QStringLiteral("global")) {
            m_captureCombo->setCurrentIndex(m_captureCombo->findData(QStringLiteral("all")));
        } else {
            m_captureCombo->setCurrentIndex(0);
        }

        m_gameNamesEdit->setText(data.value(QStringLiteral("game_names")).trimmed());
        m_gamePathsEdit->setText(data.value(QStringLiteral("game_paths")).trimmed());
    }

    QVariantMap setting() const override {
        NetworkManager::VpnSetting vpnSetting;
        vpnSetting.setServiceType(QStringLiteral("org.freedesktop.NetworkManager.lagofast"));

        NMStringMap data = m_extraData;
        QString gameId = m_gameIdEdit->text().trimmed();
        if (gameId.isEmpty()) {
            gameId = QStringLiteral("54758");
        }
        data.insert(QStringLiteral("game_id"), gameId);

        const QString zoneId = m_zoneIdEdit->text().trimmed();
        if (!zoneId.isEmpty()) {
            data.insert(QStringLiteral("zone_id"), zoneId);
        }
        const QString nodeIp = m_nodeIpEdit->text().trimmed();
        if (!nodeIp.isEmpty()) {
            data.insert(QStringLiteral("node_ip"), nodeIp);
        }
        const QString multihop = m_multiHopCombo->currentData().toString();
        if (!multihop.isEmpty()) {
            data.insert(QStringLiteral("multihop"), multihop);
        }
        data.insert(QStringLiteral("kcp"), m_kcpCombo->currentData().toString());
        const QString tcpMultipath = m_tcpMultipathCombo->currentData().toString();
        if (!tcpMultipath.isEmpty()) {
            data.insert(QStringLiteral("tcp_multipath"), tcpMultipath);
        }
        data.insert(QStringLiteral("capture"), m_captureCombo->currentData().toString());

        const QString gameNames = m_gameNamesEdit->text().trimmed();
        if (!gameNames.isEmpty()) {
            data.insert(QStringLiteral("game_names"), gameNames);
        }
        const QString gamePaths = m_gamePathsEdit->text().trimmed();
        if (!gamePaths.isEmpty()) {
            data.insert(QStringLiteral("game_paths"), gamePaths);
        }

        vpnSetting.setData(data);
        return vpnSetting.toMap();
    }

private slots:
    void refreshStatus() {
        const bool tunUp = QFile::exists(QStringLiteral("/sys/class/net/lagofast0"));
        QString sessionSummary = QStringLiteral("Not signed in (run <code>lagofast login</code>)");

        const QString userSessPath = QDir::homePath() + QStringLiteral("/.config/lagofast/session.json");
        QFile f(userSessPath);
        if (f.open(QIODevice::ReadOnly)) {
            const QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
            if (doc.isObject()) {
                const QJsonObject obj = doc.object();
                const QString nick = obj.value(QStringLiteral("nickname")).toString();
                const QString account = obj.value(QStringLiteral("account")).toString();
                const QString uid = obj.value(QStringLiteral("uid")).toString();
                const QString method = obj.value(QStringLiteral("login_method")).toString();
                if (!uid.isEmpty()) {
                    const QString primary = !nick.isEmpty() ? nick : account;
                    const QString display = primary.isEmpty()
                        ? uid.toHtmlEscaped()
                        : QStringLiteral("%1 (%2)").arg(primary.toHtmlEscaped(), uid.toHtmlEscaped());
                    sessionSummary = method.isEmpty()
                        ? display
                        : QStringLiteral("%1 [%2]").arg(display, method.toHtmlEscaped());
                }
            }
        }

        QString telemetry;
        if (tunUp) {
            QFile sf(QStringLiteral("/run/lagofast/status.json"));
            if (sf.open(QIODevice::ReadOnly)) {
                const QJsonDocument sdoc = QJsonDocument::fromJson(sf.readAll());
                if (sdoc.isObject()) {
                    const QJsonObject so = sdoc.object();
                    if (so.value(QStringLiteral("active")).toBool()) {
                        const int gid = so.value(QStringLiteral("game_id")).toInt();
                        const int trtt = so.value(QStringLiteral("tunnel_delay_ms")).toInt();
                        const int tloss = so.value(QStringLiteral("tunnel_loss_pct")).toInt();
                        const int mh = so.value(QStringLiteral("multihop_links")).toInt();
                        const QString kcp = so.value(QStringLiteral("kcp_mode")).toString();
                        const QString tmp = so.value(QStringLiteral("tcp_multipath")).toString();
                        telemetry = QStringLiteral("<br/>Game %1 | %2ms (%3% loss) | KCP:%4 TCP:%5 | %6 link(s)")
                            .arg(gid)
                            .arg(trtt)
                            .arg(tloss)
                            .arg(kcp.toHtmlEscaped(), tmp.toHtmlEscaped())
                            .arg(mh);
                    }
                }
            }
        }

        m_statusLabel->setText(QStringLiteral("TUN (lagofast0): <b>%1</b><br/>Session: %2%3")
            .arg(tunUp ? QStringLiteral("Active") : QStringLiteral("Idle"), sessionSummary, telemetry));
    }

private:
    NMStringMap m_extraData;
    QLabel *m_statusLabel = nullptr;
    QLineEdit *m_gameIdEdit = nullptr;
    QLineEdit *m_zoneIdEdit = nullptr;
    QLineEdit *m_nodeIpEdit = nullptr;
    QComboBox *m_multiHopCombo = nullptr;
    QComboBox *m_kcpCombo = nullptr;
    QComboBox *m_tcpMultipathCombo = nullptr;
    QComboBox *m_captureCombo = nullptr;
    QLineEdit *m_gameNamesEdit = nullptr;
    QLineEdit *m_gamePathsEdit = nullptr;
};

class LagofastUiPlugin : public VpnUiPlugin
{
    Q_OBJECT
public:
    explicit LagofastUiPlugin(QObject *parent = nullptr, const QVariantList &args = QVariantList())
        : VpnUiPlugin(parent, args) {}
    ~LagofastUiPlugin() override = default;

    SettingWidget *widget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent) override {
        return new LagofastSettingWidget(setting, parent);
    }

    SettingWidget *askUser(const NetworkManager::VpnSetting::Ptr &, const QStringList &, QWidget *) override {
        return nullptr;
    }

    QString suggestedFileName(const NetworkManager::ConnectionSettings::Ptr &) const override {
        return QStringLiteral("lagofast.conf");
    }
};

K_PLUGIN_CLASS_WITH_JSON(LagofastUiPlugin, "lagofast.json")

#include "lagofast_ui_plugin.moc"
