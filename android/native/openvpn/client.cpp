// OpenVPN 3 Core for Riseup on Android, linked into libmustela.so.
//
// The desktop runs the same core in a privileged subprocess that owns a tun
// device. Here it runs on a thread of the app's VpnService and uses the
// core's TunBuilder interface: the Rust library asks the service for the VPN
// interface, keeps the original descriptor and hands the core a duplicate.
// The core's sockets are excluded from the tunnel with VpnService.protect.
//
// Rust side: android/native/src/openvpn.rs. Every call into Rust is made
// from the thread running connect(), except mustela_ovpn_exit, which that
// thread makes after connect() returns.
#define OPENVPN_CORE_API_VISIBILITY_HIDDEN
#include <client/ovpncli.cpp>
#include "../../../service/openvpn3_speed.hpp"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>

extern "C" {
// Implemented in openvpn.rs.
int mustela_ovpn_protect(int fd);
int mustela_ovpn_establish(const char *config);
void mustela_ovpn_event(const char *name, const char *info, int error, int fatal);
void mustela_ovpn_connected(const char *server);
void mustela_ovpn_exit(int error, const char *message);
void mustela_ovpn_log(const char *text);
}

namespace {
using namespace openvpn::ClientAPI;

// Text for openvpn.rs: one setting per line.
class Client final : public OpenVPNClient {
    std::ostringstream settings;
    std::atomic_bool connectedOnce = false;

  public:
    std::atomic_bool paused = false;
    std::atomic_bool stopping = false;

    // The first connection fails after connTimeout, so the app can report it.
    // An established session that loses its server pauses instead, keeping
    // the VPN interface (and so blocking traffic) until the network changes.
    bool pause_on_connection_timeout() override { return connectedOnce; }
    void acc_event(const AppCustomControlMessageEvent &) override {}
    void external_pki_cert_request(ExternalPKICertRequest &request) override { request.error = true; }
    void external_pki_sign_request(ExternalPKISignRequest &request) override { request.error = true; }

    bool socket_protect(openvpn_io::detail::socket_type socket, std::string, bool) override {
        return mustela_ovpn_protect(socket) != 0;
    }

    bool tun_builder_new() override {
        settings.str({});
        settings.clear();
        return true;
    }
    bool tun_builder_set_layer(int layer) override { return layer == 3; }
    bool tun_builder_set_remote_address(const std::string &, bool) override { return true; }
    bool tun_builder_add_address(const std::string &address, int prefix, const std::string &gateway,
                                 bool ipv6, bool) override {
        settings << "address " << address << '/' << prefix << '\n';
        if (!ipv6 && !gateway.empty()) settings << "gateway " << gateway << '\n';
        return true;
    }
    // The Rust side routes every address family the tunnel has an address
    // for, whatever the server pushes: nothing is excluded from the VPN.
    bool tun_builder_reroute_gw(bool, bool, unsigned int) override { return true; }
    bool tun_builder_add_route(const std::string &, int, int, bool) override { return true; }
    bool tun_builder_exclude_route(const std::string &, int, int, bool) override { return true; }
    bool tun_builder_set_dns_options(const openvpn::DnsOptions &dns) override {
        for (const auto &[priority, server] : dns.servers)
            for (const auto &address : server.addresses)
                settings << "dns " << address.address << '\n';
        return true;
    }
    bool tun_builder_set_mtu(int mtu) override {
        settings << "mtu " << mtu << '\n';
        return true;
    }
    bool tun_builder_set_session_name(const std::string &) override { return true; }
    // Pushed proxies and WINS servers are not applied.
    bool tun_builder_add_proxy_bypass(const std::string &) override { return true; }
    bool tun_builder_set_proxy_auto_config_url(const std::string &) override { return true; }
    bool tun_builder_set_proxy_http(const std::string &, int) override { return true; }
    bool tun_builder_set_proxy_https(const std::string &, int) override { return true; }
    bool tun_builder_add_wins_server(const std::string &) override { return true; }
    bool tun_builder_set_allow_family(int, bool) override { return true; }
    bool tun_builder_set_allow_local_dns(bool) override { return true; }
    int tun_builder_establish() override {
        const auto text = settings.str();
        return mustela_ovpn_establish(text.c_str());
    }
    // Reconnecting to the same server keeps the interface.
    bool tun_builder_persist() override { return true; }
    void tun_builder_establish_lite() override {}
    void tun_builder_teardown(bool) override {}

    void event(const Event &event) override {
        if (event.name == "PAUSE") paused = true;
        if (event.name == "RESUME" || event.name == "RECONNECTING" || event.name == "CONNECTED") paused = false;
        if (event.name == "CONNECTED") {
            connectedOnce = true;
            const auto session = connection_info();
            mustela_ovpn_connected(session.serverIp.c_str());
        }
        mustela_ovpn_event(event.name.c_str(), event.info.c_str(), event.error, event.fatal);
    }

    void log(const LogInfo &info) override { mustela_ovpn_log(info.text.c_str()); }
};

std::mutex lock;
std::unique_ptr<Client> active;
std::thread worker;

char *copy(const std::string &text) {
    auto *result = static_cast<char *>(std::malloc(text.size() + 1));
    if (result) std::memcpy(result, text.c_str(), text.size() + 1);
    return result;
}

// Stops the client and waits for its thread. The caller holds `lock`.
void finish() {
    if (active) {
        active->stopping = true;
        active->stop();
    }
    if (worker.joinable()) worker.join();
    active.reset();
}
} // namespace

extern "C" {

// Starts a session for `profile` on a new thread. Returns null, or an error
// the caller frees with mustela_ovpn_free. `seconds` limits a connect or reconnect.
char *mustela_ovpn_start(const char *profile, int seconds) {
    std::lock_guard guard(lock);
    finish();
    try {
        Config config;
        config.content = profile;
        config.connTimeout = seconds;
        config.compressionMode = "no";
        config.googleDnsFallback = false;
        config.dco = false;
        config.tunPersist = true;
        config.allowLocalLanAccess = false;
        config.allowLocalDnsResolvers = false;
        auto client = std::make_unique<Client>();
        const auto evaluation = client->eval_config(config);
        if (evaluation.error || !evaluation.autologin)
            return copy("OpenVPN 3 rejected the profile: " + evaluation.message);
        active = std::move(client);
        Client *running = active.get();
        worker = std::thread([running] {
            std::string message;
            bool failed = true;
            try {
                const auto status = running->connect();
                failed = status.error;
                message = status.status.empty() ? status.message : status.status + ": " + status.message;
            } catch (const std::exception &error) {
                message = error.what();
            }
            mustela_ovpn_exit(failed && !running->stopping, message.c_str());
        });
        return nullptr;
    } catch (const std::exception &error) {
        active.reset();
        return copy(std::string("OpenVPN 3: ") + error.what());
    }
}

void mustela_ovpn_stop() {
    std::lock_guard guard(lock);
    finish();
}

// After a network change: a paused session resumes, a running one
// reconnects at once over the new network.
void mustela_ovpn_network_changed() {
    std::lock_guard guard(lock);
    if (!active || active->stopping) return;
    if (active->paused) active->resume();
    else active->reconnect(0);
}

void mustela_ovpn_resume() {
    std::lock_guard guard(lock);
    if (active && !active->stopping && active->paused) active->resume();
}

void mustela_ovpn_free(char *value) { std::free(value); }
}
