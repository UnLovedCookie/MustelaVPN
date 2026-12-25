// OpenVPN 3 Core for the service's --openvpn3-client process, on Linux and
// Windows. The Rust side (core/src/openvpn3_client.rs) reads the profile,
// handles stopping and writes the ready file; this file only drives the
// OpenVPN 3 client and reports what it connected to.
#define OPENVPN_CORE_API_VISIBILITY_HIDDEN
#ifndef _WIN32
#define OPENVPN_USE_SITNL
#endif
#include <client/ovpncli.cpp>
#include <openvpn/common/stop.hpp>
#include <openvpn/tun/builder/capture.hpp>
#include "openvpn3_speed.hpp"

#include <cerrno>
#include <cstring>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>
#ifndef _WIN32
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#endif

extern "C" typedef void (*MustelaReady)(void *context, const char *report);

namespace {
using namespace openvpn::ClientAPI;
openvpn::Stop stopper;
// The running client, for a reconnect asked for by another thread.
std::mutex running_lock;
OpenVPNClient *running = nullptr;

class Client final : public OpenVPNClient {
    std::vector<std::string> dnsServers;
    MustelaReady ready;
    void *context;
    [[maybe_unused]] unsigned mark;

public:
    Client(MustelaReady callback, void *data, unsigned socket_mark) : ready(callback), context(data), mark(socket_mark) {}
    bool pause_on_connection_timeout() override { return false; }
    openvpn::Stop *get_async_stop() override { return &stopper; }
    void acc_event(const AppCustomControlMessageEvent &) override {}
    void external_pki_cert_request(ExternalPKICertRequest &request) override { request.error = true; }
    void external_pki_sign_request(ExternalPKISignRequest &request) override { request.error = true; }
    void log(const LogInfo &info) override { std::cerr << "OpenVPN 3: " << info.text << '\n'; }

#ifndef _WIN32
    // OpenVPN 3 hands over each transport socket before it connects. The kill
    // switch admits only marked packets to the server, and the kernel offload
    // copies the socket's mark to the packets it sends. A TCP
    // tunnel asks for BBR (BBRv3 where the kernel carries it), which keeps its
    // rate on lossy links where CUBIC backs off. Without BBR the socket keeps
    // the system default; the system setting itself is left alone.
    bool socket_protect(openvpn_io::detail::socket_type socket, std::string, bool) override {
        if (setsockopt(socket, SOL_SOCKET, SO_MARK, &mark, sizeof mark) != 0) {
            std::cerr << "OpenVPN 3: could not mark its socket: " << std::strerror(errno) << '\n';
            return false;
        }
        int type = 0;
        socklen_t size = sizeof type;
        if (getsockopt(socket, SOL_SOCKET, SO_TYPE, &type, &size) == 0 && type == SOCK_STREAM) {
            constexpr char bbr[] = "bbr";
            (void)setsockopt(socket, IPPROTO_TCP, TCP_CONGESTION, bbr, sizeof bbr - 1);
        }
        return true;
    }
#endif

    void event(const openvpn::ClientAPI::Event &event) override {
        constexpr std::string_view capture = "TUN_BUILDER_CAPTURE:";
        if (event.name == "INFO_JSON" && event.info.rfind(capture, 0) == 0) {
            // The pushed resolvers. The Windows profile filters them out.
            try {
                Json::Value data;
                Json::CharReaderBuilder builder;
                auto reader = std::unique_ptr<Json::CharReader>(builder.newCharReader());
                if (reader->parse(event.info.data() + capture.size(),
                                  event.info.data() + event.info.size(), &data, nullptr)) {
                    dnsServers.clear();
                    auto options = openvpn::TunBuilderCapture::from_json(data);
                    for (const auto &[priority, server] : options->dns_options.servers)
                        for (const auto &address : server.addresses)
                            dnsServers.push_back(address.address);
                }
            } catch (const std::exception &error) {
                std::cerr << "OpenVPN 3 DNS capture: " << error.what() << '\n';
            }
            return;
        }
        std::cerr << "OpenVPN 3 " << event.name << ": " << event.info << '\n';
        if (event.name == "CONNECTED") {
            const auto session = connection_info();
            std::ostringstream report;
            report << "tun " << session.tunName << "\nremote " << session.serverIp << '\n';
            if (!session.gw4.empty()) report << "gateway " << session.gw4 << '\n';
            for (const auto &server : dnsServers) report << "dns " << server << '\n';
            ready(context, report.str().c_str());
        }
        if (event.name == "DISCONNECTED" || event.fatal) ready(context, nullptr);
    }
};
}

extern "C" void mustela_openvpn3_stop() noexcept { stopper.stop(); }

extern "C" void mustela_openvpn3_reconnect() noexcept {
    std::lock_guard guard(running_lock);
    if (running) running->reconnect(0);
}

extern "C" int mustela_openvpn3_run(const char *profile, int dco, unsigned mark, MustelaReady ready, void *context) noexcept {
    try {
        Config config;
        config.content = profile;
        config.connTimeout = 30;
        config.dco = dco != 0;
#ifdef _WIN32
        config.wintun = true;
#endif
        config.compressionMode = "no";
        config.googleDnsFallback = false;
        config.generateTunBuilderCaptureEvent = true;
        Client client(ready, context, mark);
        const auto evaluation = client.eval_config(config);
        if (evaluation.error || !evaluation.autologin) {
            std::cerr << "OpenVPN 3 profile rejected: " << evaluation.message << '\n';
            return 1;
        }
        const auto run_as = [](OpenVPNClient *current) { std::lock_guard guard(running_lock); running = current; };
        run_as(&client);
        const auto result = client.connect();
        run_as(nullptr);
        if (result.error)
            std::cerr << "OpenVPN 3 connection failed: " << result.status << ' ' << result.message << '\n';
        std::cerr.flush();
        return result.error ? 1 : 0;
    } catch (const std::exception &error) {
        std::cerr << "OpenVPN 3: " << error.what() << '\n';
        return 1;
    }
}
