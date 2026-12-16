// OpenVPN 3 Core runs in a supervised subprocess of the Mustela VPN executable.
#define OPENVPN_CORE_API_VISIBILITY_HIDDEN
#define OPENVPN_USE_SITNL
#include <client/ovpncli.cpp>
#include <openvpn/tun/builder/capture.hpp>
#include <openvpn/common/stop.hpp>

#include <atomic>
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <thread>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <unistd.h>

namespace {
using namespace openvpn::ClientAPI;
constexpr char readyPath[] = "/run/mustela-openvpn/core-ready";
constexpr char pendingPath[] = "/run/mustela-openvpn/core-ready.tmp";
std::atomic_bool stopping = false;
volatile std::sig_atomic_t signalOutput = -1;

void stopSignal(int) {
    const auto saved = errno;
    const int fd = signalOutput;
    if (fd >= 0) {
        const char byte = 1;
        const auto ignored = write(fd, &byte, 1);
        (void)ignored;
    }
    errno = saved;
}

struct SignalPipe {
    int ends[2] = {-1, -1};

    bool open() {
        if (pipe2(ends, O_CLOEXEC | O_NONBLOCK) != 0) return false;
        signalOutput = ends[1];
        struct sigaction action {};
        action.sa_handler = stopSignal;
        sigemptyset(&action.sa_mask);
        // The same binary also contains the Rust runtime, whose threads can
        // receive process-directed signals on alternate signal stacks.
        action.sa_flags = SA_RESTART | SA_ONSTACK;
        return sigaction(SIGTERM, &action, nullptr) == 0 &&
            sigaction(SIGINT, &action, nullptr) == 0;
    }

    ~SignalPipe() {
        signalOutput = -1;
        for (int fd : ends) if (fd >= 0) close(fd);
    }
};

class Client final : public OpenVPNClient {
    std::vector<std::string> dnsServers;
    openvpn::Stop &shutdown;

public:
    explicit Client(openvpn::Stop &signal) : shutdown(signal) {}
    bool pause_on_connection_timeout() override { return false; }
    openvpn::Stop *get_async_stop() override { return &shutdown; }
    void acc_event(const AppCustomControlMessageEvent &) override {}
    void external_pki_cert_request(ExternalPKICertRequest &request) override { request.error = true; }
    void external_pki_sign_request(ExternalPKISignRequest &request) override { request.error = true; }

    // OpenVPN 3 hands over each transport socket before it connects. A TCP
    // tunnel asks for BBR (BBRv3 where the kernel carries it), which keeps its
    // rate on lossy links where CUBIC backs off. Without BBR the socket keeps
    // the system default; the system setting itself is left alone.
    bool socket_protect(openvpn_io::detail::socket_type socket, std::string, bool) override {
        int type = 0;
        socklen_t size = sizeof type;
        if (getsockopt(socket, SOL_SOCKET, SO_TYPE, &type, &size) == 0 && type == SOCK_STREAM) {
            constexpr char bbr[] = "bbr";
            (void)setsockopt(socket, IPPROTO_TCP, TCP_CONGESTION, bbr, sizeof bbr - 1);
        }
        return true;
    }

    void event(const Event &event) override {
        constexpr std::string_view capture = "TUN_BUILDER_CAPTURE:";
        if (event.name == "INFO_JSON" && event.info.rfind(capture, 0) == 0) {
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
            if (session.tunName != "mustela0") {
                std::cerr << "OpenVPN 3 created an unexpected tunnel interface\n";
                shutdown.stop();
                return;
            }
            std::ofstream ready(pendingPath);
            ready << "remote " << session.serverIp << '\n';
            // Riseup advertises its VPN gateway as DNS. The native DCO path
            // currently supplies the gateway but may omit a DNS capture event.
            if (dnsServers.empty() && !session.gw4.empty()) ready << session.gw4 << '\n';
            else for (const auto &server : dnsServers) ready << server << '\n';
            ready.close();
            if (!ready || std::rename(pendingPath, readyPath) != 0) shutdown.stop();
        }
        if (event.name == "DISCONNECTED" || event.fatal) std::remove(readyPath);
    }

    void log(const LogInfo &info) override { std::cerr << "OpenVPN 3: " << info.text << '\n'; }
};
}

int mustelaOpenVpn3Client() {
    // Only the privileged service may invoke this internal transport entry.
    if (geteuid() != 0) return 1;
    SignalPipe signals;
    if (!signals.open()) return 1;
    try {
        Config config;
        bool udp = true;
        bool offload = true;
        for (std::string line; std::getline(std::cin, line);) {
            if (line.starts_with("remote ") && line.ends_with(" tcp-client")) udp = false;
            // Servers that push no peer-id (VPN Gate's SoftEther) cannot use the kernel offload.
            if (line == "# mustela: no-dco") offload = false;
            config.content += line + '\n';
            if (config.content.size() > 65536) return 1;
        }
        if (stopping || config.content.empty()) return 1;
        config.guiVersion = "Mustela VPN";
        config.connTimeout = 30;
        // The ovpn kernel offload is used for UDP only.
        config.dco = udp && offload;
        config.compressionMode = "no";
        config.googleDnsFallback = false;
        config.generateTunBuilderCaptureEvent = true;
        openvpn::Stop shutdown;
        Client client(shutdown);
        const auto evaluation = client.eval_config(config);
        if (evaluation.error || !evaluation.autologin) {
            std::cerr << "OpenVPN 3 profile rejected: " << evaluation.message << '\n';
            return 1;
        }
        const std::jthread signalsWorker([&signals, &shutdown](std::stop_token stop) {
            pollfd event{signals.ends[0], POLLIN, 0};
            while (!stop.stop_requested()) {
                if (poll(&event, 1, 100) > 0 && event.revents & POLLIN) {
                    stopping = true;
                    shutdown.stop();
                    break;
                }
            }
        });
        const auto result = client.connect();
        std::remove(readyPath);
        if (result.error && !stopping)
            std::cerr << "OpenVPN 3 connection failed: " << result.status << ' ' << result.message << '\n';
        return result.error && !stopping ? 1 : 0;
    } catch (const std::exception &error) {
        std::cerr << "OpenVPN 3: " << error.what() << '\n';
        return 1;
    }
}
