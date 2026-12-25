// OpenVPN 3 without a tunnel adapter, for Automatic's speed test of Riseup.
// Packets from the server go to a callback and packets for it come from
// mustela_openvpn3_speed_send, so nothing changes on the system. The desktop
// service (openvpn3.cpp) and Android (android/native/openvpn/client.cpp) both
// include this after <client/ovpncli.cpp>. Rust side: core/src/auto/openvpn_speed.rs.
#pragma once
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

// Mirrors `Calls` in openvpn_speed.rs. All are called on the thread that runs the test.
struct MustelaSpeedCalls {
    void *context;
    // Prepares a transport socket before it connects; 0 refuses it.
    int (*protect)(void *context, std::intptr_t socket);
    // The tunnel is up, with this IPv4 address.
    void (*up)(void *context, const char *address);
    // An IP packet that came out of the tunnel.
    void (*packet)(void *context, const std::uint8_t *data, std::size_t length);
    void (*log)(void *context, const char *text);
};

namespace mustela_speed {
using namespace openvpn;

class Tun;
struct Test {
    const MustelaSpeedCalls calls;
    Stop stop;
    // Guards what other threads reach: the tun that is up and the packets for it.
    std::mutex lock;
    Tun *tun = nullptr;
    std::vector<std::vector<std::uint8_t>> queue;
};

// The test this thread runs. Null on every other thread, where OpenVPN 3 uses its usual tun.
thread_local Test *current = nullptr;

class Tun final : public TunClient {
    Test &test;
    openvpn_io::io_context &io;
    TunClientParent &parent;
    Frame::Ptr frame;
    std::string address;

    // Sends what is queued, on the test's thread.
    static void drain(Test &test) {
        std::vector<std::vector<std::uint8_t>> packets;
        {
            std::lock_guard guard(test.lock);
            packets.swap(test.queue);
        }
        for (const auto &packet : packets) {
            // Only this thread changes `tun`, and sending can close it.
            Tun *tun = test.tun;
            if (!tun) return;
            BufferAllocated buffer;
            tun->frame->prepare(Frame::READ_TUN, buffer);
            if (packet.empty() || packet.size() > buffer.remaining()) continue;
            buffer.write(packet.data(), packet.size());
            tun->parent.tun_recv(buffer);
        }
    }

  public:
    Tun(Test &owner, openvpn_io::io_context &context, TunClientParent &client, Frame::Ptr buffers)
        : test(owner), io(context), parent(client), frame(std::move(buffers)) {}
    ~Tun() override { stop(); }

    void tun_start(const OptionList &options, TransportClient &, CryptoDCSettings &) override {
        try {
            address = IPv4::Addr::from_string(options.get("ifconfig").get(1, 256), "ifconfig").to_string();
        } catch (const std::exception &error) {
            parent.tun_error(openvpn::Error::TUN_SETUP_FAILED, error.what());
            return;
        }
        {
            std::lock_guard guard(test.lock);
            test.tun = this;
        }
        parent.tun_connected();
    }
    void stop() override {
        std::lock_guard guard(test.lock);
        if (test.tun == this) test.tun = nullptr;
    }
    void set_disconnect() override {}
    bool tun_send(BufferAllocated &packet) override {
        test.calls.packet(test.calls.context, packet.c_data(), packet.size());
        return true;
    }
    std::string tun_name() const override { return "the speed test"; }
    std::string vpn_ip4() const override { return address; }
    std::string vpn_ip6() const override { return {}; }
    int vpn_mtu() const override { return 0; }

    static void send(Test &test, const std::uint8_t *data, std::size_t length) {
        std::lock_guard guard(test.lock);
        if (!test.tun) return;
        test.queue.emplace_back(data, data + length);
        if (test.queue.size() == 1) openvpn_io::post(test.tun->io, [&test] { drain(test); });
    }
};

struct Factory final : TunClientFactory {
    Test &test;
    Frame::Ptr frame;
    Factory(Test &owner, Frame::Ptr buffers) : test(owner), frame(std::move(buffers)) {}
    TunClient::Ptr new_tun_client_obj(openvpn_io::io_context &io, TunClientParent &parent, TransportClient *) override {
        return new Tun(test, io, parent, frame);
    }
    bool supports_epoch_data() override { return true; }
};

class Client final : public ClientAPI::OpenVPNClient {
    Test &test;

    Stop *get_async_stop() override { return &test.stop; }
    bool pause_on_connection_timeout() override { return false; }
    void acc_event(const ClientAPI::AppCustomControlMessageEvent &) override {}
    void external_pki_cert_request(ClientAPI::ExternalPKICertRequest &request) override { request.error = true; }
    void external_pki_sign_request(ClientAPI::ExternalPKISignRequest &request) override { request.error = true; }
    bool socket_protect(openvpn_io::detail::socket_type socket, std::string, bool) override {
        return test.calls.protect(test.calls.context, static_cast<std::intptr_t>(socket)) != 0;
    }
    void log(const ClientAPI::LogInfo &info) override { test.calls.log(test.calls.context, info.text.c_str()); }
    void event(const ClientAPI::Event &event) override {
        test.calls.log(test.calls.context, (event.name + ": " + event.info).c_str());
        // The data channel carries packets from here on, not from tun_start.
        if (event.name == "CONNECTED") test.calls.up(test.calls.context, connection_info().vpnIp4.c_str());
        // A speed across a lost connection means nothing.
        if (event.name == "RECONNECTING") test.stop.stop();
    }

  public:
    explicit Client(Test &owner) : test(owner) {}
};
} // namespace mustela_speed

namespace openvpn {
// Asked for by the overlay that packaging/cmake/OpenVPN3SpeedTun.cmake writes.
TunClientFactory *mustela_speed_tun(const Frame::Ptr &frame) {
    using namespace mustela_speed;
    return current ? new Factory(*current, frame) : nullptr;
}
} // namespace openvpn

extern "C" {
// A test, or null without memory. Free it once mustela_openvpn3_speed_run has returned.
void *mustela_openvpn3_speed_new(const MustelaSpeedCalls *calls) noexcept {
    try { return new mustela_speed::Test{*calls}; } catch (const std::exception &) { return nullptr; }
}
void mustela_openvpn3_speed_free(void *test) noexcept { delete static_cast<mustela_speed::Test *>(test); }

// Connects with `profile` and blocks until the test is stopped, the session ends or
// `seconds` pass without a connection.
void mustela_openvpn3_speed_run(void *pointer, const char *profile, int seconds) noexcept {
    auto &test = *static_cast<mustela_speed::Test *>(pointer);
    const auto log = [&test](const std::string &text) { test.calls.log(test.calls.context, text.c_str()); };
    mustela_speed::current = &test;
    try {
        openvpn::ClientAPI::Config config;
        config.content = profile;
        config.connTimeout = seconds;
        config.compressionMode = "no";
        config.googleDnsFallback = false;
        config.dco = false;
        mustela_speed::Client client(test);
        const auto evaluation = client.eval_config(config);
        if (evaluation.error || !evaluation.autologin) {
            log("profile rejected: " + evaluation.message);
        } else if (const auto status = client.connect(); status.error) {
            log("connection failed: " + status.status + ' ' + status.message);
        }
    } catch (const std::exception &error) {
        log(error.what());
    }
    mustela_speed::current = nullptr;
}

// Both work from any thread until the test is freed.
void mustela_openvpn3_speed_send(void *test, const std::uint8_t *data, std::size_t length) noexcept {
    try { mustela_speed::Tun::send(*static_cast<mustela_speed::Test *>(test), data, length); } catch (const std::exception &) {}
}
void mustela_openvpn3_speed_stop(void *test) noexcept {
    try { static_cast<mustela_speed::Test *>(test)->stop.stop(); } catch (const std::exception &) {}
}
}
