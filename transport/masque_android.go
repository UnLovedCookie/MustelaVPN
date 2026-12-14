//go:build android

// Android tunnel device for the WARP CONNECT-IP transport.
//
// The app's VpnService creates the interface, with WARP's addresses and
// routes, and passes its descriptor in. The outer QUIC socket is excluded
// from the VPN before the handshake, because the VPN may already be blocking
// all other traffic (the kill switch).
package main

/*
#include <stdint.h>
typedef int (*mustela_protect_fn)(int);
typedef int (*mustela_dns_fn)(const uint8_t *, int);
*/
import "C"

import (
    "context"
    "crypto/tls"
    "encoding/binary"
    "errors"
    "fmt"
    "net"
    "net/http"
    "os"
    "strings"
    "sync"
    "syscall"
    connectip "github.com/Diniboy1123/connect-ip-go"
    "github.com/quic-go/quic-go"
    "github.com/quic-go/quic-go/http3"
    "github.com/yosida95/uritemplate/v3"
    "golang.org/x/sys/unix"
)

var android struct {
    sync.Mutex
    identity string
    tunFd int
    // The tunnel's DNS address as a big-endian IPv4 value, or 0 when the
    // provider's resolvers are used and nothing is intercepted.
    dns uint32
}

func credentials() string { android.Lock(); defer android.Unlock(); return android.identity }

// Sets the identity file, the socket protector and the DNS hook. Called
// before each start.
//
//export mustela_masque_android_configure
func mustela_masque_android_configure(identity *C.char, protect C.mustela_protect_fn, dns C.mustela_dns_fn, dnsAddress C.uint32_t) {
    android.Lock(); defer android.Unlock()
    android.identity = C.GoString(identity)
    android.dns = uint32(dnsAddress)
    callbacks.protect = protect
    callbacks.dns = dns
}

// Starts a session on the VPN interface `tun`. The transport keeps its own
// duplicate of the descriptor, so the caller may close `tun` afterwards.
//
//export mustela_masque_android_start
func mustela_masque_android_start(tun C.int) *C.char {
    android.Lock(); android.tunFd = int(tun); android.Unlock()
    if err := start(-1); err != nil { return C.CString(fmt.Sprint(err)) }
    return nil
}

// 1 while a session is running. A session ends on its own when the network
// path to Cloudflare fails, and the app then starts a new one.
//
//export mustela_masque_android_active
func mustela_masque_android_active() C.int {
    state.Lock(); defer state.Unlock()
    if state.current != nil { return 1 }
    return 0
}

type androidTun struct {
    file *os.File
    dns uint32
}

func openTun() (packetDevice, error) {
    android.Lock(); tun, dns := android.tunFd, android.dns; android.Unlock()
    fd, err := unix.FcntlInt(uintptr(tun), unix.F_DUPFD_CLOEXEC, 0)
    if err != nil { return nil, err }
    // A non-blocking descriptor lets the Go poller wake a blocked read when
    // the session closes.
    if err = unix.SetNonblock(fd, true); err != nil { unix.Close(fd); return nil, err }
    return &androidTun{file: os.NewFile(uintptr(fd), "mustela-tun"), dns: dns}, nil
}

func (t *androidTun) ReadPacket(b []byte) (int, error) {
    for {
        n, err := t.file.Read(b)
        if err != nil { return 0, err }
        // One comparison per packet; only queries for the tunnel's DNS
        // address go to the resolver.
        if t.dns != 0 && n >= 20 && b[0]>>4 == 4 && binary.BigEndian.Uint32(b[16:20]) == t.dns {
            interceptDNS(b[:n])
            continue
        }
        return n, nil
    }
}

func (t *androidTun) WritePacket(b []byte) error { _, err := t.file.Write(b); return err }
func (t *androidTun) Close() error { return t.file.Close() }

// The service already set the interface's addresses and routes.
func configure(identity) error { return nil }

// The outer socket was protected before the handshake.
type uplink struct{}
func uplinkFor(net.IP) (uplink, error) { return uplink{}, nil }
func (uplink) bind(uintptr) error { return nil }
func ignoreICMPErrors(uintptr) error { return nil }

// Android cancels through mustela_masque_cancel instead of a request socket.
func watchCancel(C.int, func()) func() { return func() {} }

var errProtect = errors.New("Android refused to exclude the MASQUE socket from the VPN")

func protectedUDP() (*net.UDPConn, error) {
    config := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
        var refused bool
        if err := raw.Control(func(fd uintptr) { refused = !protectSocket(fd) }); err != nil { return err }
        if refused { return errProtect }
        return nil
    }}
    conn, err := config.ListenPacket(context.Background(), "udp4", "0.0.0.0:0")
    if err != nil { return nil, err }
    return conn.(*net.UDPConn), nil
}

// usque's api.ConnectTunnel over a protected socket. It follows usque
// v4.2.1's connectTunnelHTTP3, including its single retry.
func connectTunnel(ctx context.Context, tlsConfig *tls.Config, quicConfig *quic.Config, endpoint *net.UDPAddr) (*net.UDPConn, *http3.Transport, *connectip.Conn, *http.Response, error) {
    template := uritemplate.MustNew("https://cloudflareaccess.com")
    headers := http.Header{"User-Agent": []string{""}}
    var last error
    for attempt := 0; attempt < 2; attempt++ {
        udp, err := protectedUDP()
        if err != nil { return nil, nil, nil, nil, err }
        // Without a 20-byte connection ID Cloudflare occasionally closes
        // the connection with PROTOCOL_VIOLATION.
        transport := &quic.Transport{Conn: udp, ConnectionIDLength: 20}
        conn, err := transport.Dial(ctx, endpoint, tlsConfig, quicConfig)
        if err != nil { udp.Close(); return nil, nil, nil, nil, err }
        h3 := &http3.Transport{EnableDatagrams: true, AdditionalSettings: map[uint64]uint64{0x276: 1}, DisableCompression: true}
        ip, rsp, err := connectip.Dial(ctx, h3.NewClientConn(conn), template, "cf-connect-ip", headers, true)
        if err == nil { return udp, h3, ip, rsp, nil }
        h3.Close(); conn.CloseWithError(0, "connect-ip dial failed"); udp.Close()
        if strings.Contains(err.Error(), "tls: access denied") {
            return nil, nil, nil, nil, errors.New("Cloudflare refused the saved MASQUE identity")
        }
        last = err
        if !(strings.Contains(err.Error(), "failed to read response") && strings.Contains(err.Error(), "PROTOCOL_VIOLATION")) { break }
    }
    return nil, nil, nil, nil, fmt.Errorf("failed to dial connect-ip: %w", last)
}
