//go:build !android

package main

import (
    "context"
    "crypto/tls"
    "net"
    "net/http"
    connectip "github.com/Diniboy1123/connect-ip-go"
    "github.com/Diniboy1123/usque/api"
    "github.com/quic-go/quic-go"
    "github.com/quic-go/quic-go/http3"
)

// The desktop service binds the outer socket to the physical interface after
// the handshake, so usque can create it.
func connectTunnel(ctx context.Context, tlsConfig *tls.Config, quicConfig *quic.Config, endpoint *net.UDPAddr) (*net.UDPConn, *http3.Transport, *connectip.Conn, *http.Response, error) {
    return api.ConnectTunnel(ctx, tlsConfig, quicConfig, "https://cloudflareaccess.com", endpoint, false)
}
