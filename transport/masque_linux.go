// Linux tunnel device, addresses and routes for the WARP CONNECT-IP transport.
package main

import "C"

import (
    "errors"
    "net"
    "os"
    "time"
    "github.com/vishvananda/netlink"
    "golang.org/x/sys/unix"
)

const device = "mustela0"
// The adapter of a MASQUE entry layer, which carries another VPN.
const layerDevice = "mustela1"
// The service's routing mark: a WireGuard tunnel's policy rules leave marked
// packets alone. It is set after the handshake, so the kill switch admits the
// layer's server by socket owner (root) rather than by mark.
const serviceMark = 42427

func credentials() string { return "/usr/local/mustela/state/masque.json" }

type tunFile struct { *os.File }
func (t tunFile) ReadPacket(b []byte) (int, error) { return t.Read(b) }
func (t tunFile) WritePacket(b []byte) error { _, err := t.Write(b); return err }

func openTun(name string) (packetDevice,error) {
    req,err:=unix.NewIfreq(name); if err!=nil{return nil,err}
    req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
    fd,err:=unix.Open("/dev/net/tun",unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC,0)
    if err!=nil{return nil,err}
    if err=unix.IoctlIfreq(fd,unix.TUNSETIFF,req);err!=nil {unix.Close(fd);return nil,err}
    return tunFile{os.NewFile(uintptr(fd),name)},nil
}

// An entry layer gets no routes here: the service routes only the next
// VPN's servers to it.
func configure(id identity, name string, layer bool) error {
    link,err:=netlink.LinkByName(name); if err!=nil{return err}
    if err=netlink.LinkSetMTU(link,1280);err!=nil{return err}
    for _,cidr:=range []string{id.IPv4+"/32",id.IPv6+"/128"} {
        addr,err:=netlink.ParseAddr(cidr);if err!=nil{return err}
        if addr.IP.To4()==nil {addr.Flags=unix.IFA_F_NODAD}
        if err=netlink.AddrAdd(link,addr);err!=nil{return err}
    }
    if err=netlink.LinkSetUp(link);err!=nil{return err}
    if layer {return nil}
    for _,cidr:=range []string{"0.0.0.0/1","128.0.0.0/1","::/1","8000::/1"} {
        _,dst,_:=net.ParseCIDR(cidr)
        if err=netlink.RouteAdd(&netlink.Route{LinkIndex:link.Attrs().Index,Dst:dst});err!=nil{return err}
    }
    return nil
}

// The physical link that reaches a peer before the tunnel routes exist.
type uplink struct { name string }

func uplinkFor(peer net.IP) (uplink,error) {
    routes,err:=netlink.RouteGet(peer);if err!=nil || len(routes)==0{return uplink{},errors.New("no route to WARP")}
    physical,err:=netlink.LinkByIndex(routes[0].LinkIndex);if err!=nil{return uplink{},err}
    return uplink{physical.Attrs().Name},nil
}

func (u uplink) bind(fd uintptr) error {
    if err:=unix.SetsockoptInt(int(fd),unix.SOL_SOCKET,unix.SO_MARK,serviceMark);err!=nil{return err}
    return unix.BindToDevice(int(fd),u.name)
}

// Linux reports ICMP errors only on connected sockets that ask for them.
func ignoreICMPErrors(uintptr) error { return nil }

// Cancels the handshake when the desktop request that started it goes away.
// The returned function stops watching.
func watchCancel(fd C.int, cancel func()) func() {
    stopWatching, finished := make(chan struct{}), make(chan struct{})
    go func() {
        defer close(finished)
        ticker := time.NewTicker(80*time.Millisecond)
        defer ticker.Stop()
        for {
            select {
            case <-stopWatching: return
            case <-ticker.C:
                poll := []unix.PollFd{{Fd:int32(fd)}}
                if n,_ := unix.Poll(poll,0); n>0 && poll[0].Revents & (unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
                    cancel()
                    return
                }
            }
        }
    }()
    return func() { close(stopWatching); <-finished }
}
