//go:build linux && !android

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

func credentials() string { return "/usr/local/mustela/state/masque.json" }

type tunFile struct { *os.File }
func (t tunFile) ReadPacket(b []byte) (int, error) { return t.Read(b) }
func (t tunFile) WritePacket(b []byte) error { _, err := t.Write(b); return err }

func openTun() (packetDevice,error) {
    req,err:=unix.NewIfreq(device); if err!=nil{return nil,err}
    req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
    fd,err:=unix.Open("/dev/net/tun",unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC,0)
    if err!=nil{return nil,err}
    if err=unix.IoctlIfreq(fd,unix.TUNSETIFF,req);err!=nil {unix.Close(fd);return nil,err}
    return tunFile{os.NewFile(uintptr(fd),device)},nil
}

func configure(id identity) error {
    link,err:=netlink.LinkByName(device); if err!=nil{return err}
    if err=netlink.LinkSetMTU(link,1280);err!=nil{return err}
    for _,cidr:=range []string{id.IPv4+"/32",id.IPv6+"/128"} {
        addr,err:=netlink.ParseAddr(cidr);if err!=nil{return err}
        if addr.IP.To4()==nil {addr.Flags=unix.IFA_F_NODAD}
        if err=netlink.AddrAdd(link,addr);err!=nil{return err}
    }
    if err=netlink.LinkSetUp(link);err!=nil{return err}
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

func (u uplink) bind(fd uintptr) error { return unix.BindToDevice(int(fd),u.name) }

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
