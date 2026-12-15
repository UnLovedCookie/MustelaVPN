// Windows tunnel device for the WARP CONNECT-IP transport.
//
// The transport creates a Wintun adapter named like the WireGuard one, using
// the signed wintun.dll installed next to the service executable. The service
// sets its addresses, routes and resolvers through the IP Helper API, as it
// does for WireGuard, so configure has nothing to do here.
package main

import "C"

import (
    "errors"
    "net"
    "os"
    "path/filepath"
    "sync"
    "unsafe"
    "golang.org/x/sys/windows"
    "golang.zx2c4.com/wintun"
)

const device = "MustelaVPN"
// The adapter of a MASQUE entry layer, which carries another VPN.
const layerDevice = "MustelaVPN-Entry"

// %ProgramData%\MustelaVPN\masque.json, as the service maps Linux’s state directory.
func credentials() string {
    base := os.Getenv("ProgramData")
    if !filepath.IsAbs(base) { base = `C:\ProgramData` }
    return filepath.Join(base, "MustelaVPN", "masque.json")
}

type wintunDevice struct {
    adapter *wintun.Adapter
    session wintun.Session
    closing windows.Handle
    // Readers and writers hold the lock shared; Close takes it exclusively
    // so the session ends only after they have left the ring buffers.
    lock sync.RWMutex
    closed bool
}

var errClosed = errors.New("tunnel device closed")

func openTun(name string) (packetDevice,error) {
    adapter,err:=wintun.CreateAdapter(name,"MustelaVPN",nil);if err!=nil{return nil,err}
    session,err:=adapter.StartSession(0x400000)
    if err!=nil{adapter.Close();return nil,err}
    closing,err:=windows.CreateEvent(nil,1,0,nil)
    if err!=nil{session.End();adapter.Close();return nil,err}
    return &wintunDevice{adapter:adapter,session:session,closing:closing},nil
}

func (t *wintunDevice) ReadPacket(b []byte) (int,error) {
    for {
        t.lock.RLock()
        if t.closed{t.lock.RUnlock();return 0,errClosed}
        packet,err:=t.session.ReceivePacket()
        if err==nil {
            n:=copy(b,packet)
            t.session.ReleaseReceivePacket(packet)
            t.lock.RUnlock()
            return n,nil
        }
        if err!=windows.ERROR_NO_MORE_ITEMS{t.lock.RUnlock();return 0,err}
        ready:=t.session.ReadWaitEvent()
        t.lock.RUnlock()
        windows.WaitForMultipleObjects([]windows.Handle{ready,t.closing},false,windows.INFINITE)
    }
}

func (t *wintunDevice) WritePacket(b []byte) error {
    t.lock.RLock();defer t.lock.RUnlock()
    if t.closed{return errClosed}
    packet,err:=t.session.AllocateSendPacket(len(b))
    // A full ring drops the packet, as a congested link would.
    if err==windows.ERROR_BUFFER_OVERFLOW{return nil}
    if err!=nil{return err}
    copy(packet,b)
    t.session.SendPacket(packet)
    return nil
}

func (t *wintunDevice) Close() error {
    windows.SetEvent(t.closing)
    t.lock.Lock();defer t.lock.Unlock()
    if t.closed{return nil}
    t.closed=true
    t.session.End()
    err:=t.adapter.Close()
    windows.CloseHandle(t.closing)
    return err
}

func configure(identity, string, bool) error { return nil }

// IP_UNICAST_IF from ws2ipdef.h.
const ipUnicastIf = 31

// The physical interface that reaches a peer before the tunnel routes exist.
type uplink struct { index uint32 }

func uplinkFor(peer net.IP) (uplink,error) {
    var address windows.SockaddrInet4
    copy(address.Addr[:],peer.To4())
    var index uint32
    if err:=windows.GetBestInterfaceEx(&address,&index);err!=nil{return uplink{},errors.New("no route to WARP")}
    return uplink{index},nil
}

// IP_UNICAST_IF keeps the socket on the physical interface. IPv4 takes the
// index in network byte order.
func (u uplink) bind(fd uintptr) error {
    index:=u.index
    order:=index>>24|(index>>8)&0xff00|(index<<8)&0xff0000|index<<24
    return windows.SetsockoptInt(windows.Handle(fd),windows.IPPROTO_IP,ipUnicastIf,int(order))
}

// Windows reports an ICMP unreachable for an earlier datagram as a reset on
// the next receive, which would end the QUIC connection. Turn both reports off.
func ignoreICMPErrors(fd uintptr) error {
    for _,option:=range []uint32{windows.SIO_UDP_CONNRESET,windows.SIO_UDP_NETRESET} {
        off:=uint32(0);var returned uint32
        if err:=windows.WSAIoctl(windows.Handle(fd),option,(*byte)(unsafe.Pointer(&off)),4,nil,0,&returned,nil,0);err!=nil{return err}
    }
    return nil
}

// The service cancels a pending handshake through mustela_masque_cancel.
func watchCancel(C.int, func()) func() { return func() {} }
