// WARP CONNECT-IP transport linked into the Mustela VPN service. The tunnel
// device and the outer socket's interface binding are platform specific:
// see masque_linux.go and masque_windows.go.
package main

/*
#include <stdlib.h>
*/
import "C"

import (
    "context"
    "crypto/ecdsa"
    "crypto/rand"
    "crypto/x509"
    "encoding/json"
    "encoding/pem"
    "errors"
    "fmt"
    "math/big"
    "net"
    "os"
    "sync"
    "time"
    "unsafe"
    "github.com/Diniboy1123/usque/api"
    "github.com/quic-go/quic-go"
)

type identity struct { Secret []byte; Pin, Endpoint, IPv4, IPv6 string }

// packetDevice is the tunnel device: one IP packet per read or write.
type packetDevice interface {
    ReadPacket([]byte) (int, error)
    WritePacket([]byte) error
    Close() error
}

func loadIdentity() (identity,error) {
    var id identity
    data, err := os.ReadFile(credentials())
    if err != nil { return id, err }
    err = json.Unmarshal(data, &id)
    return id, err
}

//export mustela_masque_endpoint
func mustela_masque_endpoint() *C.char {
    id,err:=loadIdentity(); if err!=nil {return C.CString("error: "+err.Error())}
    return C.CString(net.JoinHostPort(id.Endpoint,"443"))
}

type session struct { close func(); done chan struct{} }
var state struct {sync.Mutex; current *session}
// The cancel function of a handshake in progress, so the service can abandon it.
var pending struct {sync.Mutex; cancel context.CancelFunc}

// start connects and creates the tunnel adapter: the full tunnel, or with
// layer set, an entry layer on its own adapter that carries another VPN.
func start(fd C.int, layer bool) error {
    state.Lock();defer state.Unlock()
    if state.current!=nil{return errors.New("MASQUE is already active")}
    id,err:=loadIdentity();if err!=nil{return err}
    key,err:=x509.ParseECPrivateKey(id.Secret);if err!=nil{return fmt.Errorf("MASQUE client private key: %w", err)}
    block,_:=pem.Decode([]byte(id.Pin));if block==nil{return errors.New("invalid Cloudflare key pin")}
    parsed,err:=x509.ParsePKIXPublicKey(block.Bytes);if err!=nil{return fmt.Errorf("MASQUE Cloudflare peer key: %w", err)}
    pin,ok:=parsed.(*ecdsa.PublicKey);if !ok{return errors.New("invalid Cloudflare peer key type")}
    now:=time.Now()
    template:=&x509.Certificate{SerialNumber:big.NewInt(now.UnixNano()),NotBefore:now.Add(-time.Minute),NotAfter:now.Add(24*time.Hour)}
    der,err:=x509.CreateCertificate(rand.Reader,template,template,&key.PublicKey,key);if err!=nil{return err}
    tlsConfig,err:=api.PrepareTlsConfig(key,pin,[][]byte{der},"consumer-masque.cloudflareclient.com",false);if err!=nil{return err}
    peer:=net.ParseIP(id.Endpoint).To4()
    if peer==nil{return errors.New("invalid transport address")}
    uplink,err:=uplinkFor(peer);if err!=nil{return err}
    ctx,cancel:=context.WithCancel(context.Background())
    handshakeTimer:=time.AfterFunc(12*time.Second,cancel)
    pending.Lock();pending.cancel=cancel;pending.Unlock()
    defer func(){pending.Lock();pending.cancel=nil;pending.Unlock()}()
    if fd >= 0 { defer watchCancel(fd, cancel)() }
    udp,tr,tunnel,rsp,err:=api.ConnectTunnel(ctx,tlsConfig,&quic.Config{EnableDatagrams:true,KeepAlivePeriod:25*time.Second},"https://cloudflareaccess.com",&net.UDPAddr{IP:peer,Port:443},false)
    handshakeTimer.Stop()
    keep:=false
    defer func(){if !keep {cancel();if udp!=nil{udp.Close()};if tunnel!=nil{tunnel.Close()};if tr!=nil{tr.Close()}}}()
    if err!=nil{return err};if rsp==nil || rsp.StatusCode!=200{return errors.New("WARP rejected CONNECT-IP")}
    // Keep outer QUIC packets on the original interface after installing full-tunnel routes.
    raw,err:=udp.SyscallConn();if err!=nil{return err}
    var bindErr error
    if err=raw.Control(func(fd uintptr){bindErr=uplink.bind(fd);if bindErr==nil{bindErr=ignoreICMPErrors(fd)}});err!=nil{return err}
    if bindErr!=nil{return bindErr}
    name:=device
    if layer {name=layerDevice}
    tun,err:=openTun(name);if err!=nil{return err}
    if err=configure(id,name,layer);err!=nil{tun.Close();return err}
    var once sync.Once
    sess:=&session{done:make(chan struct{})}
    sess.close=func(){once.Do(func(){cancel();udp.Close();tun.Close();tunnel.Close();tr.Close()})}
    state.current=sess;keep=true
    var pumps sync.WaitGroup;pumps.Add(2)
    go func(){defer pumps.Done();defer sess.close();b:=make([]byte,65535)
        for {n,e:=tun.ReadPacket(b);if e!=nil{return};reply,e:=tunnel.WritePacket(b[:n]);if e!=nil{return};if len(reply)>0{if e=tun.WritePacket(reply);e!=nil{return}}}
    }()
    go func(){defer pumps.Done();defer sess.close();b:=make([]byte,65535)
        for {n,e:=tunnel.ReadPacket(b,true);if e!=nil{return};if e=tun.WritePacket(b[:n]);e!=nil{return}}
    }()
    go func(){pumps.Wait();state.Lock();if state.current==sess{state.current=nil};state.Unlock();close(sess.done)}()
    return nil
}

//export mustela_masque_start
func mustela_masque_start(fd C.int, layer C.int) *C.char {
    if err:=start(fd,layer!=0);err!=nil{return C.CString(fmt.Sprint(err))};return nil
}

//export mustela_masque_cancel
func mustela_masque_cancel(){
    pending.Lock();defer pending.Unlock()
    if pending.cancel!=nil{pending.cancel()}
}

//export mustela_masque_stop
func mustela_masque_stop(){
    state.Lock();sess:=state.current;state.Unlock()
    if sess!=nil{sess.close();<-sess.done}
}

// Frees a string returned by this library. Windows loads the library as a
// DLL with its own C runtime, so the caller cannot use its own free.
//export mustela_transport_free
func mustela_transport_free(p *C.char){C.free(unsafe.Pointer(p))}

func main(){}
