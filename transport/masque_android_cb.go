//go:build android

package main

/*
#include <stdint.h>
typedef int (*mustela_protect_fn)(int);
typedef int (*mustela_dns_fn)(const uint8_t *, int);
static int mustela_call_protect(mustela_protect_fn f, int fd) { return f != 0 && f(fd); }
static int mustela_call_dns(mustela_dns_fn f, const uint8_t *packet, int length) { return f != 0 && f(packet, length); }
*/
import "C"

import "unsafe"

// Callbacks into the app's Rust library, set by mustela_masque_android_configure.
var callbacks struct {
    protect C.mustela_protect_fn
    dns C.mustela_dns_fn
}

func protectSocket(fd uintptr) bool { return C.mustela_call_protect(callbacks.protect, C.int(fd)) != 0 }

// Hands a packet for the tunnel's own DNS address to the resolver. True
// when the resolver consumed it.
func interceptDNS(packet []byte) bool {
    return C.mustela_call_dns(callbacks.dns, (*C.uint8_t)(unsafe.Pointer(&packet[0])), C.int(len(packet))) != 0
}
