# Include overlays for OpenVPN 3 Core on Windows. The Linux ovpn kernel patch
# and OpenSSL 4 overlay (OpenVPN3Linux.cmake) do not apply: Windows uses Wintun and OpenSSL 3.
# The service applies the tunnel's DNS itself (core/src/sys/windows/dns.rs).
# With no pushed DNS server, OpenVPN 3 would still write NRPT and DNS client
# settings and run ipconfig /flushdns. Each change makes Windows reread the
# hosts file, which stalls every lookup for seconds when the file is large,
# so skip that block in an include overlay of the header.
set(OPENVPN3_OVERLAY_DIR "${CMAKE_CURRENT_BINARY_DIR}/openvpn3-windows")
set(tunsetup_header "openvpn/tun/win/client/tunsetup.hpp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${openvpn3_SOURCE_DIR}/${tunsetup_header}")
file(READ "${openvpn3_SOURCE_DIR}/${tunsetup_header}" contents)
set(dns_branch "            if (!pull.dns_options.from_dhcp_options)\n")
string(FIND "${contents}" "${dns_branch}" dns_branch_at)
if(dns_branch_at EQUAL -1)
    message(FATAL_ERROR "OpenVPN 3's ${tunsetup_header} changed; update the DNS overlay in OpenVPN3Windows.cmake.")
endif()
string(REPLACE "${dns_branch}" "            if (pull.dns_options.servers.empty())\n            {\n            }\n            else if (!pull.dns_options.from_dhcp_options)\n"
    contents "${contents}")
file(WRITE "${OPENVPN3_OVERLAY_DIR}/${tunsetup_header}" "${contents}")
