# Lets Mustela's speed test run OpenVPN 3 without a tunnel adapter (see
# service/openvpn3_speed.hpp). OpenVPN 3's own hook, OPENVPN_EXTERNAL_TUN_FACTORY,
# is chosen when compiling and turns off every other tun, the kernel offload included,
# so an include overlay asks for the test's tun first and otherwise changes nothing.
# The desktop and Android builds both include this, after they set OPENVPN3_OVERLAY_DIR.
set(options_header "openvpn/client/cliopt.hpp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${openvpn3_SOURCE_DIR}/${options_header}")
file(READ "${openvpn3_SOURCE_DIR}/${options_header}" contents)
set(tun_choice "        // initialize tun/tap\n        if (dco)\n")
string(FIND "${contents}" "${tun_choice}" tun_choice_at)
string(FIND "${contents}" "\nnamespace openvpn {\n" namespace_at)
if(tun_choice_at EQUAL -1 OR namespace_at EQUAL -1)
    message(FATAL_ERROR "OpenVPN 3's ${options_header} changed; update the overlay in OpenVPN3SpeedTun.cmake.")
endif()
string(REPLACE "${tun_choice}"
    "        // Mustela VPN: a speed test's tun, on the thread that runs one.\n        if (TunClientFactory *speed_tun = mustela_speed_tun(frame))\n            tun_factory.reset(speed_tun);\n        else if (dco)\n"
    contents "${contents}")
string(REPLACE "\nnamespace openvpn {\n" "\nnamespace openvpn {\nTunClientFactory *mustela_speed_tun(const Frame::Ptr &frame);\n"
    contents "${contents}")
file(CONFIGURE OUTPUT "${OPENVPN3_OVERLAY_DIR}/${options_header}" CONTENT "${contents}" @ONLY)
