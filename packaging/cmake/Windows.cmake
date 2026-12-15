# Windows build: the egui desktop app and the service, as on Linux.
#
# Windows ships the WireGuard providers (Cloudflare WARP and Proton VPN) on
# GotaTun with Wintun, WARP MASQUE in the Go transport (mustela-transport.dll
# next to the executables), and Riseup on OpenVPN 3 Core with Wintun.
#
# OpenVPN 3 needs Asio, JsonCpp and OpenSSL. The supported setup is vcpkg
# with the static, dynamic-CRT triplet:
#   vcpkg install asio jsoncpp openssl tap-windows6 --triplet x64-windows-static-md
#   cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake
#         -DVCPKG_TARGET_TRIPLET=x64-windows-static-md
if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "Mustela VPN for Windows requires a 64-bit build.")
endif()
include(packaging/cmake/RustCore.cmake)
include(packaging/cmake/GoTransport.cmake)

# OpenVPN 3 Core, the same release as on Linux. The Linux ovpn kernel patch
# and OpenSSL 4 overlay do not apply: Windows uses Wintun and OpenSSL 3.
find_package(OpenSSL 3 REQUIRED)
find_package(jsoncpp CONFIG REQUIRED)
find_path(ASIO_INCLUDE_DIR NAMES asio.hpp REQUIRED)
# OpenVPN 3's Windows adapter code includes the TAP driver's interface header.
find_path(TAP_WINDOWS_INCLUDE_DIR NAMES tap-windows.h REQUIRED)
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()
include(FetchContent)
set(MUSTELA_OPENVPN3_REV "4f3bdef73245d4ee9e8216c5d65baccc9568f6ef" CACHE STRING "OpenVPN 3 Core source revision")
FetchContent_Declare(openvpn3
    URL "https://github.com/OpenVPN/openvpn3/archive/${MUSTELA_OPENVPN3_REV}.tar.gz"
    SOURCE_SUBDIR mustela-source-only)
FetchContent_MakeAvailable(openvpn3)
# The service applies the tunnel's DNS itself (core/src/sys/windows/dns.rs).
# With no pushed DNS server, OpenVPN 3 would still write NRPT and DNS client
# settings and run ipconfig /flushdns. Each change makes Windows reread the
# hosts file, which stalls every lookup for seconds when the file is large,
# so skip that block in an include overlay of the header.
set(OPENVPN3_WINDOWS_DIR "${CMAKE_CURRENT_BINARY_DIR}/openvpn3-windows")
set(tunsetup_header "openvpn/tun/win/client/tunsetup.hpp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${openvpn3_SOURCE_DIR}/${tunsetup_header}")
file(READ "${openvpn3_SOURCE_DIR}/${tunsetup_header}" contents)
set(dns_branch "            if (!pull.dns_options.from_dhcp_options)\n")
string(FIND "${contents}" "${dns_branch}" dns_branch_at)
if(dns_branch_at EQUAL -1)
    message(FATAL_ERROR "OpenVPN 3's ${tunsetup_header} changed; update the DNS overlay in Windows.cmake.")
endif()
string(REPLACE "${dns_branch}" "            if (pull.dns_options.servers.empty())\n            {\n            }\n            else if (!pull.dns_options.from_dhcp_options)\n"
    contents "${contents}")
file(WRITE "${OPENVPN3_WINDOWS_DIR}/${tunsetup_header}" "${contents}")
add_library(mustela_openvpn3 STATIC ui/openvpn3_windows.cpp "${openvpn3_SOURCE_DIR}/openvpn/crypto/data_epoch.cpp")
set_target_properties(mustela_openvpn3 PROPERTIES CXX_STANDARD 20 CXX_EXTENSIONS OFF)
target_include_directories(mustela_openvpn3 SYSTEM PRIVATE "${OPENVPN3_WINDOWS_DIR}" "${ASIO_INCLUDE_DIR}" "${TAP_WINDOWS_INCLUDE_DIR}" "${openvpn3_SOURCE_DIR}")
# Definitions from OpenVPN 3's own Windows build (cmake/findcoredeps.cmake).
# Riseup uses compressionMode=no, so the optional LZ4 backend is left out.
target_compile_definitions(mustela_openvpn3 PRIVATE ASIO_STANDALONE USE_ASIO USE_OPENSSL HAVE_JSONCPP
    _WIN32_WINNT=0x0600 TAP_WIN_COMPONENT_ID=tap0901 _CRT_SECURE_NO_WARNINGS ASIO_DISABLE_LOCAL_SOCKETS NOMINMAX)
target_compile_options(mustela_openvpn3 PRIVATE /bigobj /utf-8 /W3 /wd4200 /wd4146)
target_link_libraries(mustela_openvpn3 PRIVATE OpenSSL::SSL OpenSSL::Crypto JsonCpp::JsonCpp
    fwpuclnt iphlpapi wininet setupapi cfgmgr32 rpcrt4 wtsapi32 ws2_32 crypt32 user32 advapi32 ole32 shlwapi)
file(STRINGS "${openvpn3_SOURCE_DIR}/openvpn/common/version.hpp" OPENVPN3_VERSION_LINE REGEX "^#define OPENVPN_VERSION ")
string(REGEX MATCH "[0-9]+\\.[0-9]+(\\.[0-9]+)?" OPENVPN3_VERSION "${OPENVPN3_VERSION_LINE}")

file(STRINGS "${CMAKE_SOURCE_DIR}/transport/go.mod" USQUE_RELEASE REGEX "^// usque release ")
string(REPLACE "// usque release " "" USQUE_VERSION "${USQUE_RELEASE}")
set(MUSTELA_USQUE_TAG "${USQUE_VERSION}" CACHE STRING "usque release tag")

# The desktop app (ui/), built by Cargo. It embeds packaging/windows/mustela.rc.
include(packaging/cmake/Desktop.cmake)
# System libraries used by the Rust standard library, windows-sys and AWS-LC.
# The Rust core checks Riseup credentials with the same OpenSSL libcrypto.
set(MUSTELA_WINDOWS_LIBRARIES ws2_32 userenv bcrypt ntdll advapi32 iphlpapi fwpuclnt ole32 oleaut32
    shell32 crypt32 secur32 ncrypt rpcrt4 synchronization)

# The service, from the same entry point as on Linux. It also runs the
# OpenVPN 3 client and loads mustela-transport.dll from its own folder.
# The kill switch admits service connections by this executable's path.
add_executable(mustela-service ui/service_main.cpp)
target_compile_definitions(mustela-service PRIVATE UNICODE _UNICODE NOMINMAX MUSTELA_VERSION="${PROJECT_VERSION}")
if(MSVC)
    target_compile_options(mustela-service PRIVATE /W3 /utf-8)
endif()
target_link_libraries(mustela-service PRIVATE mustela_core mustela_openvpn3 OpenSSL::Crypto ${MUSTELA_WINDOWS_LIBRARIES})
add_dependencies(mustela-service masque_archive)
install(PROGRAMS "${DESKTOP_OUTPUT}" DESTINATION .)
install(TARGETS mustela-service RUNTIME DESTINATION .)
install(FILES "${MASQUE_LIBRARY}" DESTINATION .)
# A clean Windows has no Visual C++ runtime, so install it next to the app.
set(CMAKE_INSTALL_SYSTEM_RUNTIME_DESTINATION .)
include(InstallRequiredSystemLibraries)
set(MUSTELA_WINTUN_DLL "" CACHE FILEPATH "Signed wintun.dll (amd64) from https://www.wintun.net")
if(MUSTELA_WINTUN_DLL)
    install(FILES "${MUSTELA_WINTUN_DLL}" DESTINATION .)
endif()
