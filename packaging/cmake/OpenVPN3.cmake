# OpenVPN 3 Core, built into a static library from service/openvpn3.cpp and
# linked into the Cargo-built service (service/build.rs). Riseup and VPN Gate
# use it; everything else in the service is Rust.
#
# Writes openvpn3-link-<config>.txt: the library, its dependencies and the
# platform's link flags, one linker argument per line.
# Experimental, Linux only: build OpenVPN 3 against the AWS-LC that the Rust core already
# embeds (prefixed symbols), so the service carries one TLS library and no OpenSSL.
# Needs a finished cargo build for the include directories (see OpenVPN3AwsLc.cmake):
#   -DMUSTELA_AWSLC_INCLUDE="<aws-lc-sys include>;<core out>/prefix-include" -DMUSTELA_AWSLC_PREFIX=aws_lc_0_48_0
set(MUSTELA_AWSLC_INCLUDE "" CACHE STRING "AWS-LC include directories (prefixed build) for OpenVPN 3")
set(MUSTELA_AWSLC_PREFIX "" CACHE STRING "AWS-LC symbol prefix, e.g. aws_lc_0_48_0")
if(NOT MUSTELA_AWSLC_INCLUDE)
    find_package(OpenSSL 3 REQUIRED)
endif()
find_path(ASIO_INCLUDE_DIR NAMES asio.hpp)
if(NOT ASIO_INCLUDE_DIR)
    message(FATAL_ERROR
        "OpenVPN 3 Core requires the standalone Asio headers (asio.hpp).\n"
        "  CachyOS or Arch Linux: sudo pacman -S --needed asio\n"
        "  Debian or Ubuntu: sudo apt install libasio-dev\n"
        "  Windows: vcpkg install asio\n"
        "Install the package, then rerun the build.")
endif()
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()
include(FetchContent)
# The installer can override the revision; see packaging/engines.rs.
set(MUSTELA_OPENVPN3_REV "4f3bdef73245d4ee9e8216c5d65baccc9568f6ef" CACHE STRING "OpenVPN 3 Core source revision")
# Mustela VPN defines its own target and only needs the upstream source tree.
FetchContent_Declare(openvpn3
    URL "https://github.com/OpenVPN/openvpn3/archive/${MUSTELA_OPENVPN3_REV}.tar.gz"
    SOURCE_SUBDIR mustela-source-only)
FetchContent_MakeAvailable(openvpn3)

add_library(mustela_openvpn3 STATIC service/openvpn3.cpp "${openvpn3_SOURCE_DIR}/openvpn/crypto/data_epoch.cpp")
set_target_properties(mustela_openvpn3 PROPERTIES CXX_STANDARD 20 CXX_EXTENSIONS OFF POSITION_INDEPENDENT_CODE ON)
# Riseup uses compressionMode=no, so the optional LZ4 backend is left out.
target_compile_definitions(mustela_openvpn3 PRIVATE ASIO_STANDALONE USE_ASIO USE_OPENSSL HAVE_JSONCPP)
if(WIN32)
    include("${CMAKE_CURRENT_LIST_DIR}/OpenVPN3Windows.cmake")
    find_package(jsoncpp CONFIG REQUIRED)
    # OpenVPN 3's Windows adapter code includes the TAP driver's interface header.
    find_path(TAP_WINDOWS_INCLUDE_DIR NAMES tap-windows.h REQUIRED)
    target_include_directories(mustela_openvpn3 SYSTEM PRIVATE
        "${OPENVPN3_OVERLAY_DIR}" "${ASIO_INCLUDE_DIR}" "${TAP_WINDOWS_INCLUDE_DIR}" "${openvpn3_SOURCE_DIR}")
    # Definitions from OpenVPN 3's own Windows build (cmake/findcoredeps.cmake).
    target_compile_definitions(mustela_openvpn3 PRIVATE _WIN32_WINNT=0x0600 TAP_WIN_COMPONENT_ID=tap0901
        _CRT_SECURE_NO_WARNINGS ASIO_DISABLE_LOCAL_SOCKETS NOMINMAX)
    target_compile_options(mustela_openvpn3 PRIVATE /bigobj /utf-8 /W3 /wd4200 /wd4146)
    target_link_libraries(mustela_openvpn3 PRIVATE OpenSSL::SSL OpenSSL::Crypto JsonCpp::JsonCpp)
    # JsonCpp::JsonCpp is an interface target over the real library.
    set(jsoncpp JsonCpp::JsonCpp)
    foreach(candidate IN ITEMS jsoncpp_static jsoncpp_lib)
        if(TARGET ${candidate})
            set(jsoncpp ${candidate})
            break()
        endif()
    endforeach()
    set(openvpn3_link
        "$<TARGET_LINKER_FILE:OpenSSL::SSL>" "$<TARGET_LINKER_FILE:OpenSSL::Crypto>" "$<TARGET_LINKER_FILE:${jsoncpp}>")
    foreach(library fwpuclnt iphlpapi wininet setupapi cfgmgr32 rpcrt4 wtsapi32 ws2_32 crypt32 user32 advapi32 ole32 shlwapi)
        list(APPEND openvpn3_link "${library}.lib")
    endforeach()
else()
    include("${CMAKE_CURRENT_LIST_DIR}/OpenVPN3Linux.cmake")
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(JSONCPP REQUIRED IMPORTED_TARGET jsoncpp)
    pkg_check_modules(OVPN_LIBNL REQUIRED IMPORTED_TARGET libnl-genl-3.0)
    target_include_directories(mustela_openvpn3 SYSTEM PRIVATE
        "${OPENVPN3_OVERLAY_DIR}" "${ASIO_INCLUDE_DIR}" "${openvpn3_SOURCE_DIR}")
    target_compile_definitions(mustela_openvpn3 PRIVATE ENABLE_OVPNDCO)
    if(MUSTELA_AWSLC_INCLUDE)
        include("${CMAKE_CURRENT_LIST_DIR}/OpenVPN3AwsLc.cmake")
    else()
        target_link_libraries(mustela_openvpn3 PRIVATE OpenSSL::SSL OpenSSL::Crypto)
        set(openvpn3_tls "$<TARGET_LINKER_FILE:OpenSSL::SSL>" "$<TARGET_LINKER_FILE:OpenSSL::Crypto>")
    endif()
    target_compile_options(mustela_openvpn3 PRIVATE "$<$<CONFIG:Release>:-Os;-ffunction-sections;-fdata-sections>")
    target_link_libraries(mustela_openvpn3 PRIVATE PkgConfig::JSONCPP PkgConfig::OVPN_LIBNL)
    # The service package carries its libraries in lib/ next to the executable.
    set(openvpn3_link ${openvpn3_tls}
        "$<TARGET_PROPERTY:PkgConfig::JSONCPP,INTERFACE_LINK_LIBRARIES>"
        "$<TARGET_PROPERTY:PkgConfig::OVPN_LIBNL,INTERFACE_LINK_LIBRARIES>"
        # $<COMMA>: a plain comma would end the $<JOIN> below.
        -lstdc++ "-Wl$<COMMA>-rpath$<COMMA>$ORIGIN/lib" "-Wl$<COMMA>--disable-new-dtags" "$<$<CONFIG:Release>:-Wl$<COMMA>--strip-all>")
endif()
set(OPENVPN3_LINK_FILE "${CMAKE_BINARY_DIR}/openvpn3-link-$<CONFIG>.txt")
file(GENERATE OUTPUT "${OPENVPN3_LINK_FILE}"
    CONTENT "$<TARGET_FILE:mustela_openvpn3>\n$<JOIN:${openvpn3_link},\n>\n")
