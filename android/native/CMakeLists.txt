# libmustela.so for one Android ABI: the Rust library (src/, with MASQUE
# in Rust as on the desktop) and OpenVPN 3 Core with OpenSSL
# (openvpn/client.cpp). Gradle runs this once per ABI with the NDK's
# toolchain file (see app/build.gradle.kts).
#
# Every download is pinned: OpenSSL by SHA-256, OpenVPN 3 Core and Asio by
# commit. Cargo resolves crates as the desktop build does.
cmake_minimum_required(VERSION 3.22.1)
project(MustelaAndroid LANGUAGES C CXX)

if(NOT ANDROID)
    message(FATAL_ERROR "Build this project through Gradle (android/), which supplies the NDK toolchain.")
endif()

set(MUSTELA_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../..")
cmake_path(NORMAL_PATH MUSTELA_ROOT)

# Target names for each ABI: Rust, OpenSSL and the NDK's clang wrappers.
if(ANDROID_ABI STREQUAL "arm64-v8a")
    set(RUST_TARGET aarch64-linux-android)
    set(OPENSSL_TARGET android-arm64)
    set(CLANG_TRIPLE aarch64-linux-android)
elseif(ANDROID_ABI STREQUAL "armeabi-v7a")
    set(RUST_TARGET armv7-linux-androideabi)
    set(OPENSSL_TARGET android-arm)
    set(CLANG_TRIPLE armv7a-linux-androideabi)
elseif(ANDROID_ABI STREQUAL "x86_64")
    set(RUST_TARGET x86_64-linux-android)
    set(OPENSSL_TARGET android-x86_64)
    set(CLANG_TRIPLE x86_64-linux-android)
elseif(ANDROID_ABI STREQUAL "x86")
    set(RUST_TARGET i686-linux-android)
    set(OPENSSL_TARGET android-x86)
    set(CLANG_TRIPLE i686-linux-android)
else()
    message(FATAL_ERROR "Unsupported Android ABI: ${ANDROID_ABI}")
endif()

if(ANDROID_PLATFORM_LEVEL)
    set(API_LEVEL "${ANDROID_PLATFORM_LEVEL}")
else()
    string(REGEX MATCH "[0-9]+" API_LEVEL "${ANDROID_PLATFORM}")
endif()
get_filename_component(NDK_BIN "${CMAKE_C_COMPILER}" DIRECTORY)
set(NDK_CC "${NDK_BIN}/${CLANG_TRIPLE}${API_LEVEL}-clang")
set(NDK_CXX "${NDK_BIN}/${CLANG_TRIPLE}${API_LEVEL}-clang++")
set(NDK_AR "${NDK_BIN}/llvm-ar")
foreach(tool NDK_CC NDK_CXX NDK_AR)
    if(NOT EXISTS "${${tool}}")
        message(FATAL_ERROR "NDK tool not found: ${${tool}}")
    endif()
endforeach()
if(CMAKE_ANDROID_NDK)
    set(NDK_ROOT "${CMAKE_ANDROID_NDK}")
else()
    set(NDK_ROOT "${ANDROID_NDK}")
endif()
cmake_host_system_information(RESULT JOBS QUERY NUMBER_OF_LOGICAL_CORES)

include(ExternalProject)
include(FetchContent)
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()

# OpenSSL 3.5 LTS, the libcrypto and libssl OpenVPN 3 uses, built static.
# With MUSTELA_OPENSSL_CACHE set (CI does), each build is kept there under a
# name made from its source, ABI and options, and reused while those match.
set(OPENSSL_URL "https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz")
set(OPENSSL_SHA256 809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03)
set(OPENSSL_OPTIONS ${OPENSSL_TARGET} -D__ANDROID_API__=${API_LEVEL} -fPIC -O3
    no-shared no-module no-dso no-engine no-legacy no-tests no-apps no-docs no-ui-console)
if(DEFINED ENV{MUSTELA_OPENSSL_CACHE} AND NOT "$ENV{MUSTELA_OPENSSL_CACHE}" STREQUAL "")
    string(SHA256 OPENSSL_BUILD_ID "${OPENSSL_SHA256};${OPENSSL_OPTIONS};${NDK_CC}")
    string(SUBSTRING "${OPENSSL_BUILD_ID}" 0 16 OPENSSL_BUILD_ID)
    set(OPENSSL_PREFIX "$ENV{MUSTELA_OPENSSL_CACHE}/${ANDROID_ABI}-${OPENSSL_BUILD_ID}")
else()
    set(OPENSSL_PREFIX "${CMAKE_BINARY_DIR}/openssl")
endif()
set(OPENSSL_ENV ${CMAKE_COMMAND} -E env "ANDROID_NDK_ROOT=${NDK_ROOT}" "ANDROID_NDK_HOME=${NDK_ROOT}"
    "PATH=${NDK_BIN}:$ENV{PATH}")
if(EXISTS "${OPENSSL_PREFIX}/lib/libssl.a" AND EXISTS "${OPENSSL_PREFIX}/lib/libcrypto.a"
        AND EXISTS "${OPENSSL_PREFIX}/include/openssl/ssl.h")
    message(STATUS "Using the OpenSSL already built in ${OPENSSL_PREFIX}")
    add_custom_target(openssl_build)
else()
    find_program(PERL_EXECUTABLE perl REQUIRED)
    find_program(MAKE_EXECUTABLE NAMES make gmake REQUIRED)
    ExternalProject_Add(openssl_build
        URL "${OPENSSL_URL}"
        URL_HASH SHA256=${OPENSSL_SHA256}
        BUILD_IN_SOURCE TRUE
        CONFIGURE_COMMAND ${OPENSSL_ENV} "${PERL_EXECUTABLE}" ./Configure ${OPENSSL_OPTIONS}
            "--prefix=${OPENSSL_PREFIX}" --libdir=lib
        BUILD_COMMAND ${OPENSSL_ENV} "${MAKE_EXECUTABLE}" -j${JOBS} build_libs
        INSTALL_COMMAND ${OPENSSL_ENV} "${MAKE_EXECUTABLE}" install_dev
        BUILD_BYPRODUCTS "${OPENSSL_PREFIX}/lib/libssl.a" "${OPENSSL_PREFIX}/lib/libcrypto.a")
endif()
file(MAKE_DIRECTORY "${OPENSSL_PREFIX}/include")

# OpenVPN 3 Core: the revision the desktop pins (packaging/cmake/OpenVPN.cmake).
set(MUSTELA_OPENVPN3_REV "4f3bdef73245d4ee9e8216c5d65baccc9568f6ef")
FetchContent_Declare(openvpn3
    GIT_REPOSITORY "https://github.com/OpenVPN/openvpn3.git"
    GIT_TAG "${MUSTELA_OPENVPN3_REV}"
    SOURCE_SUBDIR mustela-source-only)
# Standalone Asio 1.28.1, the version the desktop's Linux CI builds with.
FetchContent_Declare(asio
    GIT_REPOSITORY "https://github.com/chriskohlhoff/asio.git"
    GIT_TAG 1f8d154829b902dbc45a651587c6c6df948358e8
    SOURCE_SUBDIR mustela-source-only)
FetchContent_MakeAvailable(openvpn3 asio)

# The core's TunBuilder read path hands each packet to the tunnel's DNS
# interception first (openvpn.rs, mustela_tun_intercept). An include
# overlay keeps the fetched source unchanged.
set(OVERLAY "${CMAKE_BINARY_DIR}/openvpn3-overlay")
set(builder_header "openvpn/tun/builder/client.hpp")
file(READ "${openvpn3_SOURCE_DIR}/${builder_header}" contents)
set(read_handler [=[    void tun_read_handler(PacketFrom::SPtr &pfp) // called by TunImpl
    {
        parent.tun_recv(pfp->buf);
    }]=])
string(FIND "${contents}" "${read_handler}" found)
string(FIND "${contents}" "namespace openvpn::TunBuilderClient {" namespace_found)
if(found EQUAL -1 OR namespace_found EQUAL -1)
    message(FATAL_ERROR "OpenVPN 3 Core's tun builder changed; update the Mustela VPN overlay in ${CMAKE_CURRENT_LIST_FILE}.")
endif()
string(REPLACE "${read_handler}" [=[    void tun_read_handler(PacketFrom::SPtr &pfp) // called by TunImpl
    {
        // Mustela VPN: queries for the tunnel's encrypted resolver are
        // answered inside the app and never sent to the server.
        if (mustela_tun_intercept(pfp->buf.c_data(), pfp->buf.size()))
            return;
        parent.tun_recv(pfp->buf);
    }]=] contents "${contents}")
string(REPLACE "namespace openvpn::TunBuilderClient {"
    "extern \"C\" int mustela_tun_intercept(const unsigned char *packet, size_t length);\n\nnamespace openvpn::TunBuilderClient {"
    contents "${contents}")
file(CONFIGURE OUTPUT "${OVERLAY}/${builder_header}" CONTENT "${contents}" @ONLY)

# The Rust library, as a static archive for this ABI.
find_program(CARGO_EXECUTABLE cargo REQUIRED)
# MUSTELA_CARGO_TARGET_DIR, when set (CI does), keeps compiled crates
# between builds; Cargo rebuilds whatever changed.
if(DEFINED ENV{MUSTELA_CARGO_TARGET_DIR} AND NOT "$ENV{MUSTELA_CARGO_TARGET_DIR}" STREQUAL "")
    set(RUST_TARGET_DIR "$ENV{MUSTELA_CARGO_TARGET_DIR}")
else()
    set(RUST_TARGET_DIR "${CMAKE_BINARY_DIR}/cargo")
endif()
set(RUST_LIBRARY "${RUST_TARGET_DIR}/${RUST_TARGET}/release/libmustela_android.a")
string(TOUPPER "${RUST_TARGET}" RUST_TARGET_UPPER)
string(REPLACE "-" "_" RUST_TARGET_UPPER "${RUST_TARGET_UPPER}")
string(REPLACE "-" "_" RUST_TARGET_LOWER "${RUST_TARGET}")
file(GLOB_RECURSE RUST_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/*.rs" "${MUSTELA_ROOT}/core/src/*.rs")
add_custom_command(OUTPUT "${RUST_LIBRARY}"
    COMMAND "${CMAKE_COMMAND}" -E env
        "CC_${RUST_TARGET_LOWER}=${NDK_CC}" "CXX_${RUST_TARGET_LOWER}=${NDK_CXX}" "AR_${RUST_TARGET_LOWER}=${NDK_AR}"
        "CARGO_TARGET_${RUST_TARGET_UPPER}_LINKER=${NDK_CC}"
        # aws-lc-sys runs bindgen on the x86 targets: point it at the NDK's headers, not the host's.
        "ANDROID_NDK_ROOT=${NDK_ROOT}"
        "BINDGEN_EXTRA_CLANG_ARGS_${RUST_TARGET_LOWER}=--sysroot=${NDK_BIN}/../sysroot --target=${CLANG_TRIPLE}${API_LEVEL}"
        --unset=AWS_LC_SYS_SYSTEM_DIR AWS_LC_SYS_USE_SYSTEM=0 AWS_LC_SYS_STATIC=1 AWS_LC_SYS_NO_PREFIX=0
        "${CARGO_EXECUTABLE}" build --lib --release --target ${RUST_TARGET}
        --manifest-path "${CMAKE_CURRENT_SOURCE_DIR}/Cargo.toml" --target-dir "${RUST_TARGET_DIR}"
    DEPENDS ${RUST_SOURCES} "${CMAKE_CURRENT_SOURCE_DIR}/Cargo.toml"
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    USES_TERMINAL VERBATIM)
add_custom_target(mustela_rust DEPENDS "${RUST_LIBRARY}")

# libmustela.so: OpenVPN 3 Core and its Android client, with the Rust
# library and OpenSSL linked in. It exports JNI_OnLoad only.
add_library(mustela SHARED openvpn/client.cpp "${openvpn3_SOURCE_DIR}/openvpn/crypto/data_epoch.cpp")
add_dependencies(mustela openssl_build mustela_rust)
set_target_properties(mustela PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF)
target_include_directories(mustela SYSTEM PRIVATE
    "${OVERLAY}" "${asio_SOURCE_DIR}/asio/include" "${openvpn3_SOURCE_DIR}" "${OPENSSL_PREFIX}/include")
target_compile_definitions(mustela PRIVATE ASIO_STANDALONE USE_ASIO USE_OPENSSL)
target_compile_options(mustela PRIVATE -O3 -ffunction-sections -fdata-sections -fvisibility=hidden)
target_link_options(mustela PRIVATE
    "LINKER:-u,JNI_OnLoad"
    "LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/exports.map"
    "LINKER:--gc-sections"
    "LINKER:-z,max-page-size=16384")
target_link_libraries(mustela PRIVATE
    "${RUST_LIBRARY}" "${OPENSSL_PREFIX}/lib/libssl.a" "${OPENSSL_PREFIX}/lib/libcrypto.a"
    log dl m)
set_property(TARGET mustela APPEND PROPERTY LINK_DEPENDS "${RUST_LIBRARY}" "${CMAKE_CURRENT_SOURCE_DIR}/exports.map")
