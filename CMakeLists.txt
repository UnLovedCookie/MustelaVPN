cmake_minimum_required(VERSION 3.20)
project(MustelaVPN VERSION 1.18.2 LANGUAGES CXX)
# Builds the desktop (mustela) and the service (mustela-service) for Linux or
# Windows. Both are Rust (Cargo); CMake adds OpenVPN 3 Core, the one C++ part.
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(MUSTELA_RELEASE_REPOSITORY "$ENV{GITHUB_REPOSITORY}")
if(NOT MUSTELA_RELEASE_REPOSITORY MATCHES "^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
    set(MUSTELA_RELEASE_REPOSITORY "UnLovedCookie/MustelaVPN")
endif()
configure_file(packaging/cmake/ReleaseRepository.in release-repository.txt @ONLY)
if(WIN32)
    # The supported Windows setup is vcpkg with the static, dynamic-CRT triplet:
    #   vcpkg install asio jsoncpp tap-windows6 --triplet x64-windows-static-md
    #   cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake
    #         -DVCPKG_TARGET_TRIPLET=x64-windows-static-md
    if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
        message(FATAL_ERROR "Mustela VPN for Windows requires a 64-bit build.")
    endif()
elseif(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "Mustela VPN requires Linux or Windows.")
endif()
include(packaging/cmake/OpenVPN3.cmake)
include(packaging/cmake/Rust.cmake)

if(WIN32)
    install(PROGRAMS "${DESKTOP_OUTPUT}" "${SERVICE_OUTPUT}" DESTINATION .)
    # A clean Windows has no Visual C++ runtime, so install it next to the app.
    set(CMAKE_INSTALL_SYSTEM_RUNTIME_DESTINATION .)
    include(InstallRequiredSystemLibraries)
    set(MUSTELA_WINTUN_DLL "" CACHE FILEPATH "Signed wintun.dll (amd64) from https://www.wintun.net")
    if(MUSTELA_WINTUN_DLL)
        install(FILES "${MUSTELA_WINTUN_DLL}" DESTINATION .)
    endif()
endif()
# On Linux, packaging/package.sh collects the files and the service installs them.
