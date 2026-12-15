find_program(CARGO_EXECUTABLE cargo REQUIRED)
set(MUSTELA_GOTATUN_TAG "v0.11.0" CACHE STRING "GotaTun release tag")
if(NOT MUSTELA_GOTATUN_TAG MATCHES "^v[0-9]+\\.[0-9]+\\.[0-9]+$")
    message(FATAL_ERROR "Invalid GotaTun release tag")
endif()
string(SUBSTRING "${MUSTELA_GOTATUN_TAG}" 1 -1 GOTATUN_VERSION)
set(RUST_MANIFEST_ROOT "${CMAKE_SOURCE_DIR}")
if(NOT MUSTELA_GOTATUN_TAG STREQUAL "v0.11.0")
    set(RUST_MANIFEST_ROOT "${CMAKE_BINARY_DIR}/rust-workspace")
    file(MAKE_DIRECTORY "${RUST_MANIFEST_ROOT}/core")
    configure_file(Cargo.toml "${RUST_MANIFEST_ROOT}/Cargo.toml" COPYONLY)
    if(NOT EXISTS "${RUST_MANIFEST_ROOT}/Cargo.lock")
        configure_file(Cargo.lock "${RUST_MANIFEST_ROOT}/Cargo.lock" COPYONLY)
    endif()
    file(READ "${CMAKE_SOURCE_DIR}/core/Cargo.toml" RUST_CORE_MANIFEST)
    string(REPLACE "version = \"=0.11.0\"" "version = \"=${GOTATUN_VERSION}\"" RUST_CORE_MANIFEST "${RUST_CORE_MANIFEST}")
    file(CONFIGURE OUTPUT "${RUST_MANIFEST_ROOT}/core/Cargo.toml" CONTENT "${RUST_CORE_MANIFEST}" @ONLY)
    if(NOT EXISTS "${RUST_MANIFEST_ROOT}/core/src")
        file(CREATE_LINK "${CMAKE_SOURCE_DIR}/core/src" "${RUST_MANIFEST_ROOT}/core/src" SYMBOLIC)
    endif()
    # The workspace's desktop crate, unchanged.
    if(NOT EXISTS "${RUST_MANIFEST_ROOT}/ui")
        file(CREATE_LINK "${CMAKE_SOURCE_DIR}/ui" "${RUST_MANIFEST_ROOT}/ui" SYMBOLIC)
    endif()
endif()
file(CONFIGURE OUTPUT "${CMAKE_BINARY_DIR}/gotatun.revision" CONTENT "${MUSTELA_GOTATUN_TAG}\n" @ONLY)
set(RUST_TARGET_DIR "${CMAKE_BINARY_DIR}/cargo")
if(WIN32)
    set(RUST_LIBRARY "${RUST_TARGET_DIR}/release/mustela_core.lib")
else()
    set(RUST_LIBRARY "${RUST_TARGET_DIR}/release/libmustela_core.a")
endif()
file(GLOB_RECURSE RUST_SOURCES CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/core/src/*.rs")
add_custom_command(
    OUTPUT "${RUST_LIBRARY}"
    # OpenVPN links system OpenSSL. Embed AWS-LC with separate symbol names.
    # MSBuild names the running project in VSTEL_MSBuildProjectFullPath, which
    # the cc crate tracks: unset it, or every target rebuilds AWS-LC, ring and SQLite.
    # Select the desktop crate too, though it has no library: Cargo then
    # resolves the same dependency features as the desktop build in
    # Desktop.cmake, so both reuse one compiled dependency tree.
    COMMAND "${CMAKE_COMMAND}" -E env
            --unset=AWS_LC_SYS_SYSTEM_DIR
            --unset=VSTEL_MSBuildProjectFullPath
            MUSTELA_RELEASE_REPOSITORY=${MUSTELA_RELEASE_REPOSITORY}
            AWS_LC_SYS_USE_SYSTEM=0
            AWS_LC_SYS_STATIC=1
            AWS_LC_SYS_NO_PREFIX=0
            "${CARGO_EXECUTABLE}" build --release -p mustela-core -p mustela-ui --lib
            --manifest-path "${RUST_MANIFEST_ROOT}/Cargo.toml"
            --target-dir "${RUST_TARGET_DIR}"
    DEPENDS ${RUST_SOURCES} "${CMAKE_SOURCE_DIR}/ui/Cargo.toml" "${CMAKE_BINARY_DIR}/release-repository.txt" "${CMAKE_CURRENT_LIST_FILE}" "${CMAKE_SOURCE_DIR}/Cargo.toml" "${CMAKE_BINARY_DIR}/gotatun.revision"
            "${RUST_MANIFEST_ROOT}/core/Cargo.toml" "${RUST_MANIFEST_ROOT}/Cargo.lock"
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    VERBATIM
)
add_custom_target(rust_core DEPENDS "${RUST_LIBRARY}")
add_library(mustela_core STATIC IMPORTED GLOBAL)
set_target_properties(mustela_core PROPERTIES IMPORTED_LOCATION "${RUST_LIBRARY}")
add_dependencies(mustela_core rust_core)
# Unit tests with the release build's profile, settings and target folder, so
# they reuse its compiled dependencies: cmake --build build --target rust_tests
# (core) or desktop_tests (desktop). Release mode turns off debug assertions.
foreach(tests IN ITEMS rust_tests:--lib desktop_tests:--bins)
    string(REPLACE ":" ";" tests "${tests}")
    list(GET tests 0 tests_target)
    list(GET tests 1 tests_kind)
    add_custom_target(${tests_target}
        COMMAND "${CMAKE_COMMAND}" -E env
                --unset=AWS_LC_SYS_SYSTEM_DIR
                --unset=VSTEL_MSBuildProjectFullPath
                MUSTELA_RELEASE_REPOSITORY=${MUSTELA_RELEASE_REPOSITORY}
                AWS_LC_SYS_USE_SYSTEM=0
                AWS_LC_SYS_STATIC=1
                AWS_LC_SYS_NO_PREFIX=0
                "${CARGO_EXECUTABLE}" test --release -p mustela-core -p mustela-ui ${tests_kind}
                --manifest-path "${RUST_MANIFEST_ROOT}/Cargo.toml"
                --target-dir "${RUST_TARGET_DIR}"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
        USES_TERMINAL VERBATIM)
endforeach()
