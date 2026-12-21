# The Rust workspace: the egui desktop (ui/) and the service (service/), both
# on the core (core/). One Cargo run builds both executables, so they share a
# single compiled dependency tree. Include after OpenVPN3.cmake.
find_program(CARGO_EXECUTABLE cargo REQUIRED)
set(MUSTELA_GOTATUN_TAG "v0.11.0" CACHE STRING "GotaTun release tag")
if(NOT MUSTELA_GOTATUN_TAG MATCHES "^v[0-9]+\\.[0-9]+\\.[0-9]+$")
    message(FATAL_ERROR "Invalid GotaTun release tag")
endif()
string(SUBSTRING "${MUSTELA_GOTATUN_TAG}" 1 -1 GOTATUN_VERSION)
set(RUST_MANIFEST_ROOT "${CMAKE_SOURCE_DIR}")
if(NOT MUSTELA_GOTATUN_TAG STREQUAL "v0.11.0")
    # Another GotaTun release: build a copy of the workspace whose core pins it.
    set(RUST_MANIFEST_ROOT "${CMAKE_BINARY_DIR}/rust-workspace")
    file(MAKE_DIRECTORY "${RUST_MANIFEST_ROOT}/core")
    configure_file(Cargo.toml "${RUST_MANIFEST_ROOT}/Cargo.toml" COPYONLY)
    if(NOT EXISTS "${RUST_MANIFEST_ROOT}/Cargo.lock")
        configure_file(Cargo.lock "${RUST_MANIFEST_ROOT}/Cargo.lock" COPYONLY)
    endif()
    file(READ "${CMAKE_SOURCE_DIR}/core/Cargo.toml" RUST_CORE_MANIFEST)
    string(REPLACE "version = \"=0.11.0\"" "version = \"=${GOTATUN_VERSION}\"" RUST_CORE_MANIFEST "${RUST_CORE_MANIFEST}")
    file(CONFIGURE OUTPUT "${RUST_MANIFEST_ROOT}/core/Cargo.toml" CONTENT "${RUST_CORE_MANIFEST}" @ONLY)
    foreach(link core/src ui service)
        if(NOT EXISTS "${RUST_MANIFEST_ROOT}/${link}")
            file(CREATE_LINK "${CMAKE_SOURCE_DIR}/${link}" "${RUST_MANIFEST_ROOT}/${link}" SYMBOLIC)
        endif()
    endforeach()
endif()
file(CONFIGURE OUTPUT "${CMAKE_BINARY_DIR}/gotatun.revision" CONTENT "${MUSTELA_GOTATUN_TAG}\n" @ONLY)
set(RUST_TARGET_DIR "${CMAKE_BINARY_DIR}/cargo")

# The core embeds AWS-LC with prefixed symbol names, and OpenVPN 3 is compiled
# against that same copy. MSBuild names the running project in
# VSTEL_MSBuildProjectFullPath, which the cc crate tracks: unset it, or every
# target rebuilds AWS-LC, ring and SQLite.
# GNU Make closes its jobserver descriptors for ordinary custom commands.
# Pass them to Cargo when CMake supports recursive jobs. With older Makefile
# generators, keep Cargo from inheriting references to closed descriptors.
set(CARGO_JOBSERVER)
set(CARGO_MAKE_ENV)
if(CMAKE_GENERATOR MATCHES "Makefiles")
    if(CMAKE_VERSION VERSION_GREATER_EQUAL 3.28)
        set(CARGO_JOBSERVER JOB_SERVER_AWARE TRUE)
    else()
        set(CARGO_MAKE_ENV --unset=MAKEFLAGS --unset=MFLAGS)
    endif()
endif()
set(CARGO_ENV "${CMAKE_COMMAND}" -E env
    ${CARGO_MAKE_ENV}
    --unset=AWS_LC_SYS_SYSTEM_DIR
    --unset=VSTEL_MSBuildProjectFullPath
    MUSTELA_RELEASE_REPOSITORY=${MUSTELA_RELEASE_REPOSITORY}
    MUSTELA_AWSLC_FLAGS=${AWSLC_FLAGS_FILE}
    AWS_LC_SYS_USE_SYSTEM=0
    AWS_LC_SYS_STATIC=1
    AWS_LC_SYS_NO_PREFIX=0)
set(CARGO_ARGS --release --manifest-path "${RUST_MANIFEST_ROOT}/Cargo.toml" --target-dir "${RUST_TARGET_DIR}")

set(DESKTOP_OUTPUT "${CMAKE_BINARY_DIR}/mustela${CMAKE_EXECUTABLE_SUFFIX}")
set(SERVICE_OUTPUT "${CMAKE_BINARY_DIR}/mustela-service${CMAKE_EXECUTABLE_SUFFIX}")
file(GLOB_RECURSE RUST_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_SOURCE_DIR}/core/src/*.rs" "${CMAKE_SOURCE_DIR}/ui/src/*.rs" "${CMAKE_SOURCE_DIR}/ui/assets/*"
    "${CMAKE_SOURCE_DIR}/service/src/*.rs")
# OpenVPN 3 needs AWS-LC's include directories before it can compile: build the
# core first (its build.rs writes them), the rest of the workspace afterwards.
# `--workspace --lib` picks the same dependency features as the second build, so
# nothing compiles twice.
add_custom_command(
    OUTPUT "${AWSLC_FLAGS_FILE}"
    ${CARGO_JOBSERVER}
    COMMAND ${CARGO_ENV} "${CARGO_EXECUTABLE}" build ${CARGO_ARGS} --workspace --lib
    COMMAND "${CMAKE_COMMAND}" -E touch_nocreate "${AWSLC_FLAGS_FILE}"
    DEPENDS "${CMAKE_SOURCE_DIR}/core/build.rs" "${CMAKE_SOURCE_DIR}/core/Cargo.toml" "${RUST_MANIFEST_ROOT}/Cargo.lock"
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    VERBATIM)
add_custom_command(
    OUTPUT "${DESKTOP_OUTPUT}" "${SERVICE_OUTPUT}"
    ${CARGO_JOBSERVER}
    COMMAND ${CARGO_ENV} "MUSTELA_OPENVPN3_LINK=${OPENVPN3_LINK_FILE}"
            "${CARGO_EXECUTABLE}" build ${CARGO_ARGS} -p mustela-ui -p mustela-service
    COMMAND "${CMAKE_COMMAND}" -E copy
            "${RUST_TARGET_DIR}/release/mustela${CMAKE_EXECUTABLE_SUFFIX}"
            "${RUST_TARGET_DIR}/release/mustela-service${CMAKE_EXECUTABLE_SUFFIX}" "${CMAKE_BINARY_DIR}"
    DEPENDS ${RUST_SOURCES} mustela_openvpn3 "${OPENVPN3_LINK_FILE}"
            "${CMAKE_SOURCE_DIR}/Cargo.toml" "${RUST_MANIFEST_ROOT}/Cargo.lock" "${RUST_MANIFEST_ROOT}/core/Cargo.toml"
            "${CMAKE_SOURCE_DIR}/ui/Cargo.toml" "${CMAKE_SOURCE_DIR}/ui/build.rs"
            "${CMAKE_SOURCE_DIR}/service/Cargo.toml" "${CMAKE_SOURCE_DIR}/service/build.rs"
            "${CMAKE_CURRENT_LIST_FILE}" "${CMAKE_BINARY_DIR}/release-repository.txt" "${CMAKE_BINARY_DIR}/gotatun.revision"
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    VERBATIM)
add_custom_target(mustela ALL DEPENDS "${DESKTOP_OUTPUT}" "${SERVICE_OUTPUT}")

# Unit tests with the release build's profile, settings and target folder, so
# they reuse its compiled dependencies: cmake --build build --target rust_tests
# (core) or desktop_tests (desktop). Release mode turns off debug assertions.
add_custom_target(rust_tests
    ${CARGO_JOBSERVER}
    COMMAND ${CARGO_ENV} "${CARGO_EXECUTABLE}" test ${CARGO_ARGS} -p mustela-core -p mustela-ui --lib
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}" USES_TERMINAL VERBATIM)
add_custom_target(desktop_tests
    ${CARGO_JOBSERVER}
    COMMAND ${CARGO_ENV} "${CARGO_EXECUTABLE}" test ${CARGO_ARGS} -p mustela-core -p mustela-ui --bins
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}" USES_TERMINAL VERBATIM)
