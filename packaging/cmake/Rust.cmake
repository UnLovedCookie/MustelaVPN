# The Rust workspace: the egui desktop (ui/) and the service (service/), both
# on the core (core/). One Cargo run builds both executables, so they share a
# single compiled dependency tree. Include after OpenVPN3.cmake.
find_program(CARGO_EXECUTABLE cargo REQUIRED)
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
set(CARGO_ARGS --release --manifest-path "${CMAKE_SOURCE_DIR}/Cargo.toml" --target-dir "${RUST_TARGET_DIR}")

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
    DEPENDS "${CMAKE_SOURCE_DIR}/core/build.rs" "${CMAKE_SOURCE_DIR}/core/Cargo.toml" "${CMAKE_SOURCE_DIR}/Cargo.lock"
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
            "${CMAKE_SOURCE_DIR}/Cargo.toml" "${CMAKE_SOURCE_DIR}/Cargo.lock" "${CMAKE_SOURCE_DIR}/core/Cargo.toml"
            "${CMAKE_SOURCE_DIR}/ui/Cargo.toml" "${CMAKE_SOURCE_DIR}/ui/build.rs"
            "${CMAKE_SOURCE_DIR}/service/Cargo.toml" "${CMAKE_SOURCE_DIR}/service/build.rs"
            "${CMAKE_CURRENT_LIST_FILE}" "${CMAKE_BINARY_DIR}/release-repository.txt"
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    VERBATIM)
add_custom_target(mustela ALL DEPENDS "${DESKTOP_OUTPUT}" "${SERVICE_OUTPUT}")

# The app with `--request ACTION`, for tests/service_install.sh: build/mustela-test-app.
add_custom_target(test_app
    ${CARGO_JOBSERVER}
    COMMAND ${CARGO_ENV} "MUSTELA_OPENVPN3_LINK=${OPENVPN3_LINK_FILE}" "${CARGO_EXECUTABLE}" build ${CARGO_ARGS}
            -p mustela-ui -p mustela-service --features mustela-ui/test-requests
    COMMAND "${CMAKE_COMMAND}" -E copy "${RUST_TARGET_DIR}/release/mustela${CMAKE_EXECUTABLE_SUFFIX}"
            "${CMAKE_BINARY_DIR}/mustela-test-app${CMAKE_EXECUTABLE_SUFFIX}"
    DEPENDS mustela
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}" VERBATIM)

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
