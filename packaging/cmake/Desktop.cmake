# The egui desktop app (ui/), built by Cargo next to the Rust core.
# Include after RustCore.cmake, which sets RUST_MANIFEST_ROOT and RUST_TARGET_DIR.
set(DESKTOP_EXECUTABLE "${RUST_TARGET_DIR}/release/mustela${CMAKE_EXECUTABLE_SUFFIX}")
set(DESKTOP_OUTPUT "${CMAKE_BINARY_DIR}/mustela${CMAKE_EXECUTABLE_SUFFIX}")
file(GLOB_RECURSE DESKTOP_SOURCES CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/ui/src/*.rs" "${CMAKE_SOURCE_DIR}/ui/assets/*")
set(DESKTOP_ENV)
if(WIN32)
    # The core checks Riseup credentials with OpenSSL's static libcrypto; ui/build.rs links it.
    list(APPEND DESKTOP_ENV "MUSTELA_CRYPTO_LIBRARY=$<TARGET_FILE:OpenSSL::Crypto>")
endif()
add_custom_command(
    OUTPUT "${DESKTOP_OUTPUT}"
    BYPRODUCTS "${DESKTOP_EXECUTABLE}"
    COMMAND "${CMAKE_COMMAND}" -E env
            --unset=AWS_LC_SYS_SYSTEM_DIR
            --unset=VSTEL_MSBuildProjectFullPath
            MUSTELA_RELEASE_REPOSITORY=${MUSTELA_RELEASE_REPOSITORY}
            AWS_LC_SYS_USE_SYSTEM=0
            AWS_LC_SYS_STATIC=1
            AWS_LC_SYS_NO_PREFIX=0
            ${DESKTOP_ENV}
            "${CARGO_EXECUTABLE}" build --release -p mustela-ui --bin mustela
            --manifest-path "${RUST_MANIFEST_ROOT}/Cargo.toml"
            --target-dir "${RUST_TARGET_DIR}"
    COMMAND "${CMAKE_COMMAND}" -E copy "${DESKTOP_EXECUTABLE}" "${DESKTOP_OUTPUT}"
    DEPENDS ${DESKTOP_SOURCES} ${RUST_SOURCES} "${CMAKE_SOURCE_DIR}/ui/Cargo.toml" "${CMAKE_SOURCE_DIR}/ui/build.rs"
            "${CMAKE_CURRENT_LIST_FILE}" "${CMAKE_BINARY_DIR}/release-repository.txt" "${CMAKE_SOURCE_DIR}/Cargo.toml"
            "${RUST_MANIFEST_ROOT}/core/Cargo.toml" "${RUST_MANIFEST_ROOT}/Cargo.lock" "${CMAKE_BINARY_DIR}/gotatun.revision"
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    VERBATIM
)
# Cargo locks its target directory, so the core and the desktop build one after the other.
add_custom_target(mustela ALL DEPENDS "${DESKTOP_OUTPUT}")
add_dependencies(mustela rust_core)
