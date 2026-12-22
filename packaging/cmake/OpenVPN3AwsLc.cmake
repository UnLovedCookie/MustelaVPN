# Builds OpenVPN 3 Core's OpenSSL backend against AWS-LC (BoringSSL API, reports
# OpenSSL 1.1.1). It is the symbol-prefixed copy the Rust core already links,
# so OpenVPN 3 adds no TLS library of its own. core/build.rs writes the include
# directories and prefix to AWSLC_FLAGS_FILE (the rule is in Rust.cmake) and the
# compiler reads them from there with @file.
# The desktop and Android builds both include this, after they set OPENVPN3_OVERLAY_DIR and
# OPENVPN3_TARGET, the target that compiles OpenVPN 3 Core.
set(AWSLC_FLAGS_FILE "${CMAKE_BINARY_DIR}/awslc-flags.txt")
target_compile_options(${OPENVPN3_TARGET} PRIVATE "@${AWSLC_FLAGS_FILE}")
get_target_property(openvpn3_sources ${OPENVPN3_TARGET} SOURCES)
set_source_files_properties(${openvpn3_sources} PROPERTIES OBJECT_DEPENDS "${AWSLC_FLAGS_FILE}")

# Overlay copies of the headers AWS-LC needs changed; a header another overlay
# already wrote (sslctx.hpp on Linux) is patched in place.
find_program(PATCH_EXECUTABLE patch REQUIRED)
set(awslc_patch "${CMAKE_CURRENT_LIST_DIR}/openvpn3-awslc.patch")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${awslc_patch}")
foreach(header IN ITEMS openvpn/openssl/util/error.hpp openvpn/openssl/pki/pkey.hpp
        openvpn/openssl/bio/bio_memq_stream.hpp openvpn/openssl/crypto/tls1prf.hpp openvpn/openssl/crypto/api.hpp
        openvpn/openssl/ssl/sslctx.hpp)
    if(NOT header STREQUAL "${ssl_header}")
        configure_file("${openvpn3_SOURCE_DIR}/${header}" "${OPENVPN3_OVERLAY_DIR}/${header}" COPYONLY)
    endif()
endforeach()
execute_process(COMMAND "${PATCH_EXECUTABLE}" --batch --forward --fuzz=0 -p1 -i "${awslc_patch}"
    WORKING_DIRECTORY "${OPENVPN3_OVERLAY_DIR}" RESULT_VARIABLE awslc_patch_result OUTPUT_VARIABLE awslc_patch_output)
if(NOT awslc_patch_result EQUAL 0)
    message(FATAL_ERROR "Could not apply the AWS-LC compatibility patch:\n${awslc_patch_output}")
endif()
