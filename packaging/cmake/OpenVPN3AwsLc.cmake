# Builds OpenVPN 3 Core's OpenSSL backend against AWS-LC (BoringSSL API, reports
# OpenSSL 1.1.1) using the symbol-prefixed copy the Rust core already links, so
# nothing else is linked here. Runs after OpenVPN3Linux.cmake wrote its overlay.
find_program(PATCH_EXECUTABLE patch REQUIRED)
set(awslc_patch "${CMAKE_CURRENT_LIST_DIR}/openvpn3-awslc.patch")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${awslc_patch}")
foreach(header IN ITEMS openvpn/openssl/util/error.hpp openvpn/openssl/pki/pkey.hpp
        openvpn/openssl/bio/bio_memq_stream.hpp openvpn/openssl/crypto/tls1prf.hpp openvpn/openssl/crypto/api.hpp)
    configure_file("${openvpn3_SOURCE_DIR}/${header}" "${OPENVPN3_OVERLAY_DIR}/${header}" COPYONLY)
endforeach()
execute_process(COMMAND "${PATCH_EXECUTABLE}" --batch --forward --fuzz=0 -p1 -i "${awslc_patch}"
    WORKING_DIRECTORY "${OPENVPN3_OVERLAY_DIR}" RESULT_VARIABLE awslc_patch_result OUTPUT_VARIABLE awslc_patch_output)
if(NOT awslc_patch_result EQUAL 0)
    message(FATAL_ERROR "Could not apply the AWS-LC compatibility patch:\n${awslc_patch_output}")
endif()
target_include_directories(mustela_openvpn3 SYSTEM BEFORE PRIVATE ${MUSTELA_AWSLC_INCLUDE})
target_compile_definitions(mustela_openvpn3 PRIVATE BORINGSSL_PREFIX=${MUSTELA_AWSLC_PREFIX})
