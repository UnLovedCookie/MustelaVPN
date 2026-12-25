# Include overlays for OpenVPN 3 Core on Linux.
# OpenVPN 3 Core 3.11.9 predates upstream's OpenSSL 4 support (28469efe3).
# Use an include overlay so the downloaded or locally supplied source stays intact.
set(OPENVPN3_OVERLAY_DIR "${CMAKE_CURRENT_BINARY_DIR}/openvpn3-overlay")
# Backport OpenVPN 3 Core e4c0ae73 (Linux 6.16+ ovpn netlink interface).
# Apply only to the released source that needs it. A newer upstream tree
# with native ovpn support already supplies these headers.
set(dco_header "openvpn/dco/ovpn_dco_linux.h")
set(dco_headers "${dco_header}" openvpn/dco/ovpndcocli.hpp openvpn/tun/linux/client/genl.hpp)
file(STRINGS "${openvpn3_SOURCE_DIR}/${dco_header}" legacy_dco REGEX "^#define OVPN_NL_NAME")
if(legacy_dco)
    find_program(PATCH_EXECUTABLE patch REQUIRED)
    set(dco_patch "${CMAKE_CURRENT_LIST_DIR}/openvpn3-ovpn.patch")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${dco_patch}")
    set(dco_stage "${CMAKE_CURRENT_BINARY_DIR}/openvpn3-ovpn-stage")
    file(REMOVE_RECURSE "${dco_stage}")
    foreach(header IN LISTS dco_headers)
        configure_file("${openvpn3_SOURCE_DIR}/${header}" "${dco_stage}/${header}" COPYONLY)
    endforeach()
    execute_process(COMMAND "${PATCH_EXECUTABLE}" --batch --forward --fuzz=0 -p1 -i "${dco_patch}"
        WORKING_DIRECTORY "${dco_stage}" RESULT_VARIABLE dco_patch_result OUTPUT_VARIABLE dco_patch_output)
    if(NOT dco_patch_result EQUAL 0)
        message(FATAL_ERROR "Could not apply the Linux ovpn compatibility patch:\n${dco_patch_output}")
    endif()
    foreach(header IN LISTS dco_headers)
        configure_file("${dco_stage}/${header}" "${OPENVPN3_OVERLAY_DIR}/${header}" COPYONLY)
    endforeach()
else()
    foreach(header IN LISTS dco_headers)
        file(REMOVE "${OPENVPN3_OVERLAY_DIR}/${header}")
    endforeach()
endif()
set(cert_header "openvpn/openssl/pki/x509certinfo.hpp")
set(ssl_header "openvpn/openssl/ssl/sslctx.hpp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${openvpn3_SOURCE_DIR}/${cert_header}" "${openvpn3_SOURCE_DIR}/${ssl_header}")

file(READ "${openvpn3_SOURCE_DIR}/${cert_header}" contents)
string(REPLACE "X509_NAME *x509_name = X509_get_subject_name(cert);"
    "auto *x509_name = X509_get_subject_name(cert);" contents "${contents}")
string(REPLACE "        X509_NAME_ENTRY *ent = X509_NAME_get_entry"
    "        const X509_NAME_ENTRY *ent = X509_NAME_get_entry" contents "${contents}")
string(REPLACE "            ASN1_STRING *val = X509_NAME_ENTRY_get_data"
    "            const ASN1_STRING *val = X509_NAME_ENTRY_get_data" contents "${contents}")
string(REPLACE "X509_EXTENSION *ext = X509_get_ext(cert, i);"
    "auto *ext = X509_get_ext(cert, i);" contents "${contents}")
string(REPLACE "render_hex_sep(asn1_i->data, asn1_i->length, ':', false)"
    "render_hex_sep(ASN1_STRING_get0_data(asn1_i), ASN1_STRING_length(asn1_i), ':', false)"
    contents "${contents}")
file(CONFIGURE OUTPUT "${OPENVPN3_OVERLAY_DIR}/${cert_header}" CONTENT "${contents}" @ONLY)

file(READ "${openvpn3_SOURCE_DIR}/${ssl_header}" contents)
string(REPLACE [=[        if (ai->type == V_ASN1_NEG_INTEGER) // negative serial number is considered to be undefined
            return;
]=] "" contents "${contents}")
string(REPLACE [=[        BN_bn2binpad(bn, authcert.serial.number(), static_cast<int>(authcert.serial.size()));]=]
    [=[        if (!BN_is_negative(bn))
            BN_bn2binpad(bn, authcert.serial.number(), static_cast<int>(authcert.serial.size()));]=]
    contents "${contents}")
file(CONFIGURE OUTPUT "${OPENVPN3_OVERLAY_DIR}/${ssl_header}" CONTENT "${contents}" @ONLY)
