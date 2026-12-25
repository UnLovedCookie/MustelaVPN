# Include overlays for OpenVPN 3 Core on Linux.
# They keep the downloaded or locally supplied source intact.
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
