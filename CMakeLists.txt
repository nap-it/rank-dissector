
include(WiresharkPlugin)

# Plugin name and version info (major minor micro extra)
set_module_info(rank 0 1 0 0)

set(DISSECTOR_SRC
        packet-rank.c
)

set(DISSECTOR_SUPPORT_SRC

)

set(PLUGIN_FILES
        plugin.c
        ${DISSECTOR_SRC}
        ${DISSECTOR_SUPPORT_SRC}
)

set_source_files_properties(
        ${PLUGIN_FILES}
        PROPERTIES
        COMPILE_FLAGS "${WERROR_COMMON_FLAGS}"
)

register_plugin_files(plugin.c
        plugin
        "Rank dissector"
        ${DISSECTOR_SRC}
        ${DISSECTOR_SUPPORT_SRC}
)

add_wireshark_epan_plugin_library(rank)

target_link_libraries(rank epan)

install_plugin(rank epan)

file(GLOB DISSECTOR_HEADERS RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}" "*.h")
CHECKAPI(
        NAME
        rank
        SWITCHES
        --group dissectors-prohibited
        --group dissectors-restricted
        SOURCES
        ${DISSECTOR_SRC}
        ${DISSECTOR_SUPPORT_SRC}
        ${DISSECTOR_HEADERS}
)

##cmake_minimum_required(VERSION 3.20)
##
##project(rank-dissector
##        VERSION 0.1.0
##        DESCRIPTION "Rank protocol Wireshark dissector"
##        LANGUAGES C)
##
##set(DISSECTOR_SRC packet-rank.c)
##set(PLUGIN_FILES plugin.c ${DISSECTOR_SRC})
##set(CLEAN_FILES ${PLUGIN_FILES})
##
##if (WERROR)
##    set_source_files_properties(
##            ${CLEAN_FILES}
##            PROPERTIES
##            COMPILE_FLAGS -Werror
##    )
##endif()
##
##include_directories(${CMAKE_CURRENT_SOURCE_DIR})
##register_plugin_files(plugin.c plugin ${PLUGIN_FILES})
##
##add_library(rank-dissector ${LINK_MODE_MODULE} ${PLUGIN_FILES})
##set_target_properties(rank-dissector PROPERTIES PREFIX "")
##set_target_properties(rank-dissector PROPERTIES LINK_FLAGS "${WS_LINK_FLAGS}")
##
##target_link_libraries(rank-dissector rank-dissector epan)
##
##install(TARGETS rank-dissector
##    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}/@CPACK_PACKAGE_NAME@/plugins/${CPACK_PACKAGE_VERSION} NAMELINK_SKIP
##    RUNTIME DESTINATION ${CMAKE_INSTALL_LIBDIR}/@CPACK_PACKAGE_NAME@/plugins/${CPACK_PACKAGE_VERSION}
##    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}/@CPACK_PACKAGE_NAME@/plugins/${CPACK_PACKAGE_VERSION}
##)

