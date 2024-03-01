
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
