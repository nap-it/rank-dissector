cmake_minimum_required(VERSION 3.20)

project(rank-dissector
        VERSION 0.1.0
        DESCRIPTION "Rank protocol Wireshark dissector"
        LANGUAGES C)

set(DISSECTOR_SRC packet-rank.c)
set(PLUGIN_FILES plugin.c ${DISSECTOR_SRC})
set(CLEAN_FILES ${PLUGIN_FILES})

if (WERROR)
    set_source_files_properties(
            ${CLEAN_FILES}
            PROPERTIES
            COMPILE_FLAGS -Werror
    )
endif()

include_directories(${CMAKE_CURRENT_SOURCE_DIR})
register_dissector_files(plugin.c plugin ${PLUGIN_FILES})

add_library(rank-dissector ${LINK_MODE_MODULE} ${PLUGIN_FILES})
set_target_properties(rank-dissector PROPERTIES PREFIX "")
set_target_properties(rank-dissector PROPERTIES LINK_FLAGS "${WS_LINK_FLAGS}")

target_link_libraries(rank-dissector rank-dissector epan)

install(TARGETS rank-dissector
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}/@CPACK_PACKAGE_NAME@/plugins/${CPACK_PACKAGE_VERSION} NAMELINK_SKIP
    RUNTIME DESTINATION ${CMAKE_INSTALL_LIBDIR}/@CPACK_PACKAGE_NAME@/plugins/${CPACK_PACKAGE_VERSION}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}/@CPACK_PACKAGE_NAME@/plugins/${CPACK_PACKAGE_VERSION}
)

