cmake_minimum_required(VERSION 3.16)

if (NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Choose the build type." FORCE)
endif()

set(PROJECT_NAME sss-webserver)
project(${PROJECT_NAME}
        LANGUAGES CXX
        VERSION 0.6.0
        DESCRIPTION "A lightweight embedded HTTP/HTTPS webserver")

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

set(EXECUTABLE_NAME ${PROJECT_NAME}_executable)
set(LIBRARY_NAME ${PROJECT_NAME}_library)

set(CMAKE_INSTALL_RPATH "")
set(CMAKE_INSTALL_RPATH_USE_LINK_PATH FALSE)
set(CMAKE_SKIP_RPATH FALSE)
set(CMAKE_SKIP_BUILD_RPATH FALSE)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)
find_library(CPPHTTPLIB_LIBRARY NAMES cpp-httplib httplib REQUIRED)
find_path(CPPHTTPLIB_INCLUDE_DIR NAMES httplib.h REQUIRED)

add_library(cpp-httplib::cpp-httplib UNKNOWN IMPORTED)
set_target_properties(cpp-httplib::cpp-httplib PROPERTIES
    IMPORTED_LOCATION "${CPPHTTPLIB_LIBRARY}"
)

set(SOURCES src/mime_registry.cpp
            src/webserver.cpp)

option(SSS_WEBSERVER_BUILD_AS_SHARED_LIBRARY "Build as shared library" OFF)
option(SSS_WEBSERVER_BUILD_AS_STATIC_LIBRARY "Build as static library" OFF)
option(SSS_WEBSERVER_BUILD_EXECUTABLE "Build an executable" ON)
option(SSS_WEBSERVER_BUILD_TESTS "Build tests" ON)

if (SSS_WEBSERVER_BUILD_AS_SHARED_LIBRARY AND SSS_WEBSERVER_BUILD_AS_STATIC_LIBRARY)
    message(FATAL_ERROR "${PROJECT_NAME}: Enable either SSS_WEBSERVER_BUILD_AS_SHARED_LIBRARY or SSS_WEBSERVER_BUILD_AS_STATIC_LIBRARY, not both")
endif()

if (SSS_WEBSERVER_BUILD_EXECUTABLE)
    if (NOT(SSS_WEBSERVER_BUILD_AS_SHARED_LIBRARY OR SSS_WEBSERVER_BUILD_AS_STATIC_LIBRARY))
        set(SSS_WEBSERVER_BUILD_AS_SHARED_LIBRARY ON)
        message("-- ${PROJECT_NAME}: No library type was defined so defaulting to a shared library")
    endif()
endif()

if (SSS_WEBSERVER_BUILD_AS_SHARED_LIBRARY)
    message("-- ${PROJECT_NAME}: Building ${PROJECT_NAME} as a shared library")
    add_library(${LIBRARY_NAME} SHARED ${SOURCES})
elseif (SSS_WEBSERVER_BUILD_AS_STATIC_LIBRARY)
    message("-- ${PROJECT_NAME}: Building ${PROJECT_NAME} as a static library")
    add_library(${LIBRARY_NAME} STATIC ${SOURCES})
elseif (NOT SSS_WEBSERVER_BUILD_EXECUTABLE)
    message(FATAL_ERROR "${PROJECT_NAME}: Nothing is configured to be built")
endif()

add_library(sss::webserver ALIAS ${LIBRARY_NAME})

set_target_properties(${LIBRARY_NAME} PROPERTIES
                      OUTPUT_NAME ${PROJECT_NAME}
                      EXPORT_NAME webserver
                      VERSION ${PROJECT_VERSION}
                      SOVERSION ${PROJECT_VERSION_MAJOR}
)

target_include_directories(${LIBRARY_NAME} PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_include_directories(${LIBRARY_NAME} PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_include_directories(${LIBRARY_NAME} SYSTEM PRIVATE
    ${CPPHTTPLIB_INCLUDE_DIR}
)

target_link_libraries(${LIBRARY_NAME} PRIVATE
    Threads::Threads
    OpenSSL::SSL
    OpenSSL::Crypto
    cpp-httplib::cpp-httplib
)

target_compile_definitions(${LIBRARY_NAME} PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)
target_compile_features(${LIBRARY_NAME} PUBLIC cxx_std_17)
target_compile_options(${LIBRARY_NAME} PRIVATE -Wall -Wextra -Wpedantic -Wold-style-cast -Werror)

if (SSS_WEBSERVER_BUILD_EXECUTABLE)
    message("   Building ${PROJECT_NAME} as an executable (as well)")
    add_executable(${EXECUTABLE_NAME} src/main.cpp)
    target_link_libraries(${EXECUTABLE_NAME} PRIVATE sss::webserver)
    target_compile_definitions(${EXECUTABLE_NAME} PRIVATE
                               SSS_WEBSERVER_VERSION_MAJOR=${${PROJECT_NAME}_VERSION_MAJOR}
                               SSS_WEBSERVER_VERSION_MINOR=${${PROJECT_NAME}_VERSION_MINOR}
                               SSS_WEBSERVER_VERSION_PATCH=${${PROJECT_NAME}_VERSION_PATCH}
    )
    set_target_properties(${EXECUTABLE_NAME} PROPERTIES OUTPUT_NAME ${PROJECT_NAME})
    target_compile_features(${EXECUTABLE_NAME} PUBLIC cxx_std_17)
    target_compile_options(${EXECUTABLE_NAME} PRIVATE -Wall -Wextra -Wpedantic -Wold-style-cast -Werror)

    install(TARGETS ${EXECUTABLE_NAME}
            DESTINATION ${CMAKE_INSTALL_BINDIR}
    )
endif()

if (SSS_WEBSERVER_BUILD_AS_SHARED_LIBRARY OR SSS_WEBSERVER_BUILD_AS_STATIC_LIBRARY)
    install(TARGETS ${LIBRARY_NAME}
            EXPORT SSS_WEBSERVER_TARGETS
            DESTINATION ${CMAKE_INSTALL_LIBDIR}
    )
endif()

install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/include/sss
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(EXPORT SSS_WEBSERVER_TARGETS
        FILE ${PROJECT_NAME}Targets.cmake
        NAMESPACE sss::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/${PROJECT_NAME}
)

if (SSS_WEBSERVER_BUILD_AS_STATIC_LIBRARY)
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}Config.cmake"
         "include(CMakeFindDependencyMacro)\nfind_dependency(Threads)\nfind_dependency(OpenSSL)\nif (NOT TARGET cpp-httplib::cpp-httplib)\n    find_library(SSS_WEBSERVER_CPPHTTPLIB_LIBRARY NAMES cpp-httplib httplib REQUIRED)\n    add_library(cpp-httplib::cpp-httplib UNKNOWN IMPORTED)\n    set_target_properties(cpp-httplib::cpp-httplib PROPERTIES IMPORTED_LOCATION \"\${SSS_WEBSERVER_CPPHTTPLIB_LIBRARY}\")\nendif()\ninclude(\"\${CMAKE_CURRENT_LIST_DIR}/${PROJECT_NAME}Targets.cmake\")\n")
else()
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}Config.cmake"
         "include(\"\${CMAKE_CURRENT_LIST_DIR}/${PROJECT_NAME}Targets.cmake\")\n")
endif()

write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}ConfigVersion.cmake"
    VERSION "${PROJECT_VERSION}"
    COMPATIBILITY SameMajorVersion
)

install(FILES
        "${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}Config.cmake"
        "${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}ConfigVersion.cmake"
        DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/${PROJECT_NAME}"
)

if (SSS_WEBSERVER_BUILD_TESTS)
    enable_testing()
    find_package(GTest REQUIRED)

    add_executable(webserver_test tests/webserver_test.cpp)
    target_include_directories(webserver_test PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_compile_definitions(webserver_test PRIVATE
        CPPHTTPLIB_OPENSSL_SUPPORT
    )
    if (SSS_WEBSERVER_BUILD_EXECUTABLE)
        target_compile_definitions(webserver_test PRIVATE
            CLI_BIN_PATH="$<TARGET_FILE:${EXECUTABLE_NAME}>"
        )
    endif()
    target_link_libraries(webserver_test PRIVATE
        ${LIBRARY_NAME}
        cpp-httplib::cpp-httplib
        OpenSSL::SSL
        OpenSSL::Crypto
        GTest::gtest_main
        Threads::Threads
    )
    target_compile_features(webserver_test PUBLIC cxx_std_17)
    target_compile_options(webserver_test PRIVATE -Wall -Wextra)
    add_test(NAME webserver_test COMMAND webserver_test)
endif()

set(CPACK_GENERATOR "DEB")
set(CPACK_DEBIAN_PACKAGE_RECOMMENDS "media-types")
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
set(CPACK_DEBIAN_PACKAGE_SECTION "utils")
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_PACKAGE_VENDOR "SSS")
set(CPACK_PACKAGE_CONTACT "Bradley Marshall")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY ${PROJECT_DESCRIPTION})
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
include(CPack)
