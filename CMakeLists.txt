cmake_minimum_required(VERSION 3.21)
project(keel_http VERSION 1.1.0 LANGUAGES CXX)

option(KEEL_HTTP_NO_EXCEPTIONS_RTTI "Compile keel_http without C++ exceptions and RTTI" OFF)
option(KEEL_HTTP_USE_KEEL_NET "Force pure keel::net + Native TLS 1.3 HTTP/WS client backend" OFF)
option(KEEL_HTTP_BUILD_TESTS "Build keel_http unit tests and header purity checks" ${PROJECT_IS_TOP_LEVEL})

if(NOT TARGET keel::keel)
    find_package(keel QUIET CONFIG)
endif()
if(NOT TARGET keel::keel)
    include(FetchContent)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/keel/CMakeLists.txt" AND NOT DEFINED FETCHCONTENT_SOURCE_DIR_KEEL)
        set(FETCHCONTENT_SOURCE_DIR_KEEL "${CMAKE_CURRENT_SOURCE_DIR}/third_party/keel" CACHE PATH "Local keel checkout")
    elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../keel/CMakeLists.txt" AND NOT DEFINED FETCHCONTENT_SOURCE_DIR_KEEL)
        set(FETCHCONTENT_SOURCE_DIR_KEEL "${CMAKE_CURRENT_SOURCE_DIR}/../keel" CACHE PATH "Local keel checkout")
    endif()
    if(KEEL_HTTP_NO_EXCEPTIONS_RTTI)
        set(KEEL_NO_EXCEPTIONS_RTTI ON CACHE BOOL "" FORCE)
    endif()
    FetchContent_Declare(
        keel
        GIT_REPOSITORY https://github.com/keelcpp/keel.git
        GIT_TAG        db60e336f83ea45ff9e6c70bf604c9810551119a
    )
    FetchContent_MakeAvailable(keel)
endif()

if(NOT EMSCRIPTEN)
    if(NOT TARGET keel::net)
        if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../net/CMakeLists.txt")
            if(KEEL_HTTP_NO_EXCEPTIONS_RTTI)
                set(KEEL_NET_NO_EXCEPTIONS_RTTI ON CACHE BOOL "" FORCE)
            endif()
            set(KEEL_NET_BUILD_TESTS OFF CACHE BOOL "" FORCE)
            add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../net" "${CMAKE_CURRENT_BINARY_DIR}/_deps/keel_net")
        else()
            find_package(keel_net QUIET CONFIG)
            if(TARGET keel::keel_net AND NOT TARGET keel::net)
                add_library(keel::net ALIAS keel::keel_net)
            endif()
        endif()
    endif()
    if(NOT TARGET keel::net)
        include(FetchContent)
        if(KEEL_HTTP_NO_EXCEPTIONS_RTTI)
            set(KEEL_NET_NO_EXCEPTIONS_RTTI ON CACHE BOOL "" FORCE)
        endif()
        set(KEEL_NET_BUILD_TESTS OFF CACHE BOOL "" FORCE)
        FetchContent_Declare(
            keel_net
            GIT_REPOSITORY https://github.com/keelcpp/net.git
            GIT_TAG        main
        )
        FetchContent_MakeAvailable(keel_net)
    endif()
endif()

add_library(keel_http STATIC
    src/http.cpp
)
add_library(keel::http ALIAS keel_http)

target_compile_features(keel_http PUBLIC cxx_std_20)
set_target_properties(keel_http PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON
)

target_include_directories(keel_http PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

target_link_libraries(keel_http PUBLIC keel::keel)
if(NOT EMSCRIPTEN)
    target_link_libraries(keel_http PRIVATE keel::net)
    if(KEEL_HTTP_USE_KEEL_NET)
        target_compile_definitions(keel_http PRIVATE KEEL_HTTP_USE_KEEL_NET=1)
    endif()
endif()

set(KEEL_HTTP_LINKED_CURL OFF)
if(WIN32)
    if(NOT KEEL_HTTP_USE_KEEL_NET)
        target_link_libraries(keel_http PRIVATE winhttp)
    endif()
elseif(EMSCRIPTEN)
    target_link_options(keel_http PUBLIC "SHELL:-s FETCH=1" "-lwebsocket.js")
else()
    find_package(Threads REQUIRED)
    target_link_libraries(keel_http PRIVATE Threads::Threads)
    if(NOT KEEL_HTTP_USE_KEEL_NET)
        find_package(CURL QUIET)
        if(CURL_FOUND)
            set(KEEL_HTTP_LINKED_CURL ON)
            target_link_libraries(keel_http PRIVATE CURL::libcurl)
            target_compile_definitions(keel_http PRIVATE KEEL_HTTP_HAS_CURL=1)
        endif()
    endif()
endif()

if(MSVC)
    target_compile_options(keel_http PRIVATE /W4 /utf-8)
    if(KEEL_HTTP_NO_EXCEPTIONS_RTTI)
        string(REGEX REPLACE "/EH[a-z]+" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
        string(REGEX REPLACE "/GR" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
        target_compile_options(keel_http PUBLIC /EHs-c- /GR-)
        target_compile_definitions(keel_http PUBLIC _HAS_EXCEPTIONS=0)
    endif()
else()
    target_compile_options(keel_http PRIVATE -Wall -Wextra -Wpedantic)
    if(KEEL_HTTP_NO_EXCEPTIONS_RTTI)
        target_compile_options(keel_http PUBLIC -fno-exceptions -fno-rtti)
    endif()
endif()

if(KEEL_HTTP_BUILD_TESTS)
    enable_testing()
endif()

if(COMMAND keel_enforce_guidelines)
    keel_enforce_guidelines(keel_http
        SCOPE ALL
        BAN_RAW_INTS ALL
        BAN_RAW_FLOATS ALL
        HEADERS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/include"
        STANDALONE_HEADERS ${KEEL_HTTP_BUILD_TESTS}
        TEST_NAME test_guidelines_headers
        WARNINGS OFF
    )
endif()

include(CMakePackageConfigHelpers)
install(TARGETS keel_http EXPORT keel_httpTargets
    ARCHIVE DESTINATION lib
    LIBRARY DESTINATION lib
    RUNTIME DESTINATION bin
)
install(DIRECTORY include/keel DESTINATION include)
install(EXPORT keel_httpTargets
    FILE keel_httpTargets.cmake
    NAMESPACE keel::
    DESTINATION lib/cmake/keel_http
)
configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/keel_httpConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/keel_httpConfig.cmake"
    INSTALL_DESTINATION lib/cmake/keel_http
)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/keel_httpConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/keel_httpConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/keel_httpConfigVersion.cmake"
    DESTINATION lib/cmake/keel_http
)

if(KEEL_HTTP_BUILD_TESTS)
    add_executable(test_http tests/test_http.cpp)
    target_link_libraries(test_http PRIVATE keel::http)
    if(NOT EMSCRIPTEN)
        target_link_libraries(test_http PRIVATE keel::net)
    endif()
    if(MSVC)
        target_compile_options(test_http PRIVATE /W4 /utf-8)
    else()
        target_compile_options(test_http PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    if(COMMAND keel_enforce_guidelines)
        keel_enforce_guidelines(test_http
            SCOPE ALL
            BAN_RAW_INTS ALL
            BAN_RAW_FLOATS ALL
            WARNINGS OFF
        )
    endif()

    add_test(NAME test_http COMMAND test_http)

    set(KEEL_STD_INC_ALL ${CMAKE_CXX_STANDARD_INCLUDE_DIRECTORIES} ${CMAKE_CXX_IMPLICIT_INCLUDE_DIRECTORIES})
    string(REPLACE ";" "|" KEEL_STD_INC_JOINED "${KEEL_STD_INC_ALL}")
    get_target_property(KEEL_CORE_INC_DIRS keel::keel INTERFACE_INCLUDE_DIRECTORIES)
    set(KEEL_DEP_INC_LIST "")
    foreach(INC_ENTRY IN LISTS KEEL_CORE_INC_DIRS)
        string(REGEX REPLACE "^\\$<BUILD_INTERFACE:(.+)>$" "\\1" CLEAN_INC "${INC_ENTRY}")
        if(EXISTS "${CLEAN_INC}")
            list(APPEND KEEL_DEP_INC_LIST "${CLEAN_INC}")
        endif()
    endforeach()
    string(REPLACE ";" "|" KEEL_DEP_INC_JOINED "${KEEL_DEP_INC_LIST}")

    add_test(
        NAME test_header_purity
        COMMAND ${CMAKE_COMMAND}
            "-DKEEL_INCLUDE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/include"
            "-DKEEL_DEP_INC_DIRS=${KEEL_DEP_INC_JOINED}"
            "-DCOMPILER_PATH=${CMAKE_CXX_COMPILER}"
            "-DCOMPILER_ID=${CMAKE_CXX_COMPILER_ID}"
            "-DSTD_INC_DIRS=${KEEL_STD_INC_JOINED}"
            "-DCMAKE_BINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/CheckHeaderPurity.cmake"
    )
endif()
