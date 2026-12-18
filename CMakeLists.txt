cmake_minimum_required(VERSION 3.25)
if(POLICY CMP0091)
    cmake_policy(SET CMP0091 NEW)
endif()
if(POLICY CMP0141)
    cmake_policy(SET CMP0141 NEW)
endif()
set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT "$<$<CONFIG:Debug,RelWithDebInfo>:Embedded>")
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:DebugDLL>")
project(ZeroTerm VERSION 0.4.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT WIN32)
    message(FATAL_ERROR "ZeroTerm targets Windows (Win32 + Direct2D/DirectWrite + Windows CNG).")
endif()

# Common compiler flags (zero third-party dependencies — Windows SDK + C++20 STL only)
add_library(zeroterm_options INTERFACE)
target_compile_features(zeroterm_options INTERFACE cxx_std_20)
target_compile_definitions(zeroterm_options INTERFACE
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    WINVER=0x0A00
    _WIN32_WINNT=0x0A00
)
if(MSVC)
    target_compile_options(zeroterm_options INTERFACE
        /W4
        /w45038
        /permissive-
        /Zc:__cplusplus
        /utf-8
        /EHsc
        /sdl
        $<$<CONFIG:Release>:/O2 /Oi /GL>
    )
    target_link_options(zeroterm_options INTERFACE
        /DYNAMICBASE
        /NXCOMPAT
        $<$<CONFIG:Release>:/LTCG /OPT:REF /OPT:ICF>
    )
endif()

# Core engine library (headless: VT parser, buffer, crypto, SSH-2, security, config)
add_library(zeroterm_core STATIC
    src/vt/parser.cpp
    src/vt/buffer.cpp
    src/crypto/cng.cpp
    src/crypto/curve25519.cpp
    src/crypto/chacha20_poly1305.cpp
    src/crypto/openssh_key.cpp
    src/security/credential_store.cpp
    src/security/known_hosts.cpp
    src/config/toml_mini.cpp
    src/config/config.cpp
    src/config/profile_store.cpp
    src/config/session_store.cpp
    src/pty/conpty_session.cpp
    src/ssh/ssh_transport.cpp
    src/ssh/sftp_client.cpp
    src/ssh/ssh_session.cpp
)
target_include_directories(zeroterm_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(zeroterm_core PUBLIC
    zeroterm_options
    ws2_32
    bcrypt
    advapi32
    crypt32
    shell32
    ole32
)

# Native Win32 + Direct2D/DirectWrite GUI executable
add_executable(ZeroTerm WIN32
    src/main.cpp
    src/zeroterm.rc
    src/zeroterm.manifest
    src/ui/renderer.cpp
    src/ui/input.cpp
    src/ui/profile_dialog.cpp
    src/ui/settings_view.cpp
    src/ui/sftp_view.cpp
    src/ui/window.cpp
)
target_link_libraries(ZeroTerm PRIVATE
    zeroterm_core
    d2d1
    d3d11
    dxgi
    dcomp
    dxguid
    runtimeobject
    dwrite
    dwmapi
    windowscodecs
    comctl32
    user32
    gdi32
)

# Copy example config alongside binary
add_custom_command(TARGET ZeroTerm POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E make_directory "$<TARGET_FILE_DIR:ZeroTerm>/config"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_CURRENT_SOURCE_DIR}/config/zeroterm.example.toml"
        "$<TARGET_FILE_DIR:ZeroTerm>/config/zeroterm.example.toml"
)

# Unit Tests (zero third-party test framework)
enable_testing()
add_executable(zeroterm_tests
    tests/test_main.cpp
    tests/test_crypto.cpp
    tests/test_vt.cpp
    tests/test_security.cpp
    tests/test_config.cpp
    tests/test_sftp.cpp
)
target_link_libraries(zeroterm_tests PRIVATE zeroterm_core)
add_test(NAME zeroterm_unit_tests COMMAND zeroterm_tests)
