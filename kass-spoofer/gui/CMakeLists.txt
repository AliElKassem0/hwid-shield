cmake_minimum_required(VERSION 3.20)
project(kass-gui LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(kass-gui WIN32
    src/main.cpp
    src/cleaner.cpp
    src/kass-gui.manifest
)

target_include_directories(kass-gui PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../shared
)

target_link_libraries(kass-gui PRIVATE
    advapi32
    comctl32
    shell32
    user32
    gdi32
    kernel32
    ole32
)

if(MSVC)
    target_compile_options(kass-gui PRIVATE /W4)
    target_link_options(kass-gui PRIVATE /MANIFEST:NO)
endif()
