cmake_minimum_required(VERSION 3.20)
project(kass-loader LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(kass-loader
    src/main.cpp
    src/service.cpp
    src/comms.cpp
    src/dse_bypass.cpp
)

target_include_directories(kass-loader PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../shared
)

# SCM + device I/O APIs + process enumeration
target_link_libraries(kass-loader PRIVATE
    advapi32
    kernel32
    psapi
)

if(MSVC)
    target_compile_options(kass-loader PRIVATE /W4 /WX)
else()
    target_compile_options(kass-loader PRIVATE -Wall -Wextra -Werror)
endif()
