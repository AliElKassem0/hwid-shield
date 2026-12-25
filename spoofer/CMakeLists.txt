set(SHARED_SOURCES
    src/hooking.cpp
    src/spoof_profiles.cpp
)

add_executable(hwid-spoofer
    src/main.cpp
    ${SHARED_SOURCES}
)

target_include_directories(hwid-spoofer PRIVATE src)
target_link_libraries(hwid-spoofer PRIVATE advapi32)

add_library(spoof-dll SHARED
    dll/spoof_dll.cpp
    dll/hooks/disk_hook.cpp
    dll/hooks/bios_hook.cpp
    dll/hooks/network_hook.cpp
    dll/hooks/gpu_hook.cpp
    dll/hooks/registry_hook.cpp
    ${SHARED_SOURCES}
)

target_include_directories(spoof-dll PRIVATE src dll dll/hooks)
target_link_libraries(spoof-dll PRIVATE setupapi iphlpapi advapi32)
