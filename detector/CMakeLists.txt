add_library(detector-lib STATIC
    src/detector.cpp
    src/timing_checks.cpp
    src/cross_reference.cpp
    src/registry_analyzer.cpp
    src/integrity_scanner.cpp
    src/module_scanner.cpp
    src/scoring.cpp
)

target_include_directories(detector-lib PUBLIC src)

target_link_libraries(detector-lib PUBLIC
    advapi32
    setupapi
    iphlpapi
    psapi
)

add_executable(hwid-detector src/main.cpp)
target_link_libraries(hwid-detector PRIVATE detector-lib)
