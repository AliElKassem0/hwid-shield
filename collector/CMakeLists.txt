add_library(collector-lib STATIC
    src/types.cpp
    src/crypto.cpp
    src/collector.cpp
)

target_include_directories(collector-lib PUBLIC src)

target_link_libraries(collector-lib PUBLIC
    setupapi
    iphlpapi
    advapi32
)

add_executable(hwid-collector src/main.cpp)
target_link_libraries(hwid-collector PRIVATE collector-lib)
