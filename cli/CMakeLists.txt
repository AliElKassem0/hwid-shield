add_executable(hwid-shield
    src/main.cpp
    src/test_runner.cpp
    src/report.cpp
    src/html_report.cpp
    src/server.cpp
    ../spoofer/src/hooking.cpp
    ../spoofer/src/spoof_profiles.cpp
)

target_include_directories(hwid-shield PRIVATE
    src
    ../spoofer/src
    ../collector/src
    ../detector/src
)

target_link_libraries(hwid-shield PRIVATE
    collector-lib
    detector-lib
    advapi32
    ws2_32
    shell32
)

# Copy dashboard to output directory
add_custom_command(TARGET hwid-shield POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E make_directory
        "$<TARGET_FILE_DIR:hwid-shield>/dashboard"
    COMMAND ${CMAKE_COMMAND} -E copy
        "${CMAKE_CURRENT_SOURCE_DIR}/../dashboard/app.html"
        "$<TARGET_FILE_DIR:hwid-shield>/dashboard/app.html"
)
