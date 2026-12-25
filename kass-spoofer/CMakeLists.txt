cmake_minimum_required(VERSION 3.20)
project(kass-spoofer LANGUAGES CXX)

# User-mode loader (builds with CMake / MSVC)
add_subdirectory(loader)
add_subdirectory(gui)

# The kernel driver (kass.sys) must be built separately with MSBuild + WDK:
#   msbuild driver\kass.vcxproj /p:Configuration=Release /p:Platform=x64
#
# After building:
#   kass-loader install <path-to-kass.sys>
#   kass-loader load
#   kass-loader spoof all
