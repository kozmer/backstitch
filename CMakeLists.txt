cmake_minimum_required(VERSION 3.16)
project(backstitch LANGUAGES C ASM)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")

option(BACKSTITCH_BUILD_VERIFIER
       "build optional FP/DWARF/SFrame verifier" OFF)
option(BACKSTITCH_BUILD_DOCUMENTATION
       "build API documentation with Doxygen" OFF)
option(BACKSTITCH_STATIC_INJECTOR
       "link backstitch-inject as a self-contained static elf" OFF)

add_library(backstitch_project_options INTERFACE)

target_include_directories(backstitch_project_options INTERFACE
    "${PROJECT_SOURCE_DIR}/src"
)
target_compile_definitions(backstitch_project_options INTERFACE
    $<$<COMPILE_LANGUAGE:C>:_GNU_SOURCE>
)
target_compile_options(backstitch_project_options INTERFACE
    $<$<COMPILE_LANGUAGE:C>:-Wall>
    $<$<COMPILE_LANGUAGE:C>:-Wextra>
    $<$<COMPILE_LANGUAGE:C>:-Wpedantic>
    $<$<COMPILE_LANGUAGE:C>:-Wformat=2>
    $<$<COMPILE_LANGUAGE:C>:-Wstrict-prototypes>
    $<$<COMPILE_LANGUAGE:C>:-Wmissing-prototypes>
    $<$<COMPILE_LANGUAGE:C>:-Wshadow>
    $<$<COMPILE_LANGUAGE:C>:-Wvla>
    $<$<COMPILE_LANGUAGE:C>:-fno-omit-frame-pointer>
    $<$<COMPILE_LANGUAGE:C>:-fno-optimize-sibling-calls>
    $<$<COMPILE_LANGUAGE:C>:-fasynchronous-unwind-tables>
    $<$<COMPILE_LANGUAGE:C>:-Wa,--gsframe>
)
target_link_options(backstitch_project_options INTERFACE
    -Wl,-z,noexecstack
)

add_subdirectory(src)
add_subdirectory(tools)

if(BACKSTITCH_BUILD_DOCUMENTATION)
    add_subdirectory(docs)
endif()
