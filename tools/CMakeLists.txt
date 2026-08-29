find_package(Threads REQUIRED)

add_executable(backstitch-demo
    backstitch_demo.c
    "${PROJECT_SOURCE_DIR}/src/local/spoof_runner.c"
)
add_dependencies(backstitch-demo spoof_bin)
target_link_libraries(backstitch-demo PRIVATE
    backstitch_project_options
    cli_options
    local_native_tail
    synthetic_plan
    spoof_sites
    flat_image
    Threads::Threads
)
target_link_options(backstitch-demo PRIVATE -Wl,--export-dynamic)

add_executable(backstitch-inject backstitch_inject.c)
add_dependencies(backstitch-inject spoof_bin)
target_link_libraries(backstitch-inject PRIVATE
    backstitch_project_options
    cli_options
    remote_transport
)
if(BACKSTITCH_STATIC_INJECTOR)
    target_link_options(backstitch-inject PRIVATE -static)
endif()

if(BACKSTITCH_BUILD_VERIFIER)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(LIBUNWIND_PTRACE REQUIRED IMPORTED_TARGET
                      libunwind-ptrace)
    find_path(SFRAME_INCLUDE_DIR NAMES sframe-api.h)
    find_library(SFRAME_LIBRARY NAMES sframe)
    if(NOT SFRAME_INCLUDE_DIR OR NOT SFRAME_LIBRARY)
        message(FATAL_ERROR "libsframe headers and library were not found")
    endif()

    add_executable(backstitch-verify
        backstitch_verify.c
        "${PROJECT_SOURCE_DIR}/src/verify/ptrace_session.c"
        "${PROJECT_SOURCE_DIR}/src/verify/sframe_walk.c"
        "${PROJECT_SOURCE_DIR}/src/verify/stack_observer.c"
        "${PROJECT_SOURCE_DIR}/src/verify/technique.c"
        "${PROJECT_SOURCE_DIR}/src/verify/trace.c"
    )
    add_dependencies(backstitch-verify spoof_bin)
    target_include_directories(backstitch-verify PRIVATE
        "${SFRAME_INCLUDE_DIR}"
    )
    target_link_libraries(backstitch-verify PRIVATE
        backstitch_project_options
        cli_options
        remote_transport
        process_maps
        synthetic_plan
        PkgConfig::LIBUNWIND_PTRACE
        "${SFRAME_LIBRARY}"
    )
endif()
