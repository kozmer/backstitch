add_library(process_maps STATIC process/maps.c)
target_link_libraries(process_maps PRIVATE backstitch_project_options)
target_include_directories(process_maps PUBLIC "${PROJECT_SOURCE_DIR}/src")

add_library(cli_options STATIC cli/options.c)
target_link_libraries(cli_options PRIVATE backstitch_project_options)
target_include_directories(cli_options PUBLIC "${PROJECT_SOURCE_DIR}/src")

add_library(flat_image STATIC core/image.c)
target_link_libraries(flat_image PRIVATE backstitch_project_options)
target_include_directories(flat_image PUBLIC "${PROJECT_SOURCE_DIR}/src")

add_library(diagnostic STATIC core/diagnostic.c)
target_link_libraries(diagnostic PRIVATE backstitch_project_options)
target_include_directories(diagnostic PUBLIC "${PROJECT_SOURCE_DIR}/src")

add_library(unwind_image_cache STATIC unwind/image_cache.c)
target_link_libraries(unwind_image_cache PRIVATE backstitch_project_options)
target_include_directories(unwind_image_cache PUBLIC "${PROJECT_SOURCE_DIR}/src")

add_library(sframe_resolver STATIC unwind/sframe_resolver.c)
target_link_libraries(sframe_resolver PRIVATE
    backstitch_project_options
    diagnostic
    unwind_image_cache
)
target_include_directories(sframe_resolver PUBLIC "${PROJECT_SOURCE_DIR}/src")

add_library(eh_frame_resolver STATIC
    unwind/eh_frame_resolver.c
    unwind/eh_frame_decode.c
    unwind/eh_frame_parse.c
)
target_link_libraries(eh_frame_resolver PRIVATE
    backstitch_project_options
    diagnostic
    unwind_image_cache
)
target_include_directories(eh_frame_resolver PUBLIC "${PROJECT_SOURCE_DIR}/src")

add_library(spoof_sites STATIC local/spoof_sites.c)
target_link_libraries(spoof_sites PRIVATE
    backstitch_project_options
    diagnostic
    sframe_resolver
    eh_frame_resolver
    ${CMAKE_DL_LIBS}
)
target_include_directories(spoof_sites PUBLIC "${PROJECT_SOURCE_DIR}/src")

add_library(local_native_tail STATIC local/native_tail.c)
target_link_libraries(local_native_tail PRIVATE
    backstitch_project_options
    process_maps
)
target_include_directories(local_native_tail PUBLIC "${PROJECT_SOURCE_DIR}/src")

add_library(synthetic_plan STATIC
    synthetic/plan.c
    synthetic/donors.c
)
target_link_libraries(synthetic_plan PRIVATE backstitch_project_options)
target_include_directories(synthetic_plan PUBLIC "${PROJECT_SOURCE_DIR}/src")

add_library(remote_transport STATIC
    remote/remote_elf.c
    remote/remote_inject.c
    remote/remote_process.c
    remote/ptrace_session.c
)
target_link_libraries(remote_transport PRIVATE
    backstitch_project_options
    diagnostic
    flat_image
    process_maps
    synthetic_plan
    sframe_resolver
    eh_frame_resolver
)
target_include_directories(remote_transport PUBLIC "${PROJECT_SOURCE_DIR}/src")

add_executable(spoof_image payload/spoof.S)
target_link_libraries(spoof_image PRIVATE backstitch_project_options)
set_target_properties(spoof_image PROPERTIES
    OUTPUT_NAME spoof
    SUFFIX .elf
)
target_link_options(spoof_image PRIVATE
    -nostdlib
    -no-pie
    -Wl,--build-id=none
    -Wl,-e,spoof_entry
)

find_program(objcopy NAMES objcopy llvm-objcopy)
if(NOT objcopy)
    message(FATAL_ERROR "objcopy is required to extract spoof.bin")
endif()

set(spoof_bin "${PROJECT_BINARY_DIR}/spoof.bin")
add_custom_command(
    OUTPUT "${spoof_bin}"
    COMMAND "${objcopy}" --dump-section .spoof=${spoof_bin}
            $<TARGET_FILE:spoof_image>
    DEPENDS spoof_image
    COMMENT "extracting reloc-free spoof.bin"
    VERBATIM
)
add_custom_target(spoof_bin ALL DEPENDS "${spoof_bin}")
