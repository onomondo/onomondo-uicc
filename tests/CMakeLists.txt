# Copyright (c) 2024 Onomondo ApS. All rights reserved.
# SPDX-License-Identifier: GPL-3.0-only

# Enable testing for current directory and below.
enable_testing()

# CONFIG_COMPACT_STORAGE leaves the file functions to the device.
if(CONFIG_COMPACT_STORAGE)
	target_sources(storage PRIVATE ${PROJECT_SOURCE_DIR}/src/softsim/fs.c)
endif()

# ss_add_test(<name> [FILES] [STDERR] [NO_OK] [LIBS <lib>...] [SOURCES <src>...]) builds <name>.c and SOURCES
# and runs it in a fresh <name>.run directory, on a copy of files/ with FILES. Its stdout (plus stderr with
# STDERR) must match <name>.ok, unless NO_OK.
function(ss_add_test name)
	cmake_parse_arguments(ARG "FILES;STDERR;NO_OK" "" "LIBS;SOURCES" ${ARGN})
	add_executable(${name} ${name}.c ${ARG_SOURCES})
	if(CONFIG_COMPACT_STORAGE AND "storage" IN_LIST ARG_LIBS)
		target_sources(${name} PRIVATE ${PROJECT_SOURCE_DIR}/tests/hex_fs.c)
	endif()
	target_include_directories(${name} PRIVATE ${PROJECT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/include)
	target_link_libraries(${name} PRIVATE ${ARG_LIBS})
	target_compile_options(${name} PRIVATE -UNDEBUG) # the checks are assert()s
	set(cmd "rm -rf ${name}.run && mkdir ${name}.run && cd ${name}.run")
	if(ARG_FILES)
		string(APPEND cmd " && cp -R '${PROJECT_SOURCE_DIR}/files' .")
	endif()
	string(APPEND cmd " && '$<TARGET_FILE:${name}>' > ${name}.out")
	if(ARG_STDERR)
		string(APPEND cmd " 2>&1")
	endif()
	string(APPEND cmd " || { cat ${name}.out; exit 1; }")
	if(NOT ARG_NO_OK)
		string(APPEND cmd " && diff -u --strip-trailing-cr '${CMAKE_CURRENT_SOURCE_DIR}/${name}.ok' ${name}.out")
	endif()
	add_test(NAME ${name} COMMAND sh -c "${cmd}")
endfunction()

add_subdirectory(access)
add_subdirectory(access_sw)
add_subdirectory(apdu)
add_subdirectory(app_transact)
add_subdirectory(btlv)
add_subdirectory(create_file)
add_subdirectory(ctlv)
add_subdirectory(stray_terminal_response)
add_subdirectory(proactive)
if(NOT CONFIG_DISABLE_SMS)
	add_subdirectory(aes)
	add_subdirectory(fs_chg)
	add_subdirectory(ota)
	# exercises the whole ENVELOPE -> SMS -> remote command -> REFRESH chain
	add_subdirectory(envelope)
	add_subdirectory(refresh)
	add_subdirectory(sms)
	add_subdirectory(terminal_response)
else()
	add_subdirectory(opt_out)
endif()
add_subdirectory(fcp)
add_subdirectory(file_id)
add_subdirectory(get_response)
add_subdirectory(list)
add_subdirectory(record_bounds)
add_subdirectory(record_current)
if(NOT CONFIG_COMPACT_STORAGE) # counts the writes of the text storage
	add_subdirectory(storage)
endif()
add_subdirectory(storage_compact)
add_subdirectory(utils)
add_subdirectory(pin)
add_subdirectory(read_binary)
add_subdirectory(read_on_df)
add_subdirectory(select)
add_subdirectory(suspend)
add_subdirectory(init)

add_test(NAME sfi_check COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/sfi_check.sh)
add_subdirectory(key_scrub)

if(CONFIG_BUILD_FUZZERS)
	add_subdirectory(fuzz)
endif()
