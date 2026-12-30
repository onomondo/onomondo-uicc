# Copyright (c) 2026 Onomondo ApS. All rights reserved.
# SPDX-License-Identifier: GPL-3.0-only

# libFuzzer targets. Enabled with -DCONFIG_BUILD_FUZZERS=y (clang only).
#
# Each binary serves two purposes:
#   ctest   `<target> <corpus> -runs=0` replays the seed corpus and exits. It is
#           deterministic and sub-second, so it runs on every PR and turns a
#           fixed crash into a permanent regression test.
#   CI job  `<target> <corpus> -max_total_time=N` does the actual searching, and
#           is gated to the release-please PR and manual dispatch.
#           See the `fuzz` job in .github/workflows/fuzz.yml.

find_package(Python3 REQUIRED COMPONENTS Interpreter)

set(corpus_dir ${CMAKE_CURRENT_BINARY_DIR}/corpus)

# init_test.c is the short-form modem transcript; app_transact_test.c carries the
# extended-length encodings. Both are DEPENDS so the corpus regenerates when
# either transcript changes.
set(init_transcript ${PROJECT_SOURCE_DIR}/tests/init/init_test.c)
set(app_transcript ${PROJECT_SOURCE_DIR}/tests/app_transact/app_transact_test.c)

add_custom_command(
	OUTPUT ${corpus_dir}/.stamp
	COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/gen_corpus.py
			--transcript ${init_transcript}
			--transcript ${app_transcript}
			--out ${corpus_dir}
	COMMAND ${CMAKE_COMMAND} -E touch ${corpus_dir}/.stamp
	DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/gen_corpus.py ${init_transcript} ${app_transcript}
	COMMENT "Generating fuzz seed corpus"
	VERBATIM
)
add_custom_target(fuzz_corpus DEPENDS ${corpus_dir}/.stamp)

# -fsanitize=fuzzer is added per target; the coverage instrumentation the
# fuzzer feeds on is applied tree-wide by the top-level CMakeLists.
function(add_fuzz_target name source corpus)
	add_executable(${name} ${source})
	target_include_directories(${name} PRIVATE ${PROJECT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/include)
	target_compile_options(${name} PRIVATE -fsanitize=fuzzer)
	target_link_options(${name} PRIVATE -fsanitize=fuzzer)
	add_dependencies(${name} fuzz_corpus)

	add_test(NAME ${name}_corpus COMMAND ${name} ${corpus_dir}/${corpus} -runs=0)
endfunction()

# ss_transact() and ss_application_apdu_transact() share a signature but not a
# parser, so the same harness covers both.
foreach(entry IN ITEMS ss_transact ss_application_apdu_transact)
	if(entry STREQUAL "ss_transact")
		set(target fuzz_apdu_t0)
	else()
		set(target fuzz_apdu_app)
	endif()

	add_fuzz_target(${target} fuzz_apdu.c apdu)
	target_compile_definitions(${target} PRIVATE
		FUZZ_ENTRY=${entry}
		SS_FUZZ_FILES_SRC="${PROJECT_SOURCE_DIR}/files"
	)
	# Order matters: these are plain static archives with no declared
	# interdependencies, and milenage pulls aes_128_encrypt_block out of
	# crypto. Same order as tests/init.
	target_link_libraries(${target} PRIVATE uicc milenage crypto storage)
endforeach()

# The wire-format parser itself: both entry points truncate requests before
# parsing, so the extended-Lc arithmetic past 260 bytes is only reachable here.
add_fuzz_target(fuzz_apdu_parse fuzz_apdu_parse.c apdu)
target_link_libraries(fuzz_apdu_parse PRIVATE uicc)

# The profile parser lives in the utils library, which is optional.
if(TARGET utils)
	add_fuzz_target(fuzz_profile fuzz_profile.c profile)
	target_link_libraries(fuzz_profile PRIVATE utils uicc)
else()
	message(STATUS "Fuzz: skipping fuzz_profile (needs -DCONFIG_USE_UTILS=y)")
endif()

# SCP81 parsers fed from the network: trigger, expanded format, HTTP.
# Seeds are the test vectors (tests/scp81/seeds.txt).
if(CONFIG_SCP81)
	set(scp81_seeds ${PROJECT_SOURCE_DIR}/tests/scp81/seeds.txt)
	add_custom_command(
		OUTPUT ${corpus_dir}/scp81.stamp
		COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scp81_seeds.py ${scp81_seeds} ${corpus_dir}
		COMMAND ${CMAKE_COMMAND} -E touch ${corpus_dir}/scp81.stamp
		DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/scp81_seeds.py ${scp81_seeds}
		COMMENT "Generating SCP81 fuzz seed corpus"
		VERBATIM
	)
	add_custom_target(fuzz_corpus_scp81 DEPENDS ${corpus_dir}/scp81.stamp)
	foreach(t trigger expanded http)
		string(TOUPPER ${t} T)
		add_fuzz_target(fuzz_scp81_${t} fuzz_scp81.c scp81_${t})
		add_dependencies(fuzz_scp81_${t} fuzz_corpus_scp81)
		target_compile_definitions(fuzz_scp81_${t} PRIVATE FUZZ_SCP81_${T})
		target_link_libraries(fuzz_scp81_${t} PRIVATE uicc)
	endforeach()
endif()
