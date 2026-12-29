#
# Copyright (C) 2015-2015 Oleg Alexeenkov
# Copyright (C) 2015-2020 Felix Weinrank
#
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions
# are met:
# 1. Redistributions of source code must retain the above copyright
#    notice, this list of conditions and the following disclaimer.
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
# 3. Neither the name of the project nor the names of its contributors
#    may be used to endorse or promote products derived from this software
#    without specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
# ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
# ARE DISCLAIMED. IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
# OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
# HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
# LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
# OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
# SUCH DAMAGE.
#

#################################################
# INCLUDE MODULES
#################################################

include(CheckIncludeFile)

include(CMakeParseArguments)

# Register tests normally, using switch2pc as the CTest execution adapter on Switch.
if (SCTP_SWITCH)
	set(SWITCH_TEST_OUTPUT_DIR "${CMAKE_BINARY_DIR}/devkitpro-test-apps" CACHE PATH
		"Directory for packaged CTest NRO applications")
	set(SWITCH2PC_RUNNER "" CACHE FILEPATH "Path to switch2pc/scripts/action_run.sh")
	if (NOT SWITCH2PC_RUNNER OR NOT EXISTS "${SWITCH2PC_RUNNER}")
		message(FATAL_ERROR "Set SWITCH2PC_RUNNER to switch2pc/scripts/action_run.sh")
	endif ()
endif ()

function(sctp_add_test)
	cmake_parse_arguments(SCTP_TEST "" "NAME" "COMMAND" ${ARGN})
	if (NOT SCTP_TEST_NAME OR NOT SCTP_TEST_COMMAND)
		message(FATAL_ERROR "sctp_add_test requires NAME and COMMAND")
	endif ()

	if (SCTP_SWITCH)
		list(GET SCTP_TEST_COMMAND 0 _test_executable)
		list(REMOVE_AT SCTP_TEST_COMMAND 0)
		if (NOT TARGET "${_test_executable}")
			message(FATAL_ERROR "Switch test ${SCTP_TEST_NAME} refers to unknown target ${_test_executable}")
		endif ()
		set(_nro "${SWITCH_TEST_OUTPUT_DIR}/apps/${_test_executable}.nro")
		add_test(NAME ${SCTP_TEST_NAME}
			COMMAND "${SWITCH2PC_RUNNER}" "${_nro}" --duration 600000)
		set(_hos_argv "${SCTP_TEST_NAME}")
		foreach (_argument IN LISTS SCTP_TEST_COMMAND)
			string(APPEND _hos_argv " ${_argument}")
		endforeach ()
		set_tests_properties(${SCTP_TEST_NAME} PROPERTIES
			ENVIRONMENT "HOS_ARGV=${_hos_argv}"
			SCTP_SWITCH_EXECUTABLE "${_test_executable}")
	else ()
		add_test(NAME ${SCTP_TEST_NAME} COMMAND ${SCTP_TEST_COMMAND})
	endif ()
endfunction ()


#################################################
# CHECK INCLUDES
#################################################

include_directories(${CMAKE_SOURCE_DIR}/usrsctplib)


#################################################
# OS DEPENDENT
#################################################

if (CMAKE_SYSTEM_NAME MATCHES "Linux")
	add_definitions(-D_GNU_SOURCE)
endif ()

if (CMAKE_SYSTEM_NAME MATCHES "Darwin" OR CMAKE_SYSTEM_NAME MATCHES "iOS")
	add_definitions(-D__APPLE_USE_RFC_2292)
endif ()

if (MSYS OR MINGW)
	message(STATUS "MSYS / MINGW")
	add_definitions(-D__USE_MINGW_ANSI_STDIO)
	# 0x0601 = Windows 7 API
	add_definitions(-DWINVER=0x0601)
	add_definitions(-D_WIN32_WINNT=0x0601)

	if (CMAKE_C_COMPILER_ID MATCHES "GNU")
		message(STATUS "MSYS / MINGW + GCC")
		set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-format")
	endif ()
endif ()


#################################################
# MISC
#################################################

find_package(Threads)


#################################################
# PROGRAMS
#################################################

list(APPEND check_programs
	chargen_server_upcall.c
	client.c
	client_upcall.c
	daytime_server.c
	daytime_server_upcall.c
	discard_server.c
	discard_server_upcall.c
	echo_server.c
	echo_server_upcall.c
	ekr_client.c
	ekr_loop.c
	ekr_loop_upcall.c
	ekr_peer.c
	ekr_server.c
	http_client.c
	http_client_upcall.c
	rtcweb.c
	st_client.c
	test_getaddrs.c
	test_libmgmt.c
	test_timer.c
	tsctp.c
	tsctp_upcall.c
)

# These AF_CONN regression tests do not require POSIX threads.
list(APPEND check_programs test_reset_unordered.c)
list(APPEND check_programs test_reset_multiple.c)
list(APPEND check_programs test_sync_conninput_reentrancy.c)
list(APPEND check_programs test_unaccepted_callback.c)
list(APPEND check_programs test_callback_reentrancy.c)

# MinGW supplies pthreads through winpthreads; keep these tests excluded from
# native MSVC, which does not provide the POSIX threading API.
if (NOT WIN32 OR MINGW)
	# POSIX-thread callback deadlock and concurrency regressions
	list(APPEND check_programs test_recv_callback_deadlock.c)
	list(APPEND check_programs test_forward_tsn_callback_race.c)
	list(APPEND check_programs test_partial_delivery_race.c)
	list(APPEND check_programs test_forward_tsn_accounting.c)
	list(APPEND check_programs test_close_race.c)
	list(APPEND check_programs test_iterator_callback_dispatch.c)
	list(APPEND check_programs test_unaccepted_callback_close_race.c)
	list(APPEND check_programs test_blocking_receive_abandonment.c)
endif ()


# Local integration helpers use process creation and are not runnable on Switch.
if (NOT SCTP_SWITCH)
	list(APPEND check_programs
		test_integration_server.c
		test_integration_runner.c
	)
endif ()

foreach (source_file ${check_programs})
	get_filename_component(source_file_we ${source_file} NAME_WE)
	add_executable(
		${source_file_we}
		${source_file}
		programs_helper.c
	)

	target_link_libraries(
		${source_file_we}
		"usrsctp"
		${CMAKE_THREAD_LIBS_INIT}
	)

	if (APPLE)
		set_target_properties(
			${source_file_we}
			PROPERTIES
			XCODE_ATTRIBUTE_PRODUCT_BUNDLE_IDENTIFIER
			com.github.sctplab.usrsctp.${source_file_we}
		)
	endif()
endforeach ()

if (NOT WIN32 OR MINGW)
	foreach(variant IN ITEMS idata_collision idata_partial_delivery)
		add_executable(test_forward_tsn_accounting_${variant}
			test_forward_tsn_accounting.c
			programs_helper.c
		)

		target_link_libraries(test_forward_tsn_accounting_${variant}
			"usrsctp"
			${CMAKE_THREAD_LIBS_INIT}
		)
	endforeach ()
	target_compile_definitions(test_forward_tsn_accounting_idata_collision PRIVATE TEST_IDATA=2)
	target_compile_definitions(test_forward_tsn_accounting_idata_partial_delivery PRIVATE TEST_IDATA=1)
endif ()

if (sctp_inet)
	sctp_add_test(NAME test_getaddrs COMMAND test_getaddrs)
	set_tests_properties(test_getaddrs PROPERTIES LABELS "regression" TIMEOUT 60)
endif ()

# Library lifecycle and timer/address-management tests.
sctp_add_test(NAME test_libmgmt COMMAND test_libmgmt)
sctp_add_test(NAME test_timer COMMAND test_timer)
set_tests_properties(test_libmgmt PROPERTIES LABELS "regression" TIMEOUT 300)
set_tests_properties(test_timer PROPERTIES LABELS "regression" TIMEOUT 60)

# Keep the CMake test suite as the canonical regression-test runner.
sctp_add_test(NAME test_ekr_loop COMMAND ekr_loop)
sctp_add_test(NAME test_ekr_loop_upcall COMMAND ekr_loop_upcall)
set_tests_properties(test_ekr_loop test_ekr_loop_upcall
	PROPERTIES LABELS "smoke" TIMEOUT 300)

# Portable AF_CONN regressions run on Windows and POSIX.
sctp_add_test(NAME test_reset_unordered COMMAND test_reset_unordered)
sctp_add_test(NAME test_reset_multiple COMMAND test_reset_multiple)
sctp_add_test(NAME test_sync_conninput_reentrancy COMMAND test_sync_conninput_reentrancy)
sctp_add_test(NAME test_unaccepted_callback COMMAND test_unaccepted_callback)

foreach(mode getsockopt get_events assoc_down)
	sctp_add_test(NAME test_callback_reentrancy_${mode}
		COMMAND test_callback_reentrancy ${mode})
endforeach ()

sctp_add_test(NAME test_reset_multiple_thresholds COMMAND test_reset_multiple thresholds)
set_tests_properties(test_reset_unordered test_reset_multiple test_reset_multiple_thresholds test_unaccepted_callback
	PROPERTIES LABELS "regression" TIMEOUT 30)
set_tests_properties(test_sync_conninput_reentrancy
	PROPERTIES LABELS "regression" TIMEOUT 15)
set_tests_properties(
	test_callback_reentrancy_getsockopt
	test_callback_reentrancy_get_events
	test_callback_reentrancy_assoc_down
	PROPERTIES LABELS "regression" TIMEOUT 60)

# The remaining race tests use POSIX pthread APIs and are only built on POSIX
# and MinGW (via winpthreads); native MSVC does not provide pthreads.
if (NOT WIN32 OR MINGW)

	foreach(mode input timer listen)
		sctp_add_test(NAME test_close_race_${mode}
			COMMAND test_close_race 1000 ${mode})
	endforeach ()

	sctp_add_test(NAME test_recv_callback_deadlock COMMAND test_recv_callback_deadlock)
	sctp_add_test(NAME test_forward_tsn_callback_race COMMAND test_forward_tsn_callback_race)
	sctp_add_test(NAME test_forward_tsn_accounting COMMAND test_forward_tsn_accounting)
	sctp_add_test(NAME test_iforward_tsn_accounting_r1 COMMAND test_forward_tsn_accounting_idata_collision)
	sctp_add_test(NAME test_iforward_tsn_accounting_r2 COMMAND test_forward_tsn_accounting_idata_partial_delivery)
	set_tests_properties(
		test_forward_tsn_accounting
		test_iforward_tsn_accounting_r1
		test_iforward_tsn_accounting_r2
		PROPERTIES LABELS "regression" TIMEOUT 30)
	sctp_add_test(NAME test_iterator_callback_dispatch COMMAND test_iterator_callback_dispatch)
	sctp_add_test(NAME test_unaccepted_callback_close_race_nothreads COMMAND test_unaccepted_callback_close_race)
	sctp_add_test(NAME test_unaccepted_callback_close_race_threaded COMMAND test_unaccepted_callback_close_race threaded)
	sctp_add_test(NAME test_unaccepted_callback_close_child_nothreads COMMAND test_unaccepted_callback_close_race close-child)
	sctp_add_test(NAME test_unaccepted_callback_close_unaccepted_child_nothreads COMMAND test_unaccepted_callback_close_race close-unaccepted-child)
	sctp_add_test(NAME test_unaccepted_callback_close_unaccepted_child_threaded COMMAND test_unaccepted_callback_close_race threaded close-unaccepted-child)
	sctp_add_test(NAME test_unaccepted_callback_listener_close_then_child_close_nothreads COMMAND test_unaccepted_callback_close_race listener-close-then-child-close)
	sctp_add_test(NAME test_unaccepted_callback_listener_close_then_child_close_threaded COMMAND test_unaccepted_callback_close_race threaded listener-close-then-child-close)
	sctp_add_test(NAME test_blocking_receive_abandonment_interleave_zero COMMAND test_blocking_receive_abandonment)

	sctp_add_test(NAME test_partial_delivery_race_ordered
		COMMAND test_partial_delivery_race 20000 ordered)
	sctp_add_test(NAME test_partial_delivery_race_unordered
		COMMAND test_partial_delivery_race 20000 unordered)
	sctp_add_test(NAME test_partial_delivery_race_blocking
		COMMAND test_partial_delivery_race 100 blocking)

	set_tests_properties(
		test_close_race_input
		test_close_race_timer
		test_close_race_listen
		test_recv_callback_deadlock
		test_forward_tsn_callback_race
		test_unaccepted_callback_close_race_nothreads
		test_unaccepted_callback_close_race_threaded
		test_unaccepted_callback_close_child_nothreads
	test_unaccepted_callback_close_unaccepted_child_nothreads
	test_unaccepted_callback_close_unaccepted_child_threaded
		test_unaccepted_callback_listener_close_then_child_close_nothreads
		test_unaccepted_callback_listener_close_then_child_close_threaded
		PROPERTIES LABELS "regression" TIMEOUT 300)

	set_tests_properties(test_iterator_callback_dispatch
		PROPERTIES LABELS "regression" TIMEOUT 30)
	set_tests_properties(test_blocking_receive_abandonment_interleave_zero
		PROPERTIES LABELS "regression" TIMEOUT 30)

	set_tests_properties(
		test_partial_delivery_race_ordered
		test_partial_delivery_race_unordered
		PROPERTIES LABELS "regression" TIMEOUT 500)

	set_tests_properties(
		test_partial_delivery_race_blocking
		PROPERTIES LABELS "regression" TIMEOUT 60)
endif ()

if (NOT sctp_inet)
    list(REMOVE_ITEM check_programs test_getaddrs.c)
endif ()

# Reproduce the historical SCTP client/server paths locally on loopback.
if (sctp_inet AND sctp_inet6 AND NOT SCTP_SWITCH)
	sctp_add_test(NAME test_integration_clients
		COMMAND test_integration_runner
			$<TARGET_FILE:test_integration_server>
			$<TARGET_FILE:st_client>
			$<TARGET_FILE:http_client>
			$<TARGET_FILE:http_client_upcall>)
	set_tests_properties(test_integration_clients
		PROPERTIES LABELS "integration" TIMEOUT 1200)
endif ()


if (SCTP_SWITCH)
	include(CMakeLists-devkitPro.cmake)
endif ()
