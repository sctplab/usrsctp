# Build and package the registered CTest applications for devkitPro.

if (NOT DEFINED ENV{DEVKITPRO})
	message(FATAL_ERROR "DEVKITPRO must point to the devkitPro installation")
endif ()

set(_devkitpro "$ENV{DEVKITPRO}")
set(_libnx "${_devkitpro}/libnx")
if (NOT EXISTS "${_devkitpro}/devkitA64/bin/aarch64-none-elf-gcc" OR
    NOT EXISTS "${_libnx}/include/switch.h")
	message(FATAL_ERROR "The devkitA64 compiler and libnx headers are required")
endif ()

find_program(NACPTOOL nacptool)
find_program(ELF2NRO elf2nro)
if (NOT NACPTOOL OR NOT ELF2NRO)
	message(FATAL_ERROR "nacptool and elf2nro must be available in PATH")
endif ()

set(SWITCH_TEST_LABEL "all" CACHE STRING "CTest label to package: all or smoke")
set_property(CACHE SWITCH_TEST_LABEL PROPERTY STRINGS all smoke)
option(SCTP_SWITCH_STDIO "Redirect Switch test stdio to debug output" OFF)
if (NOT SWITCH_TEST_LABEL STREQUAL "all" AND NOT SWITCH_TEST_LABEL STREQUAL "smoke")
	message(FATAL_ERROR "SWITCH_TEST_LABEL must be all or smoke")
endif ()

set(SWITCH_TEST_OUTPUT_DIR "${CMAKE_BINARY_DIR}/devkitpro-test-apps" CACHE PATH
	"Directory for packaged CTest NRO applications")
set(_apps_dir "${SWITCH_TEST_OUTPUT_DIR}/apps")
set(_metadata_dir "${SWITCH_TEST_OUTPUT_DIR}/metadata")
set(_elf_dir "${CMAKE_CURRENT_BINARY_DIR}/devkitpro-elf")
file(MAKE_DIRECTORY "${_apps_dir}" "${_metadata_dir}" "${_elf_dir}")

get_property(_tests DIRECTORY PROPERTY TESTS)
if (NOT _tests)
	message(FATAL_ERROR "No CTest registrations were captured for devkitPro packaging")
endif ()

# Generate one runtime for every test. libnx runs constructors after its own
# initialization and before main(), so tests do not need custom entry points.
set(_runtime_source "${CMAKE_CURRENT_BINARY_DIR}/switch_test_runtime.c")
file(WRITE "${_runtime_source}" [=[
#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <switch.h>

static int socket_initialized;

static void
switch_socket_cleanup(void)
{
	if (socket_initialized) {
		socket_initialized = 0;
		socketExit();
	}
}

static void __attribute__((constructor))
switch_socket_initialize(void)
{
	static const char message[] = "socketInitializeDefault() failed\n";
	Result result = socketInitializeDefault();

	if (R_FAILED(result)) {
		svcOutputDebugString(message, sizeof(message) - 1);
		svcBreak(BreakReason_Panic, 0, 0);
		__builtin_trap();
	}
	socket_initialized = 1;

	if (atexit(switch_socket_cleanup) != 0) {
		switch_socket_cleanup();
		svcOutputDebugString("atexit() registration failed\n", 29);
		svcBreak(BreakReason_Panic, 0, 0);
		__builtin_trap();
	}
}

extern void __real_exit(int status) __attribute__((noreturn));

void
__wrap_exit(int status)
{
	if (status != EXIT_SUCCESS) {
		static const char message[] = "usrsctp test exited with non-zero status\n";
		switch_socket_cleanup();
		svcOutputDebugString(message, sizeof(message) - 1);
		svcBreak(BreakReason_Panic, 0, 0);
		__builtin_trap();
	}
	__real_exit(status);
}

static int
switch_log_vprintf(const char *format, va_list args)
{
	char buffer[2048];
	int saved_errno = errno;
	int length = vsnprintf(buffer, sizeof(buffer), format, args);

	if (length > 0) {
		size_t written = (size_t)length;
		if (written >= sizeof(buffer)) {
			written = sizeof(buffer) - 1;
		}
		svcOutputDebugString(buffer, written);
	}
	if (length >= 0) {
		errno = saved_errno;
	}
	return length;
}

int
__wrap_printf(const char *format, ...)
{
	va_list args;
	int result;

	va_start(args, format);
	result = switch_log_vprintf(format, args);
	va_end(args);
	return result;
}

int
__wrap_fprintf(FILE *stream, const char *format, ...)
{
	va_list args;
	int result;

	(void)stream;
	va_start(args, format);
	result = switch_log_vprintf(format, args);
	va_end(args);
	return result;
}

void
__wrap_perror(const char *prefix)
{
	int error_number = errno;
	const char *error_text = strerror(error_number);
	char buffer[2048];
	int length;

	if (prefix != NULL && prefix[0] != '\0') {
		length = snprintf(buffer, sizeof(buffer), "%s: %s\n", prefix, error_text);
	} else {
		length = snprintf(buffer, sizeof(buffer), "%s\n", error_text);
	}
	if (length > 0) {
		size_t written = (size_t)length;
		if (written >= sizeof(buffer)) {
			written = sizeof(buffer) - 1;
		}
		svcOutputDebugString(buffer, written);
	}
	errno = error_number;
}
]=])

# CTest owns test discovery, arguments, labels, timeouts and result reporting.
# Package each executable once, even when several CTest registrations use it.
set(_configured_targets)
set(_outputs)
set(_count 0)
# switch2pc discards the guest exit status in svcExitProcess. Convert a
# non-zero C exit() into svcBreak so the host runner observes a failure.
set(_link_options
	"-specs=${_libnx}/switch.specs"
	-march=armv8-a
	-mtune=cortex-a57
	-mtp=soft
	-fPIE
	"-L${_libnx}/lib"
	"-Wl,--wrap=exit"
)
if (SCTP_SWITCH_STDIO)
	list(APPEND _link_options
		"-Wl,--wrap=printf"
		"-Wl,--wrap=fprintf"
		"-Wl,--wrap=perror"
	)
endif ()

foreach (_test_name IN LISTS _tests)
	get_property(_test_executable TEST "${_test_name}" PROPERTY SCTP_SWITCH_EXECUTABLE)
	if (NOT _test_executable)
		message(FATAL_ERROR "CTest test ${_test_name} has no Switch executable")
	endif ()
	if (NOT TARGET "${_test_executable}")
		message(FATAL_ERROR "CTest test ${_test_name} refers to unknown target ${_test_executable}")
	endif ()

	get_property(_test_labels TEST "${_test_name}" PROPERTY LABELS)
	list(FIND _test_labels "smoke" _smoke_index)
	if (SWITCH_TEST_LABEL STREQUAL "smoke" AND _smoke_index EQUAL -1)
		continue ()
	endif ()

	list(FIND _configured_targets "${_test_executable}" _target_index)
	if (_target_index EQUAL -1)
		target_include_directories(${_test_executable} PRIVATE "${_libnx}/include")
		target_sources(${_test_executable} PRIVATE "${_runtime_source}")
		target_compile_options(${_test_executable} PRIVATE
			-O2
			-Wno-pedantic
			-include arpa/inet.h
		)
		target_link_libraries(${_test_executable} nx)
		set_target_properties(${_test_executable} PROPERTIES
			RUNTIME_OUTPUT_DIRECTORY "${_elf_dir}"
		)

		if (CMAKE_VERSION VERSION_GREATER_EQUAL 3.13)
			target_link_options(${_test_executable} PRIVATE ${_link_options})
		else ()
			# target_link_options() was added in CMake 3.13.
			string(REPLACE ";" " " _link_flags "${_link_options}")
			set_property(TARGET ${_test_executable} APPEND_STRING PROPERTY LINK_FLAGS " ${_link_flags}")
		endif ()

		set(_nacp "${_metadata_dir}/${_test_executable}.nacp")
		set(_nro "${_apps_dir}/${_test_executable}.nro")
		add_custom_command(
			OUTPUT "${_nro}" "${_nacp}"
			COMMAND ${CMAKE_COMMAND} -E make_directory "${_apps_dir}" "${_metadata_dir}"
			COMMAND "${NACPTOOL}" --create "${_test_executable}" usrsctp 0.1.0 "${_nacp}"
			COMMAND "${ELF2NRO}" "$<TARGET_FILE:${_test_executable}>" "${_nro}" "--nacp=${_nacp}"
			DEPENDS ${_test_executable}
			VERBATIM
			COMMENT "Packaging CTest executable ${_test_executable}"
		)
		list(APPEND _outputs "${_nro}" "${_nacp}")
		list(APPEND _configured_targets "${_test_executable}")
	endif ()
	math(EXPR _count "${_count} + 1")
endforeach ()

if (NOT _count)
	message(FATAL_ERROR "No tests matched SWITCH_TEST_LABEL=${SWITCH_TEST_LABEL}")
endif ()

add_custom_target(devkitpro-test-apps DEPENDS ${_outputs})
message(STATUS "Configured ${_count} Switch CTest registrations (label: ${SWITCH_TEST_LABEL})")
