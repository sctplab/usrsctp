#!/bin/sh
set -eu
MODE=${1:?Usage: cmake-feature-matrix.sh MODE PROFILE [make-command]}
case "$MODE" in build|test|matrix-test|integration) ;; *) echo "Unsupported mode: $MODE" >&2; exit 2 ;; esac
PROFILE=${2:-standard-6}
MAKE_CMD=${3:-make}
case "$PROFILE" in
  full-32|standard-6|ipv4-2) ;;
  make|gmake|ninja) MAKE_CMD=$PROFILE; PROFILE=standard-6 ;;
  *) echo "Unsupported CMake matrix profile: $PROFILE" >&2; exit 2 ;;
esac
GENERATOR=${CMAKE_GENERATOR:-Unix Makefiles}
MAKE_PROGRAM=${CMAKE_MAKE_PROGRAM:-}
if [ -z "$MAKE_PROGRAM" ]; then
  case "$GENERATOR" in
    "Unix Makefiles") MAKE_PROGRAM=$(command -v "$MAKE_CMD") ;;
    Ninja*) MAKE_PROGRAM=$(command -v ninja) ;;
  esac
fi
BUILD_ROOT=${BUILD_ROOT:-build-cmake}
TEST_TIMEOUT_SECONDS=${TEST_TIMEOUT_SECONDS:-300}
INTEGRATION_TIMEOUT_SECONDS=${INTEGRATION_TIMEOUT_SECONDS:-1260}
BUILD_TIMEOUT_SECONDS=${BUILD_TIMEOUT_SECONDS:-1800}
BUILD_TYPE_OVERRIDE=${CMAKE_BUILD_TYPE:-}
run_with_timeout() {
  limit=$1; label=$2; shift 2
  echo "== START: $label (timeout ${limit}s) =="
  "$@" & command_pid=$!
  ( elapsed=0
    while kill -0 "$command_pid" 2>/dev/null; do
      if [ "$elapsed" -ge "$limit" ]; then
        echo "== TIMEOUT: $label after ${limit}s ==" >&2
        if [ "${SCTP_TIMEOUT_DIAGNOSTICS:-0}" = "1" ]; then
          echo "== PROCESS DIAGNOSTICS: pid $command_pid ==" >&2
          ps -axlww >&2 || true
          if command -v procstat >/dev/null 2>&1; then
            procstat -t "$command_pid" >&2 || true
            procstat -f "$command_pid" >&2 || true
            procstat -v "$command_pid" >&2 || true
            procstat -k "$command_pid" >&2 || true
          fi
          if command -v fstat >/dev/null 2>&1; then fstat -p "$command_pid" >&2 || true; fi
          if command -v gdb >/dev/null 2>&1; then
            gdb -batch -ex "set pagination off" -ex "thread apply all bt" -p "$command_pid" >&2 || true
          fi
          echo "== END PROCESS DIAGNOSTICS ==" >&2
        fi
        kill -TERM "$command_pid" 2>/dev/null || exit 0
        sleep 5
        kill -KILL "$command_pid" 2>/dev/null || true
        exit 0
      fi
      sleep 1; elapsed=$((elapsed + 1))
    done
  ) & watchdog_pid=$!
  if wait "$command_pid"; then status=0; else status=$?; fi
  kill "$watchdog_pid" 2>/dev/null || true
  wait "$watchdog_pid" 2>/dev/null || true
  echo "== END: $label (exit $status) =="
  return "$status"
}
run_configuration() {
  build_type=$1; sctp_debug_value=$2; inet=$3; inet6=$4; invariants=$5
  build_dir="${BUILD_ROOT}-${build_type}-debug-${sctp_debug_value}-${inet}-${inet6}-${invariants}"
  echo "== PROFILE=$PROFILE BUILD_TYPE=$build_type SCTP_DEBUG=$sctp_debug_value INET=$inet INET6=$inet6 INVARIANTS=$invariants =="
  set -- cmake -S . -B "$build_dir" -G "$GENERATOR" \
    "-DCMAKE_BUILD_TYPE=$build_type" -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    "-Dsctp_debug=$sctp_debug_value" "-Dsctp_invariants=$invariants" \
    "-Dsctp_inet=$inet" "-Dsctp_inet6=$inet6" \
    "-Dsctp_build_programs=${SCTP_BUILD_PROGRAMS:-ON}" \
    "-Dsctp_build_fuzzer=${SCTP_BUILD_FUZZER:-OFF}" \
    "-Dsctp_shutdown_trace=${SCTP_SHUTDOWN_TRACE:-OFF}"
  if [ -n "$MAKE_PROGRAM" ]; then set -- "$@" "-DCMAKE_MAKE_PROGRAM=$MAKE_PROGRAM"; fi
  if [ -n "${CMAKE_AR:-}" ]; then set -- "$@" "-DCMAKE_AR=$CMAKE_AR"; fi
  if [ -n "${CMAKE_RANLIB:-}" ]; then set -- "$@" "-DCMAKE_RANLIB=$CMAKE_RANLIB"; fi
  if [ -n "${CMAKE_INSTALL_PREFIX:-}" ]; then set -- "$@" "-DCMAKE_INSTALL_PREFIX=$CMAKE_INSTALL_PREFIX"; fi
  for variable in CMAKE_TOOLCHAIN_FILE CMAKE_SYSTEM_NAME CMAKE_SYSTEM_PROCESSOR CMAKE_C_COMPILER CMAKE_TRY_COMPILE_TARGET_TYPE CMAKE_C_FLAGS_INIT; do
    eval "value=\${$variable:-}"
    if [ -n "$value" ]; then set -- "$@" "-D$variable=$value"; fi
  done
  [ "${SCTP_BUILD_SHARED_LIB:-ON}" = ON ] || set -- "$@" -Dsctp_build_shared_lib=OFF
  if [ "${SCTP_WERROR:-OFF}" = ON ]; then set -- "$@" -Dsctp_werror=ON; fi
  [ "${SCTP_PEDANTIC:-ON}" = ON ] || set -- "$@" -Dsctp_pedantic=OFF
  [ "${SCTP_USE_MBEDTLS_SHA1:-ON}" = ON ] || set -- "$@" -DSCTP_USE_MBEDTLS_SHA1=OFF
  run_with_timeout "$BUILD_TIMEOUT_SECONDS" "CMake configure $build_dir" "$@"
  if [ -n "${CMAKE_BUILD_TARGET:-}" ]; then
    run_with_timeout "$BUILD_TIMEOUT_SECONDS" "CMake build $build_dir" cmake --build "$build_dir" --parallel "${BUILD_PARALLELISM:-2}" --config "$build_type" --target "$CMAKE_BUILD_TARGET"
  else
    run_with_timeout "$BUILD_TIMEOUT_SECONDS" "CMake build $build_dir" cmake --build "$build_dir" --parallel "${BUILD_PARALLELISM:-2}" --config "$build_type"
  fi
  if [ "$MODE" = test ]; then
    run_with_timeout "$TEST_TIMEOUT_SECONDS" "CTest smoke tests $build_dir" ctest --test-dir "$build_dir" --output-on-failure -L smoke
    if [ "$inet" = ON ] && [ "$inet6" = ON ] && [ "$invariants" = ON ] && [ "$sctp_debug_value" = ON ]; then
      ctest --test-dir "$build_dir" --output-on-failure -L regression
    fi
  fi
  if [ "$MODE" = matrix-test ]; then
    run_with_timeout "$TEST_TIMEOUT_SECONDS" "CTest full registered suite $build_dir" ctest --test-dir "$build_dir" --output-on-failure -LE integration
  fi
  if [ "$MODE" = integration ] && [ "$inet" = ON ] && [ "$inet6" = ON ] && [ "$invariants" = ON ] && [ "$sctp_debug_value" = ON ]; then
    run_with_timeout "$INTEGRATION_TIMEOUT_SECONDS" "CTest integration tests $build_dir" ctest --test-dir "$build_dir" --output-on-failure -L integration
  fi
  if [ "${CLEAN_BUILD_DIRS:-0}" = 1 ]; then rm -rf "$build_dir"; fi
}
echo "== CMake feature matrix ($MODE, profile=$PROFILE, generator=$GENERATOR) =="
if [ "$MODE" = integration ]; then
  run_configuration "${BUILD_TYPE_OVERRIDE:-Debug}" ON ON ON ON
  exit 0
fi
if [ "$PROFILE" = full-32 ]; then
  if [ -n "$BUILD_TYPE_OVERRIDE" ]; then build_types=$BUILD_TYPE_OVERRIDE; else build_types="Debug RelWithDebInfo"; fi
  for build_type in $build_types; do
    for sctp_debug_value in ON OFF; do
      for invariants in ON OFF; do
        for inet6 in ON OFF; do
          for inet in ON OFF; do run_configuration "$build_type" "$sctp_debug_value" "$inet" "$inet6" "$invariants"; done
        done
      done
    done
  done
elif [ "$PROFILE" = standard-6 ]; then
  for config in "ON ON ON" "ON ON OFF" "ON OFF ON" "ON OFF OFF" "OFF ON ON" "OFF ON OFF"; do
    set -- $config; run_configuration "${BUILD_TYPE_OVERRIDE:-Debug}" ON "$1" "$2" "$3"
  done
else
  for invariants in ON OFF; do run_configuration "${BUILD_TYPE_OVERRIDE:-Debug}" ON ON OFF "$invariants"; done
fi
