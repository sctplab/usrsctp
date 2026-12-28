#!/bin/sh
set -eu

MODE=${1:?Usage: cmake-feature-matrix.sh build|test|matrix-test|integration [make-command]}
case "$MODE" in
  build|test|matrix-test|integration) ;;
  *) echo "Unsupported mode: $MODE" >&2; exit 2 ;;
esac

MAKE_CMD=${2:-make}
MAKE_PROGRAM=$(command -v "$MAKE_CMD")
CMAKE_AR_PROGRAM=$(command -v "${CMAKE_AR:-ar}")
CMAKE_RANLIB_PROGRAM=$(command -v "${CMAKE_RANLIB:-ranlib}")
BUILD_ROOT=${BUILD_ROOT:-build-cmake}
TEST_TIMEOUT_SECONDS=${TEST_TIMEOUT_SECONDS:-300}
INTEGRATION_TIMEOUT_SECONDS=${INTEGRATION_TIMEOUT_SECONDS:-1260}
BUILD_TIMEOUT_SECONDS=${BUILD_TIMEOUT_SECONDS:-1800}

run_with_timeout() {
  limit=$1
  label=$2
  shift 2
  echo "== START: $label (timeout ${limit}s) =="
  "$@" &
  command_pid=$!
  (
    elapsed=0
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
      sleep 1
      elapsed=$((elapsed + 1))
    done
  ) &
  watchdog_pid=$!
  if wait "$command_pid"; then status=0; else status=$?; fi
  kill "$watchdog_pid" 2>/dev/null || true
  wait "$watchdog_pid" 2>/dev/null || true
  echo "== END: $label (exit $status) =="
  return "$status"
}

echo "== CMake feature matrix ($MODE) =="
for config in "ON ON ON" "ON ON OFF" "ON OFF ON" "ON OFF OFF" "OFF ON ON" "OFF ON OFF"; do
  if [ "$MODE" = integration ] && [ "$config" != "ON ON ON" ]; then
    continue
  fi
  set -- $config
  inet=$1
  inet6=$2
  invariants=$3
  build_dir="${BUILD_ROOT}-${inet}-${inet6}-${invariants}"

  echo "== INET=$inet INET6=$inet6 INVARIANTS=$invariants =="
  run_with_timeout "$BUILD_TIMEOUT_SECONDS" "CMake configure $build_dir" cmake -S . -B "$build_dir" -G "Unix Makefiles" \
    -DCMAKE_MAKE_PROGRAM="$MAKE_PROGRAM" \
    -DCMAKE_BUILD_TYPE="${CMAKE_BUILD_TYPE:-Debug}" \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DCMAKE_AR="$CMAKE_AR_PROGRAM" \
    -DCMAKE_RANLIB="$CMAKE_RANLIB_PROGRAM" \
    -Dsctp_debug=ON \
    -Dsctp_invariants="$invariants" \
    -Dsctp_inet="$inet" \
    -Dsctp_inet6="$inet6" \
    -Dsctp_build_programs=ON \
    -Dsctp_build_fuzzer=OFF \
    -Dsctp_shutdown_trace="${SCTP_SHUTDOWN_TRACE:-OFF}"
  run_with_timeout "$BUILD_TIMEOUT_SECONDS" "CMake build $build_dir" cmake --build "$build_dir" --parallel 2

  if [ "$MODE" = test ]; then
    run_with_timeout "$TEST_TIMEOUT_SECONDS" "CTest smoke tests $build_dir" \
      ctest --test-dir "$build_dir" --output-on-failure -L smoke

    if [ "$inet" = ON ] && [ "$inet6" = ON ] && [ "$invariants" = ON ]; then
      echo "== START: CTest regression tests $build_dir =="
      ctest --test-dir "$build_dir" --output-on-failure -L regression
      echo "== END: CTest regression tests $build_dir =="
    fi
  fi

  if [ "$MODE" = matrix-test ]; then
    run_with_timeout "$TEST_TIMEOUT_SECONDS" "CTest full registered suite $build_dir" \
      ctest --test-dir "$build_dir" --output-on-failure -LE integration
  fi

  if [ "$MODE" = integration ]; then
    run_with_timeout "$INTEGRATION_TIMEOUT_SECONDS" "CTest integration tests $build_dir" \
      ctest --test-dir "$build_dir" --output-on-failure -L integration
  fi

  if [ "${CLEAN_BUILD_DIRS:-0}" = "1" ]; then rm -rf "$build_dir"; fi
done
