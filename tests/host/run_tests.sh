#!/usr/bin/env bash
# Build and run host-side protocol/framing tests with the system g++.
# Usage: bash tests/host/run_tests.sh
set -uo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$script_dir/../.." && pwd)"
common_include="$root/common/include"
main_include="$root/FreeRTOS/main"
tests=(test_framing test_protocol_layout test_session_registry test_frame_assembler test_watchdog_policy test_plain_session_id test_net_rules test_ota_selfcheck)
out_dir="$script_dir/out"

mkdir -p "$out_dir"

failed=0
for name in "${tests[@]}"; do
    src="$script_dir/$name.cpp"
    exe="$out_dir/$name"
    extra=()
    if [ "$name" = "test_net_rules" ]; then
        extra=(
            "$main_include/net/discovery_rules.cpp"
            "$main_include/net/plain_session_rules.cpp"
            "$main_include/net/telemetry_rules.cpp"
        )
    fi
    if ! g++ -std=c++17 -Wall -Wextra -Werror -pthread -I "$common_include" -I "$main_include" -o "$exe" "$src" "${extra[@]}"; then
        echo "BUILD FAILED: $name"
        failed=$((failed + 1))
        continue
    fi
    if ! "$exe"; then
        echo "TEST FAILED: $name"
        failed=$((failed + 1))
    fi
done

# Minimal GoogleTest: fetch v1.15.2 into the ignored build folder once,
# build its two static objects, then link test_core_gtest against them.
gtest_tag="v1.15.2"
gtest_src="$out_dir/googletest"
if [ ! -f "$gtest_src/googletest/src/gtest-all.cc" ]; then
    echo "Fetching GoogleTest $gtest_tag ..."
    if ! git clone --depth 1 --branch "$gtest_tag" https://github.com/google/googletest.git "$gtest_src"; then
        echo "BUILD FAILED: GoogleTest source fetch (network needed for the first run)"
        exit 1
    fi
fi

gtest_include="$gtest_src/googletest/include"
gtest_internal="$gtest_src/googletest"
gtest_all_obj="$out_dir/gtest-all.o"
gtest_main_obj="$out_dir/gtest_main.o"

if [ ! -f "$gtest_all_obj" ]; then
    if ! g++ -std=c++17 -O2 -pthread -I "$gtest_include" -I "$gtest_internal" \
        -c "$gtest_internal/src/gtest-all.cc" -o "$gtest_all_obj"; then
        echo "BUILD FAILED: gtest-all"
        exit 1
    fi
fi
if [ ! -f "$gtest_main_obj" ]; then
    if ! g++ -std=c++17 -O2 -pthread -I "$gtest_include" -I "$gtest_internal" \
        -c "$gtest_internal/src/gtest_main.cc" -o "$gtest_main_obj"; then
        echo "BUILD FAILED: gtest_main"
        exit 1
    fi
fi

core_src="$script_dir/test_core_gtest.cpp"
core_exe="$out_dir/test_core_gtest"
if ! g++ -std=c++17 -Wall -Wextra -Werror -pthread -I "$common_include" -I "$main_include" -I "$gtest_include" \
    -o "$core_exe" "$core_src" "$gtest_all_obj" "$gtest_main_obj"; then
    echo "BUILD FAILED: test_core_gtest"
    failed=$((failed + 1))
else
    if ! "$core_exe"; then
        echo "TEST FAILED: test_core_gtest"
        failed=$((failed + 1))
    fi
fi

if [ "$failed" -eq 0 ]; then
    echo "All host tests passed."
    exit 0
else
    echo "$failed host test target(s) failed."
    exit 1
fi
