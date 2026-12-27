# Build and run host-side protocol/framing tests with the system g++.
# Usage: powershell -ExecutionPolicy Bypass -File tests/host/run_tests.ps1
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$commonInclude = Join-Path $root 'common\include'
$mainInclude = Join-Path $root 'FreeRTOS\main'
$tests = @('test_framing', 'test_protocol_layout', 'test_session_registry', 'test_frame_assembler', 'test_watchdog_policy', 'test_plain_session_id', 'test_net_rules', 'test_ota_selfcheck')
$outDir = Join-Path $PSScriptRoot 'out'

if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir | Out-Null }

$failed = 0
foreach ($name in $tests) {
    $src = Join-Path $PSScriptRoot "$name.cpp"
    $exe = Join-Path $outDir "$name.exe"
    $extra = @()
    if ($name -eq 'test_net_rules') {
        $extra = @(
            (Join-Path $mainInclude 'net\discovery_rules.cpp'),
            (Join-Path $mainInclude 'net\plain_session_rules.cpp'),
            (Join-Path $mainInclude 'net\telemetry_rules.cpp')
        )
    }
    & g++ -std=c++17 -Wall -Wextra -Werror -pthread -I $commonInclude -I $mainInclude -o $exe $src @extra
    if ($LASTEXITCODE -ne 0) { Write-Host "BUILD FAILED: $name"; $failed++; continue }
    & $exe
    if ($LASTEXITCODE -ne 0) { Write-Host "TEST FAILED: $name"; $failed++ }
}

# Minimal GoogleTest: fetch v1.15.2 into the ignored build folder once,
# build its two static objects, then link test_core_gtest against them.
$gtestTag = 'v1.15.2'
$gtestSrc = Join-Path $outDir 'googletest'
if (-not (Test-Path (Join-Path $gtestSrc 'googletest\src\gtest-all.cc'))) {
    Write-Host "Fetching GoogleTest $gtestTag ..."
    & git clone --depth 1 --branch $gtestTag https://github.com/google/googletest.git $gtestSrc
    if ($LASTEXITCODE -ne 0) {
        Write-Host 'BUILD FAILED: GoogleTest source fetch (network needed for the first run)'
        exit 1
    }
}

$gtestInclude = Join-Path $gtestSrc 'googletest\include'
$gtestInternal = Join-Path $gtestSrc 'googletest'
$gtestAllObj = Join-Path $outDir 'gtest-all.o'
$gtestMainObj = Join-Path $outDir 'gtest_main.o'

if (-not (Test-Path $gtestAllObj)) {
    & g++ -std=c++17 -O2 -pthread -I $gtestInclude -I $gtestInternal `
        -c (Join-Path $gtestInternal 'src\gtest-all.cc') -o $gtestAllObj
    if ($LASTEXITCODE -ne 0) { Write-Host 'BUILD FAILED: gtest-all'; exit 1 }
}
if (-not (Test-Path $gtestMainObj)) {
    & g++ -std=c++17 -O2 -pthread -I $gtestInclude -I $gtestInternal `
        -c (Join-Path $gtestInternal 'src\gtest_main.cc') -o $gtestMainObj
    if ($LASTEXITCODE -ne 0) { Write-Host 'BUILD FAILED: gtest_main'; exit 1 }
}

$coreSrc = Join-Path $PSScriptRoot 'test_core_gtest.cpp'
$coreExe = Join-Path $outDir 'test_core_gtest.exe'
& g++ -std=c++17 -Wall -Wextra -Werror -pthread -I $commonInclude -I $mainInclude -I $gtestInclude `
    -o $coreExe $coreSrc $gtestAllObj $gtestMainObj
if ($LASTEXITCODE -ne 0) {
    Write-Host 'BUILD FAILED: test_core_gtest'
    $failed++
} else {
    & $coreExe
    if ($LASTEXITCODE -ne 0) { Write-Host 'TEST FAILED: test_core_gtest'; $failed++ }
}

if ($failed -eq 0) {
    Write-Host 'All host tests passed.'
    exit 0
} else {
    Write-Host "$failed host test target(s) failed."
    exit 1
}
