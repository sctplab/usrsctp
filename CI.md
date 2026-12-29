# Continuous integration strategy

This document describes how the GitHub Actions workflows fit together: which platform families are exercised, what each build system validates, how the CMake feature profiles reduce duplicated workflow logic, and where runtime tests, fuzzing, and static analysis fit.

The workflow files and CMake test registrations remain the source of truth for exact commands and test membership. This guide is an orientation to the strategy, not a claim that every test or SCTP feature runs on every operating system.

## At a glance

- **CMake is the primary build-and-test path.** Its shared feature-matrix script is used by the main platform builds and CTest workflows.
- **Autotools and Meson provide additional build-system coverage.** They verify configure and compile paths; the main regression and integration test suites are driven through CMake/CTest.
- **CTest separates smoke, regression, full registered-suite, and local integration tests** using labels.
- **CIFuzz and sanitizer jobs provide focused runtime analysis** outside the platform build matrix.
- **ABI checking and static-analysis workflows** cover compatibility and source-level defect classes that ordinary compilation and tests may not detect.

## Platform coverage

The workflows use native GitHub-hosted runners where available and virtual machines or emulated environments for other operating systems.

| Platform group | Environments represented | Main CI coverage |
| --- | --- | --- |
| Linux | Ubuntu 24.04; Debian 14 (Forky) | Full CMake matrix on Ubuntu; standard CMake profile on Debian; Autotools, Meson, CTest, integration, fuzzing and analysis jobs as defined by their workflows. |
| macOS | GitHub-hosted macOS runner | Full CMake build matrix; CMake/CTest smoke and registered-suite checks; Autotools and Meson builds; local SCTP integration tests. |
| Windows | Windows Server 2022 / Windows runner; MSVC, NMake and MinGW x86/x64 | Full CMake matrix on the general Windows runner; dedicated MSVC and NMake builds; MinGW x86/x64 builds and CTest coverage. |
| Apple SDKs | iOS, tvOS and watchOS SDKs, arm64 | Dedicated Xcode/CMake library cross-builds. These are compile checks, not runtime tests on Apple devices. |
| FreeBSD | FreeBSD 15 VM | Full CMake feature matrix, plus Autotools, Meson, CTest and integration coverage. |
| NetBSD | NetBSD 10 VM | Standard CMake profile, Autotools, CTest and integration coverage. |
| OpenBSD | OpenBSD 7.8 VM | Standard CMake profile, Autotools, CTest and integration coverage. |
| DragonFlyBSD | DragonFlyBSD 6 VM | Standard CMake profile, Autotools, CTest and integration coverage. |
| Solaris family | OpenIndiana VM and Solaris 11.4 VM | Standard CMake profile, Autotools, CTest and integration coverage. |
| GNU Hurd | GNU Hurd 2025 x86_64 VM | Standard CMake profile, Autotools and CTest coverage. |
| ARM Linux | Raspberry Pi OS 32-bit ARMv7 environment | Standard CMake profile, Autotools, CTest and integration coverage under emulation. |
| Nintendo Switch | DevkitPro toolchain / Switch test environment | IPv4-only CMake library configurations and dedicated CTest smoke/regression execution on the target test environment. |
| QNX | QNX 8.0 hosted QEMU environment | Build and CTest jobs are present but currently disabled pending a persistent cache arrangement. They are not part of the active CI gate. |

A VM or emulator job establishes coverage in that configured environment; it is not equivalent to qualification on every hardware model or deployment configuration. Likewise, a successful library build is not evidence that the complete runtime test suite ran on that target.

## Build systems and workflows

### CMake: primary build path

[build-with-cmake.yml](.github/workflows/build-with-cmake.yml) uses the shared [cmake-feature-matrix.sh](.github/scripts/cmake-feature-matrix.sh) script. Workflows pass an explicit profile so the configuration set is defined in one place rather than duplicated across platform-specific YAML.

The script supports three modes of work:

- `build`: configure and compile each selected feature configuration.
- `test`: configure and compile each selected configuration, run its CTest smoke tests, and run the regression-labelled tests on the full IPv4 + IPv6 + invariants configuration.
- `matrix-test`: configure and compile each selected configuration, then run the registered CTest suite excluding integration-labelled tests. This is used for broader Debug and RelWithDebInfo checks on Ubuntu and macOS.
- `integration`: build one Debug configuration with debug, invariants, IPv4 and IPv6 enabled, then run the integration-labelled CTest suite. It deliberately does not fan out over the feature profile.

The script also centralizes generator selection, build-directory naming, build/test timeouts, toolchain variable forwarding, and optional cleanup. Platform-specific workflows remain responsible for installing toolchains and setting any platform-specific compiler or environment options.

### CMake feature profiles

The profile names describe the number and purpose of configurations, not separate test suites.

| Profile | Configurations | What it covers | Typical assignment |
| --- | ---: | --- | --- |
| `full-32` | 32 | Debug and RelWithDebInfo; SCTP debug on/off; invariants on/off; IPv4 on/off; IPv6 on/off. | Ubuntu, macOS and Windows general CMake matrix; FreeBSD. |
| `standard-6` | 6 | Debug build with SCTP debug enabled, covering the six supported combinations of IPv4, IPv6 and invariants used by the script. | Debian, NetBSD, OpenBSD, DragonFlyBSD, Raspberry Pi OS, OpenIndiana, Solaris and GNU Hurd; MinGW x64 and x86. |
| `ipv4-2` | 2 | IPv4 enabled, IPv6 disabled, SCTP debug enabled; invariants on and off. | DevkitPro, where the target environment does not provide IPv6 support. |

The full profile is the broadest feature/build-type sweep. The standard profile provides a consistent, smaller cross-platform sample. The IPv4-only profile avoids requesting an unsupported feature from the Switch toolchain.

The general CMake build matrix currently schedules 190 profile configurations across its active profile assignments: 32 each on Ubuntu, macOS, Windows and FreeBSD; six on each standard-profile target (including separate MinGW x64 and x86 builds); and two DevkitPro configurations. This count excludes the separate Apple SDK, MSVC/NMake, and other specialized build steps. QNX is disabled and excluded from the active count.

Windows also has specialized MSVC and NMake build steps in addition to the general matrix. Apple SDK builds are separate because they use Xcode and target-specific SDK/toolchain settings rather than the normal host feature matrix.

### Autotools

[build-autotools.yml](.github/workflows/build-autotools.yml) bootstraps, configures and compiles on Ubuntu, Debian, macOS, FreeBSD, NetBSD, OpenBSD, DragonFlyBSD, Raspberry Pi OS ARMv7, OpenIndiana, Solaris and GNU Hurd.

The Debian job additionally installs the result and verifies the generated `pkg-config` metadata. These jobs validate the Autotools distribution and build path; CTest remains the main cross-platform regression-test path.

### Meson

[build-meson.yml](.github/workflows/build-meson.yml) configures and compiles with Meson/Ninja on Ubuntu, Debian, macOS and FreeBSD. This is build-system compatibility coverage. The workflow does not duplicate the CMake CTest, integration or fuzzing suites.

## Runtime testing with CTest

CTest is the common test runner for the CMake-based test workflows. Tests are registered by the project and selected by labels; the workflows do not maintain a separate hardcoded test inventory.

### Smoke and regression tests

[test-cmake.yml](.github/workflows/test-cmake.yml) runs CMake builds and CTest across the platform groups that support the relevant test environment.

- **Smoke tests** are selected with `ctest -L smoke` and run for each configuration in the standard profile.
- **Regression tests** are selected with `ctest -L regression` on the full IPv4 + IPv6 + invariants configuration.
- **Full registered-suite checks** run with `ctest -LE integration` on Ubuntu and macOS across Debug and RelWithDebInfo standard-profile configurations. Integration tests are excluded here because they have their own workflow.
- Windows has dedicated MSVC and MinGW CTest steps. DevkitPro builds and runs its target-specific CTest applications.
- QNX CTest coverage is defined but currently disabled with the QNX build job.

The set of tests that can execute varies by operating system, toolchain and available facilities. Platform-specific exclusions in test registration should be read as explicit coverage boundaries, not as evidence that a test passed on that platform.

### Local SCTP integration tests

[test-integration.yml](.github/workflows/test-integration.yml) runs the CTest `integration` label. These tests exercise local SCTP client/server communication rather than only testing individual library or API behaviours.

The shared script uses one Debug configuration with SCTP debug and invariants enabled and both IPv4 and IPv6 enabled. The workflow covers Ubuntu, Debian, macOS, FreeBSD, NetBSD, OpenBSD, DragonFlyBSD, Raspberry Pi OS ARMv7, OpenIndiana, Solaris, and Windows through MSVC and MinGW x86/x64 jobs.

Integration tests are kept separate from the smoke/regression matrix so that their longer runtime and process-level behaviour do not inflate every feature-matrix configuration.

## Fuzzing and concurrency analysis

[CIFuzz](.github/workflows/cifuzz.yml) is a separate PR-oriented validation workflow. It does not multiply the cross-platform build matrix.

It contains several complementary checks:

1. **OSS-Fuzz build validation** builds the project's fuzz targets using the OSS-Fuzz build integration and checks that the AddressSanitizer-instrumented fuzzers are produced correctly.
2. **PR-source smoke fuzzing** builds the connect, socket-options, fragment and listen fuzzers and runs them for bounded periods against the committed seed corpora.
3. **Full committed-corpus audit** runs the connect, socket-options, fragment and listen corpora for longer bounded periods to catch regressions in existing seeds.
4. **AddressSanitizer regression** exercises callback and partial-delivery concurrency cases, including ordered and unordered delivery paths.
5. **ThreadSanitizer regression** targets receive-callback deadlock/concurrency behaviour.

Failure jobs retain logs and crash artifacts where configured. These bounded CI runs are useful regression checks; they are not a substitute for continuous long-running OSS-Fuzz campaigns.

## ABI and static analysis

These workflows complement runtime tests by checking different classes of problems.

### ABI compatibility

[abi-check.yml](.github/workflows/abi-check.yml) builds the baseline release and candidate library on Linux x86_64, then compares them with libabigail's `abidiff`. The baseline is release `0.9.5.0`. Reviewed internal-symbol suppressions are applied while the public `usrsctp_` API remains in scope. Incompatible ABI changes fail the check, and the comparison report is uploaded as an artifact.

The workflow is configured for pull requests targeting `master` and manual dispatch; it is not a cross-platform ABI certification.

### Cppcheck

[cppcheck.yml](.github/workflows/cppcheck.yml) runs Cppcheck against the library and program sources using six platform models:

- Unix 64-bit and 32-bit.
- Windows ANSI and Unicode 32-bit models.
- Windows 64-bit.
- MIPS 32-bit.

For Windows models it uses MinGW-w64 compiler definitions and include paths. Other models use native system headers. Reports are uploaded per platform model. Pull-request execution is path-filtered to relevant source, build and suppression files.

### Clang static analyzer

[scan-build.yml](.github/workflows/scan-build.yml) configures and builds a Debug, SCTP-debug, invariants-enabled CMake configuration under Clang's `scan-build` compiler interception on Ubuntu 24.04. Analyzer reports and logs are uploaded as artifacts.

## Workflow triggers and reading results

Most build and test workflows run for pull requests, pushes to `master` and `release/**`, and manual dispatch. Individual workflows have narrower trigger rules where appropriate:

- CIFuzz runs for pull requests and manual dispatch.
- ABI checking targets pull requests to `master` and manual dispatch.
- Cppcheck uses relevant-path filtering for pull requests.
- Each workflow defines its own concurrency group and cancellation behaviour.

For a particular check, use the corresponding workflow file linked above to confirm its trigger, platform, profile, test labels and exclusions. A green build job means that job's configured build completed; it should not be interpreted as a pass of CTest, integration tests, fuzzing or static analysis unless those checks ran as part of that job.

## Scope and limitations

This matrix aims to combine broad compile portability with focused, repeatable runtime validation without running every expensive test on every feature combination and every operating system.

It does not claim:

- that every SCTP feature combination is built on every platform;
- that every registered test runs on every operating system;
- that Apple SDK cross-builds are runtime tests;
- that emulated ARM, VM-based BSD/Solaris, or hosted QNX jobs qualify physical hardware;
- that bounded CIFuzz runs replace continuous fuzzing; or
- that a successful build alone establishes production support for every deployment.

The exact supported combinations are defined by the workflow and test-registration code at the branch revision being evaluated. CI results should be interpreted against those definitions.
