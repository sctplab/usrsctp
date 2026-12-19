# Platform and build coverage

This document records the configurations exercised by the 0.9.6.0 release-candidate CI. It distinguishes build coverage from runtime regression coverage: a successful cross-compilation or library build does not, by itself, establish that every feature has been exercised on the target platform.

The authoritative job definitions are in [build-with-cmake.yml](.github/workflows/build-with-cmake.yml), [CIFuzz](.github/workflows/cifuzz.yml), and [ABI compatibility](.github/workflows/abi-compatibility.yml).

## CI-tested platforms

| Platform / target | CI environment and architecture | Build systems / toolchains | Coverage notes |
| --- | --- | --- | --- |
| Linux | Ubuntu 24.04, Debian 14 (Forky), x86_64 | CMake, Autotools, Meson; GCC/Clang | Main build and CTest regression matrix; sanitizer and fuzzing jobs run on Ubuntu. |
| macOS | GitHub-hosted macOS, native runner architecture | Autotools and CMake | Build and feature-option matrix. |
| Apple SDKs | iOS, tvOS, watchOS; arm64 | Xcode/CMake | SDK cross-builds; these are compile checks, not runtime tests on each Apple device family. |
| Windows | Windows Server 2022; x86 and x64 | MSVC/CMake, NMake, MinGW/CMake | Library and example builds across the listed toolchains/architectures; POSIX-thread regression programs are not built on Windows. |
| FreeBSD | VM hosted by GitHub Actions | CMake and Autotools | Build and regression checks. An optional remote SCTP lab-services job is separate from the default matrix. |
| NetBSD | NetBSD 10.0 x86_64 VM | CMake and GNU Make / Autotools | Build and regression checks; CI uses the pkgsrc 2026Q2 package snapshot. |
| OpenBSD | VM hosted by GitHub Actions | CMake and GNU Make / Autotools | Build and regression checks. |
| DragonFlyBSD | VM hosted by GitHub Actions | CMake and GNU Make / Autotools | Build and regression checks, with diagnostic collection on failures. |
| QNX | QNX 8.0 hosted QEMU environment | CMake and QNX toolchain | Build and selected regression executables run in the hosted target environment. |
| OpenIndiana | VM hosted by GitHub Actions | CMake and GNU Make / Autotools | Build and regression checks on the Solaris-derived platform. |
| GNU Hurd | x86_64 VM hosted by GitHub Actions | CMake and GNU Make / Autotools | Build and selected regression checks. |
| Raspberry Pi OS | 32-bit ARMv7, Raspberry Pi 3B emulation | CMake / GNU Make | Build and test under QEMU; this is not a physical-device hardware qualification. |

## Build systems

- **CMake** is the primary CI build and test path. The CMake configuration registers the available regression suite with CTest.
- **Autotools** is exercised on Linux and several BSD/Solaris-derived targets.
- **Meson** is built and checked in Linux CI. At present, Meson builds the library and example programs; its test registration is narrower than CMake/CTest.
- **NMake** is used for Windows builds alongside MSVC/CMake and MinGW/CMake.

## Test and feature coverage

- CMake/CTest runs smoke tests, address-getter coverage, callback and close-race regressions, FORWARD-TSN callback-race coverage, synchronous AF_CONN reentrancy, and ordered/unordered/blocking partial-delivery cases where supported by the host.
- Linux CI separately exercises AddressSanitizer and ThreadSanitizer configurations and runs fuzzer smoke/corpus checks.
- ABI compatibility is checked on Linux x86_64 against the 0.9.5.0 release baseline. This is not a cross-platform ABI certification.
- Some tests are platform-conditional, require POSIX threads, or need process-level locking. A test being compiled on a platform should not be read as proof that it ran there.
- The exact current test commands, labels, timeouts, and platform exclusions are maintained in the workflow and CMake test definitions rather than duplicated here.

## Support statement

The matrix is evidence of configurations built or tested for this release candidate. It is not a declaration that every listed operating system is supported for every deployment, nor that every SCTP feature is runtime-tested on every target. Production qualification should include the application's own compiler, operating-system version, network configuration, and SCTP usage.

