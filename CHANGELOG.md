# usrsctp changelog

## 0.9.6.0 - release candidate

This release candidate combines the 257 upstream commits after the [0.9.5.0 release](https://github.com/sctplab/usrsctp/commit/07f871bda23943c43c9e74cc54f25130459de830) with the release-candidate work recorded below. The upstream history was reviewed from the [0.9.5.0 tag](https://github.com/sctplab/usrsctp/tree/0.9.5.0) through [upstream commit c8aebc95](https://github.com/sctplab/usrsctp/commit/c8aebc95f877c7d506942d84b40e3ae6e5cfc9c7); this is a curated summary, not a complete list of all 257 commits.

### Release-candidate reliability and protocol handling

- Integrates upstream fixes for address-list allocation, CMT-RPV1 congestion-window division by zero, unordered I-DATA partial-delivery accounting, iterator startup, timer elapsed-time accounting, AF_CONN heartbeat handling, and abandoned PR-SCTP retransmission handling ([upstream PR #757](https://github.com/sctplab/usrsctp/pull/757), [#759](https://github.com/sctplab/usrsctp/pull/759), [#763](https://github.com/sctplab/usrsctp/pull/763), [#769](https://github.com/sctplab/usrsctp/pull/769), [#770](https://github.com/sctplab/usrsctp/pull/770), [#774](https://github.com/sctplab/usrsctp/pull/774), [#775](https://github.com/sctplab/usrsctp/pull/775), [#777](https://github.com/sctplab/usrsctp/pull/777); integrated in [b43de694](https://github.com/jasminsehic/usrsctp/commit/b43de69468)).
- Checks mbuf allocation results before dereferencing newly allocated buffers ([9404c205](https://github.com/jasminsehic/usrsctp/commit/9404c20584)).
- Reacquires receive-queue state after waits release the relevant locks, avoiding use of a queue entry across the wait ([26d4ba11](https://github.com/jasminsehic/usrsctp/commit/26d4ba1193)).
- Frees pending SCTP message state when an association is aborted ([b64d2ce](https://github.com/jasminsehic/usrsctp/commit/b64d2ce60694520ef919f31294b4b24bd5679f3b)).
- Fixes a use-after-free when completing a partially delivered message and adds concurrent partial-delivery regression coverage ([4b19a9ae](https://github.com/jasminsehic/usrsctp/commit/4b19a9aec2), [regression suite integration](https://github.com/jasminsehic/usrsctp/commit/ebfafbac6a2fe2b6aa4f76e48daf1c42b48df9eb)).
- Fixes partial-delivery, receive-queue, timer-start, and synchronous AF_CONN input races ([commit](https://github.com/jasminsehic/usrsctp/commit/c74875bb2a3c05e6fa6d6d5b843e94665f3d84fd)).
- Restores T3 recovery when timer accounting drifts, without relying on a send-timer counter that can remain nonzero ([877208c3](https://github.com/jasminsehic/usrsctp/commit/877208c3b3)).
- Corrects stream-reset response parsing and packed stream-list handling ([e93511cd](https://github.com/jasminsehic/usrsctp/commit/e93511cdd5), [e25e3f64](https://github.com/jasminsehic/usrsctp/commit/e25e3f645c), [cb5213bb](https://github.com/jasminsehic/usrsctp/commit/cb5213bb12), [candidate reset-ordering fix](https://github.com/jasminsehic/usrsctp/commit/396565f888dabfb83e3d8a144f5c4b30aa9f4abc), [candidate unordered-DATA fix](https://github.com/jasminsehic/usrsctp/commit/e2e68219d24e934d6bb78707c67d3395e2519f04)).
- Fixes legacy unordered DATA accounting during Forward-TSN processing and adds a regression fuzz seed ([b51d8854](https://github.com/jasminsehic/usrsctp/commit/b51d885403da1c29992e3e7aac954930df073c5a)).

### Userspace callback lifecycle and concurrency

- Defers receive-callback execution and serializes queued callbacks for a socket, with socket and association lifetime protection across callback execution, close, and detach paths ([callback serialization](https://github.com/jasminsehic/usrsctp/commit/2e90e637512fb402f2ce8c31eb552cdaeaeab7bf)).
- Suppresses queued receive callbacks after socket close ([16a7443d](https://github.com/jasminsehic/usrsctp/commit/16a7443d41)).
- Fixes synchronous AF_CONN input re-entry and adds a dedicated regression test ([f7f2c236](https://github.com/jasminsehic/usrsctp/commit/f7f2c23664)).
- Adds regression programs for callback deadlocks, callback reentrancy, socket-close races, FORWARD-TSN callback races, and partial-delivery races ([regression test integration](https://github.com/jasminsehic/usrsctp/commit/fbb75c8c21), [CTest registration](https://github.com/jasminsehic/usrsctp/commit/051dd65db7)).
- Fixes a userspace timer-start race by protecting timer state and pending checks with the timer-queue lock ([8dcc8ae3](https://github.com/jasminsehic/usrsctp/commit/8dcc8ae32c)).

### Fuzzing and automated testing

- Adds a socket-options libFuzzer target with isolated input state ([socket-options fuzzer](https://github.com/jasminsehic/usrsctp/commit/63b690aae772ccf9d664b9296138cda24ef637da)).
- Adds fragment/listen fuzzing to CIFuzz and combines the fuzzing and concurrency-regression workflow coverage ([CIFuzz fuzzer expansion](https://github.com/jasminsehic/usrsctp/commit/6c297f5942), [workflow consolidation](https://github.com/jasminsehic/usrsctp/commit/5eb4c48d90)).
- Adds and validates OSS-Fuzz build integration for the candidate fuzzers ([OSS-Fuzz validation](https://github.com/jasminsehic/usrsctp/commit/f099eed140)).
- Makes socket-options fuzzing deterministic and audits the committed seed corpus ([deterministic corpus handling and audit](https://github.com/jasminsehic/usrsctp/commit/6a565ac5ed0c7750f4dd7a5dc030ef5a4185a433)).
- Registers the CMake regression suite with CTest, including smoke, callback, close-race, partial-delivery, and address-getter tests ([CTest registration](https://github.com/jasminsehic/usrsctp/commit/051dd65db7), [CTest execution and timeout updates](https://github.com/jasminsehic/usrsctp/commit/2c93804f88), [timeout handling](https://github.com/jasminsehic/usrsctp/commit/80b5071e10)).
- Keeps regression sources in Automake distributions without treating every regression program as a normal Meson example target ([Automake distribution update](https://github.com/jasminsehic/usrsctp/commit/9c5999079c), [Meson target separation](https://github.com/jasminsehic/usrsctp/commit/6b25dc4366)).

### Portability and CI

- Adds Solaris and OpenIndiana build/test coverage ([Solaris support](https://github.com/jasminsehic/usrsctp/commit/8fdfbb1467c1551afed60f91ef07548bf417ef29)).
- Adds GNU Hurd support and its platform-specific build configuration ([GNU Hurd support](https://github.com/jasminsehic/usrsctp/commit/9254ad2d01b965ca81886423979957d1d0ae97e7)).
- Adds QNX 8.0 hosted QEMU build and regression coverage ([QNX support](https://github.com/jasminsehic/usrsctp/commit/cd32ac6e15ac733abce0255fe04171b9cb46ac6d)).
- Adds Apple SDK build coverage for iOS, tvOS, and watchOS ([Apple SDK support](https://github.com/jasminsehic/usrsctp/commit/d5ec074dadf2a62b16377083e6faecdd7a768e76)).
- Expands the CI matrix across Linux, macOS, Windows, FreeBSD, NetBSD, OpenBSD, DragonFlyBSD, QNX, OpenIndiana, GNU Hurd, and Raspberry Pi OS ARMv7 ([cross-platform CI coverage](https://github.com/jasminsehic/usrsctp/commit/12cedae3a73d44e4e37fb53a15a134334ef15e3d)).
- Adds Windows MSVC, NMake, and MinGW x86/x64 build coverage ([Windows matrix](https://github.com/jasminsehic/usrsctp/commit/12cedae3a73d44e4e37fb53a15a134334ef15e3d)).
- Fixes NetBSD CI dependency installation by using the maintained pkgsrc package snapshot ([47a3674c](https://github.com/jasminsehic/usrsctp/commit/47a3674c62)).
- Consolidates the main cross-platform build into the `build-with-cmake.yml` workflow while retaining the existing workflow display name ([workflow consolidation](https://github.com/jasminsehic/usrsctp/commit/12cedae3a73d44e4e37fb53a15a134334ef15e3d), [workflow rename](https://github.com/jasminsehic/usrsctp/commit/decd38b2)).
- Pins third-party GitHub Actions to immutable revisions ([8d7742fd](https://github.com/jasminsehic/usrsctp/commit/8d7742fd47)).

### Build, ABI, and public API

- Sets the project version to 0.9.6.0 and resolves related release/build-system configuration issues ([version and build configuration](https://github.com/jasminsehic/usrsctp/commit/ff965ed029b8adca60d779a8d0fc374ddd614da5)).
- Validates CMake, Autotools, and Meson builds, with CMake/CTest used for the registered regression suite ([CMake regression registration](https://github.com/jasminsehic/usrsctp/commit/051dd65db7), [Meson CI](https://github.com/jasminsehic/usrsctp/commit/d898188bf9)).
- Adds an ABI compatibility workflow against the 0.9.5.0 baseline and uses unoptimized builds for stable ABI comparison ([ABI workflow](https://github.com/jasminsehic/usrsctp/commit/ff965ed029b8adca60d779a8d0fc374ddd614da5)).
- Exposes `SCTP_INTERLEAVING_SUPPORTED` in the public header ([Mertushka's upstream commit](https://github.com/sctplab/usrsctp/commit/f057c66425f808cb98185ef90d362167eeaae6e2)).
- Documents the platform-dependent `sockaddr_conn` layout: QNX and GNU Hurd include `sconn_len`; applications depending on its binary layout must be rebuilt against matching headers and library ([configure-time detection fix](https://github.com/sctplab/usrsctp/commit/c4b52c34d4a7ecca6c992ba2f7f09607997d8ead), [QNX support](https://github.com/jasminsehic/usrsctp/commit/cd32ac6e15ac733abce0255fe04171b9cb46ac6d), [GNU Hurd support](https://github.com/jasminsehic/usrsctp/commit/9254ad2d01b965ca81886423979957d1d0ae97e7)).

### Upstream development since 0.9.5.0

The following bullets summarise selected upstream changes between the [0.9.5.0 tag](https://github.com/sctplab/usrsctp/tree/0.9.5.0) and [upstream commit c8aebc95](https://github.com/sctplab/usrsctp/commit/c8aebc95f877c7d506942d84b40e3ae6e5cfc9c7). The range contains 257 commits ([compare view](https://github.com/sctplab/usrsctp/compare/0.9.5.0...master)).

#### Features and protocol support

- Adds QNX operating-system support ([PR #654](https://github.com/sctplab/usrsctp/pull/654), [follow-up PR #655](https://github.com/sctplab/usrsctp/pull/655)).
- Adds mbedTLS SHA-1 support ([PR #579](https://github.com/sctplab/usrsctp/pull/579)).
- Adds SCTP zero-checksum negotiation and socket configuration ([zero-checksum implementation](https://github.com/sctplab/usrsctp/commit/ca70d3af67), [PR #689](https://github.com/sctplab/usrsctp/pull/689), [PR #690](https://github.com/sctplab/usrsctp/pull/690)).
- Improves IP-level socket options, interface MTU discovery, stream scheduling, path-MTU adjustment, and `SCTP_MAXSEG` handling ([IP options](https://github.com/sctplab/usrsctp/commit/2dfe194a06), [path-MTU changes](https://github.com/sctplab/usrsctp/commit/a40c76b38e), [maximum-segment handling](https://github.com/sctplab/usrsctp/commit/dbb9f55526)).
- Documents OpenBSD support ([PR #641](https://github.com/sctplab/usrsctp/pull/641)).

#### Protocol correctness, reliability, and concurrency

- Improves INIT/INIT-ACK validation, malformed-parameter handling, packet validation, and chunk-length checks ([protocol validation](https://github.com/sctplab/usrsctp/commit/1330843b6f)).
- Corrects UDP encapsulation port option handling ([PR #581](https://github.com/sctplab/usrsctp/pull/581)).
- Improves association restart handling, address-list setup, ECN validation, sequence-number initialization, and error-cause propagation ([PR #596](https://github.com/sctplab/usrsctp/pull/596)).
- Improves ASCONF chunk sizing and IPv4 NAT state updates ([PR #658](https://github.com/sctplab/usrsctp/pull/658), [ASCONF sizing](https://github.com/sctplab/usrsctp/commit/f972096dee)).
- Improves stream-reset notifications and SHUTDOWN/SHUTDOWN-ACK handling ([stream-reset handling](https://github.com/sctplab/usrsctp/commit/3e0636a2f8), [shutdown handling](https://github.com/sctplab/usrsctp/commit/f4d3996035)).
- Fixes a TCB lock leak in `sctp_process_cookie_existing()` ([lock fix](https://github.com/sctplab/usrsctp/commit/881513ab3f)).
- Switches userspace read/write locks to `pthread_rwlock` ([PR #639](https://github.com/sctplab/usrsctp/pull/639)).
- Improves locking in association, socket, and address-management paths, including fixes informed by syzkaller ([locking changes](https://github.com/sctplab/usrsctp/commit/28e2ea739e), [address-management fix](https://github.com/sctplab/usrsctp/commit/881513ab3f)).
- Corrects accept-lock handling and remote-address update locking ([PR #698](https://github.com/sctplab/usrsctp/pull/698), [address locking](https://github.com/sctplab/usrsctp/commit/881513ab3f)).

#### Build, CI, and documentation

- Adds Apple SDK compatibility where `net/route.h` is unavailable ([PR #589](https://github.com/sctplab/usrsctp/pull/589)).
- Improves Windows compatibility, compiler-warning handling, Meson configuration, CMake thread linkage, and pkg-config pthread linkage ([PR #601](https://github.com/sctplab/usrsctp/pull/601), [#604](https://github.com/sctplab/usrsctp/pull/604), [#605](https://github.com/sctplab/usrsctp/pull/605), [#644](https://github.com/sctplab/usrsctp/pull/644), [#645](https://github.com/sctplab/usrsctp/pull/645)).
- Adds CIFuzz integration ([PR #640](https://github.com/sctplab/usrsctp/pull/640)).
- Fixes separate debug/optimization configuration and `sockaddr_conn.sconn_len` detection ([PR #700](https://github.com/sctplab/usrsctp/pull/700), [PR #701](https://github.com/sctplab/usrsctp/pull/701)).
- Improves compatibility with CMake 4, GCC 16, PowerPC macOS, MinGW, and DragonFlyBSD ([PR #724](https://github.com/sctplab/usrsctp/pull/724), [#729](https://github.com/sctplab/usrsctp/pull/729), [#730](https://github.com/sctplab/usrsctp/pull/730), [#733](https://github.com/sctplab/usrsctp/pull/733), [#768](https://github.com/sctplab/usrsctp/pull/768)).
- Updates the project manual ([PR #694](https://github.com/sctplab/usrsctp/pull/694), [PR #705](https://github.com/sctplab/usrsctp/pull/705)).
- Incorporates FreeBSD upstream synchronizations and subsequent portability fixes ([FreeBSD sync](https://github.com/sctplab/usrsctp/commit/d525f87811), [portability follow-up](https://github.com/sctplab/usrsctp/commit/c625e21950)).
