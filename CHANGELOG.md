# usrsctp changelog

## 0.9.6.0 - release candidate

This release candidate combines the 257 upstream commits after the [0.9.5.0 release](https://github.com/sctplab/usrsctp/commit/07f871bda23943c43c9e74cc54f25130459de830) with the release-candidate work recorded below. The upstream history was reviewed from the [0.9.5.0 tag](https://github.com/sctplab/usrsctp/tree/0.9.5.0) through [upstream commit c8aebc95](https://github.com/sctplab/usrsctp/commit/c8aebc95f877c7d506942d84b40e3ae6e5cfc9c7); this is a curated summary, not a complete list of all 257 commits.

### Release-candidate reliability and protocol handling

- Avoid double-free in usrsctp_getpaddrs/getladdrs address helpers ([9635f7f5](https://github.com/jasminsehic/usrsctp/commit/9635f7f5f4c9259922c6e3a234f2e7768f3801b2)) ([upstream PR #757](https://github.com/sctplab/usrsctp/pull/757)).
- Hold the TCB lock when calling sctp_calc_rwnd() in sctp_user_rcvd() ([94aa5473](https://github.com/jasminsehic/usrsctp/commit/94aa54734da9a36ca69e764d47b90416bc569798)) ([upstream PR #759](https://github.com/sctplab/usrsctp/pull/759)).
- Fix socket use-after-free and double free on close ([9634acfe](https://github.com/jasminsehic/usrsctp/commit/9634acfe173f7b44e31a50bb8e81f668d7df53ac)) ([upstream PR #772](https://github.com/sctplab/usrsctp/pull/772)).
- Fix use-after-free when completing a partially delivered message ([64dc5dd3](https://github.com/jasminsehic/usrsctp/commit/64dc5dd3f1e2690866d4eccb36c506ef4ad1983f)) ([upstream PR #773](https://github.com/sctplab/usrsctp/pull/773)).
- Fix division by zero in sctp_cwnd_update_after_fr() under CMT-RPV1 ([5605aa73](https://github.com/jasminsehic/usrsctp/commit/5605aa7321256e71615fc2ada3bf6ff93e60de09)) ([upstream PR #763](https://github.com/sctplab/usrsctp/pull/763)).
- Free pending SCTP messages on abort ([b64d2ce6](https://github.com/jasminsehic/usrsctp/commit/b64d2ce60694520ef919f31294b4b24bd5679f3b)) ([upstream PR #767](https://github.com/sctplab/usrsctp/pull/767)).
- Fix stream accounting for partially delivered unordered I-DATA ([e4e69f3f](https://github.com/jasminsehic/usrsctp/commit/e4e69f3fa657d4c25441aa28b9791f33ac8b79e9)) ([upstream PR #769](https://github.com/sctplab/usrsctp/pull/769)).
- Clear the iterator flags when the iterator thread starts ([3145df81](https://github.com/jasminsehic/usrsctp/commit/3145df81093b613f52b1737d44352b2232375a60)) ([upstream PR #770](https://github.com/sctplab/usrsctp/pull/770)).
- Fix timers running slow when the timer thread oversleeps ([12c54ec7](https://github.com/jasminsehic/usrsctp/commit/12c54ec78821f8b08bba1fe0f801f810c65414ad)) ([upstream PR #774](https://github.com/sctplab/usrsctp/pull/774)).
- Do not put the AF_CONN address on the wire in sctp_send_hb ([04783c30](https://github.com/jasminsehic/usrsctp/commit/04783c302c51aba3bce2adb887f88a391b048102)) ([upstream PR #775](https://github.com/sctplab/usrsctp/pull/775)).
- Mark abandoned chunks before notifying send failure ([6851be53](https://github.com/jasminsehic/usrsctp/commit/6851be53e87d1663c591928bc756e76ba1263923)) ([upstream PR #777](https://github.com/sctplab/usrsctp/pull/777)).
- Skip chunks without data when bundling retransmissions ([cca8a43d](https://github.com/jasminsehic/usrsctp/commit/cca8a43d6f8ea66e149437a967dafc49b8175a58)) ([upstream PR #777](https://github.com/sctplab/usrsctp/pull/777)).
- Handle mbuf allocation failures ([1556803c](https://github.com/jasminsehic/usrsctp/commit/1556803c1219ea8ca5a39e0d452c31cf2b2731b4)).
- Defer stream resets behind pending resets ([396565f8](https://github.com/jasminsehic/usrsctp/commit/396565f888dabfb83e3d8a144f5c4b30aa9f4abc)) ([upstream PR #778](https://github.com/sctplab/usrsctp/pull/778)).
- Preserve unordered DATA while draining the reset queue ([ae355adf](https://github.com/jasminsehic/usrsctp/commit/ae355adf8790999d9fdaff09f6b02b8402de98f8)).
- Guard Forward-TSN legacy unordered accounting and add a fuzz regression seed ([9bf8fb2e](https://github.com/jasminsehic/usrsctp/commit/9bf8fb2e9256ab51e335fc57b35c715a9d02c378)).
- Document the Forward-TSN accounting fix ([4a6a77de](https://github.com/jasminsehic/usrsctp/commit/4a6a77de9688c8929159084bee2ea1b46340c5a9)).
- Fix legacy Forward-TSN receive accounting ([ea5b2125](https://github.com/jasminsehic/usrsctp/commit/ea5b21250b726cf426b38d1c48a09f766ffb96ae)).
- Fix I-DATA Forward-TSN accounting ([81bc5072](https://github.com/jasminsehic/usrsctp/commit/81bc5072c37bed0496ac8ea43f02e62ec4b06d2f)).
- Fix partial-delivery receive state and blocking reads ([63480d5e](https://github.com/jasminsehic/usrsctp/commit/63480d5e5d8def2e48faceb8ed4ec5d7689ab2b3)).
- Reject unauthenticated ASCONF ([96b4fd2d](https://github.com/jasminsehic/usrsctp/commit/96b4fd2d76d0803ad80caa3b7fdbbbc722df3730)) ([upstream PR #783](https://github.com/sctplab/usrsctp/pull/783)).
- Validate FORWARD-TSN ownership and ASCONF lengths ([e06f834d](https://github.com/jasminsehic/usrsctp/commit/e06f834d2ca96bae08294aec341630ad4442c08a)) ([upstream PR #784](https://github.com/sctplab/usrsctp/pull/784)).
- Wait for graceful SCTP shutdown completion in ekr_loop ([ec5f057e](https://github.com/jasminsehic/usrsctp/commit/ec5f057e9c8f178e0c75487c6cdef519ab504b8d)).

### Userspace callback lifecycle and concurrency

- Defer and serialize receive callbacks safely ([2e90e637](https://github.com/jasminsehic/usrsctp/commit/2e90e637512fb402f2ce8c31eb552cdaeaeab7bf)).
- Serialize iterator receive callbacks safely ([67218386](https://github.com/jasminsehic/usrsctp/commit/6721838634df238f7e6e5377a798b8ce51036350)).
- Track application socket-reference ownership ([494a6e1d](https://github.com/jasminsehic/usrsctp/commit/494a6e1dfe4e0a8392238969018c3fadac453320)).
- Add SCTP reliability fixes and concurrency regression coverage ([c74875bb](https://github.com/jasminsehic/usrsctp/commit/c74875bb2a3c05e6fa6d6d5b843e94665f3d84fd)).
- Harden SCTP receive and retransmission concurrency ([560e38a4](https://github.com/jasminsehic/usrsctp/commit/560e38a4c03da72f9b64bbdb7b0c5b76d9e40205)).

### Fuzzing and automated testing

- Add regression coverage for queued stream resets ([899d8d58](https://github.com/jasminsehic/usrsctp/commit/899d8d5858d0b581465f7f0ad91e1e96ed5418fa)).
- Use wildcard bind in test_getaddrs ([711fe05d](https://github.com/jasminsehic/usrsctp/commit/711fe05db940f274e55e26cecdc83653018deb89)).
- Integrate regression tests across build systems ([ebfafbac](https://github.com/jasminsehic/usrsctp/commit/ebfafbac6a2fe2b6aa4f76e48daf1c42b48df9eb)).
- Fix fuzzer_fragment to avoid early discard by verification logic ([72b7e7b7](https://github.com/jasminsehic/usrsctp/commit/72b7e7b7434863498cd794b68a17086951a35b2f)) ([upstream PR #764](https://github.com/sctplab/usrsctp/pull/764)).
- Add socket-options fuzzer with isolated input state ([63b690aa](https://github.com/jasminsehic/usrsctp/commit/63b690aae772ccf9d664b9296138cda24ef637da)).
- Expand fuzzing and release-candidate validation ([6a565ac5](https://github.com/jasminsehic/usrsctp/commit/6a565ac5ed0c7750f4dd7a5dc030ef5a4185a433)).
- Make socket-options fuzzing deterministic and validate test tooling ([4a243ef7](https://github.com/jasminsehic/usrsctp/commit/4a243ef7af8f69a62c9b2aa04271fdbb184422dc)).
- Isolate OSS-Fuzz tooling and harden stream-reset handling ([5a6a0143](https://github.com/jasminsehic/usrsctp/commit/5a6a0143f95d7297be1291d762f7ac0e6a08cbd3)).

### Portability and CI

- Rework CI and cross-platform build validation ([d50773a7](https://github.com/jasminsehic/usrsctp/commit/d50773a7cc7234f2d6ae85e574fc351c2bc44acf)).
- Consolidate cross-platform CI workflows ([12cedae3](https://github.com/jasminsehic/usrsctp/commit/12cedae3a73d44e4e37fb53a15a134334ef15e3d)).
- Add Apple SDK build coverage ([d5ec074d](https://github.com/jasminsehic/usrsctp/commit/d5ec074dadf2a62b16377083e6faecdd7a768e76)).
- Add hosted QNX 8.0 QEMU builds ([cd32ac6e](https://github.com/jasminsehic/usrsctp/commit/cd32ac6e15ac733abce0255fe04171b9cb46ac6d)).
- Add Solaris and OpenIndiana support ([8fdfbb14](https://github.com/jasminsehic/usrsctp/commit/8fdfbb1467c1551afed60f91ef07548bf417ef29)).
- Add GNU Hurd support ([9254ad2d](https://github.com/jasminsehic/usrsctp/commit/9254ad2d01b965ca81886423979957d1d0ae97e7)).
- Skip QNX job when the license is not enabled ([ca1de27c](https://github.com/jasminsehic/usrsctp/commit/ca1de27c5b3e83ac5af923b47908ef41ad26336d)).
- Enable CI for release-candidate pull requests ([395878bd](https://github.com/jasminsehic/usrsctp/commit/395878bd64ed6d01b0b006a86a5c1fde0e25f43b)).
- Add devkitPro Switch CI support ([aa532f82](https://github.com/jasminsehic/usrsctp/commit/aa532f82d563fb8ef4b42218bde98046aede89a3)).

### Build, ABI, and public API

- Expose SCTP_INTERLEAVING_SUPPORTED publicly ([f057c664](https://github.com/jasminsehic/usrsctp/commit/f057c66425f808cb98185ef90d362167eeaae6e2)) ([upstream PR #746](https://github.com/sctplab/usrsctp/pull/746)).
- Do not treat clang with the GNU driver as MSVC-like ([175dd83d](https://github.com/jasminsehic/usrsctp/commit/175dd83d02d4386149695983734932a5ba328b8a)) ([upstream PR #766](https://github.com/sctplab/usrsctp/pull/766)).
- Finalize CI, build-system integration and release documentation ([ff965ed0](https://github.com/jasminsehic/usrsctp/commit/ff965ed029b8adca60d779a8d0fc374ddd614da5)).
- Update the 0.9.6.0 release-candidate changelog ([8e430614](https://github.com/jasminsehic/usrsctp/commit/8e430614fa37c80a0e9c2f8dd6c7d9d132e2320c)).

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
