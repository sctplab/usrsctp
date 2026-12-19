usrsctp 0.9.6.0
===============

Release candidate notes
-----------------------

This release candidate contains protocol, memory-management, timer,
concurrency, platform-portability, and build-system fixes, together with
expanded sanitizer, fuzzing, and cross-platform CI coverage.

Compatibility
-------------

The public `struct sockaddr_conn` definition is platform-dependent. On QNX
and GNU Hurd, the structure now includes an `sconn_len` byte. This changes
its layout on those platforms. Applications that
embed, allocate, serialize, or otherwise depend on the binary layout of
`struct sockaddr_conn` must be rebuilt against the matching usrsctp headers
and library. Do not assume that this structure has a cross-platform wire
layout.

Community contributions
-----------------------

This release candidate includes changes originating from the following
upstream sctplab pull requests:

- #757
- #759
- #763
- #769
- #770
- #774
- #775
- #777

These contributions had not yet been reviewed or merged by the upstream
maintainers when this release-candidate note was prepared. Their inclusion
here records provenance; it should not be read as upstream approval.

Additional candidate fix
------------------------

The T3 retransmission recovery safeguard no longer depends on the send-timer
counter, which can drift above zero. This change is adapted from sigkilled's
open upstream PR #780 and has not yet been reviewed or merged upstream.

Release-candidate status
------------------------

This is a release candidate, not a final release. Protocol parsing and
blocking-receive fixes have been added with regression coverage. Receive-
callback shutdown semantics and message-boundary preservation still require
dedicated fixes and validation. All newly added CI and build-system changes
must pass before this candidate is considered ready for tagging.
