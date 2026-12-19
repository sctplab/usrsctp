usrsctp 0.9.6.0
===============

Release candidate notes
-----------------------

This release candidate contains protocol, memory-management, timer,
concurrency, platform-portability, and build-system fixes, together with
expanded sanitizer, fuzzing, and cross-platform CI coverage.

Compatibility
-------------

The public `struct sockaddr_conn` definition is platform-dependent. On
platforms that provide `sockaddr.sa_len` (including QNX and GNU Hurd), the
structure now includes the corresponding length byte. Applications that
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

Release-candidate status
------------------------

This is a release candidate, not a final release. Protocol parsing,
blocking receive, receive-callback lifecycle, platform test execution,
and the remaining release-candidate validation are still under review.
