# Release checklist

This checklist describes the maintainer steps for producing a usrsctp release from the release-candidate branch.

## Before a release candidate

- [ ] Confirm the target version and update the version consistently in `configure.ac`, `CMakeLists.txt`, and `meson.build`.
- [ ] Check shared-library ABI/SOVERSION policy and review any public-header or public-structure changes.
- [ ] Update `CHANGELOG.md` with user-visible changes and link each entry to its originating pull request or commit.
- [ ] Keep `Manual.md` and `Manual.tex` in sync when API, build, platform, or behavioural documentation changes.
- [ ] Review `README.md`, `PLATFORMS.md`, build instructions, workflow names, and badge links.
- [ ] Verify that source distributions include the required build files, examples, and regression sources.

## Candidate validation

- [ ] Run the CMake build and registered CTest suite on the primary development platform.
- [ ] Run the CI matrix in `.github/workflows/build-with-cmake.yml`; distinguish required jobs from explicitly optional jobs.
- [ ] Run the fuzzing and sanitizer workflows in `.github/workflows/cifuzz.yml`, and investigate any reproducible findings.
- [ ] Run ABI comparison against the previous release baseline using `.github/workflows/abi-compatibility.yml`.
- [ ] Review platform-specific build limitations and any tests skipped or not executable on a target.
- [ ] Confirm that outstanding issues listed in the candidate validation notes have been resolved or explicitly accepted before declaring release readiness.

## Final release

- [ ] Update the changelog status from release candidate to final release and record the final release date.
- [ ] Re-run the required build, regression, fuzzing, and ABI checks against the exact release commit.
- [ ] Create and verify the version tag from the approved release commit.
- [ ] Publish the source archive and checksums; verify that the archive builds independently of a Git checkout.
- [ ] Publish release notes derived from `CHANGELOG.md` and link to the tag and source archive.
- [ ] Confirm that the README badge and documentation links resolve correctly from the release tag and from forks.

