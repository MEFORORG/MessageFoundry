- **The `ide/` extension's locked build toolchain moves to glob 14.0.6, minimatch 11.0.10 and
  brace-expansion 5.0.13.** glob 14.0.6 is past
  [GHSA-qxr8-q827-836c](https://github.com/advisories/GHSA-qxr8-q827-836c) and GHSA-c6wh-w8c3-cv3g.
  minimatch 11.0.10 is past GHSA-3924-r96c-gp9w. brace-expansion 5.0.13 is past
  GHSA-6jwq-xf8q-xcwh. All three are development dependencies, so the packaged extension's file
  list is unchanged. The `overrides` entries in `ide/package.json` now require these versions or
  later within the same major: glob `^14.0.6`, minimatch `^11.0.10`, brace-expansion `^5.0.13`.
