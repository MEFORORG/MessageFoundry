- **The `ide/` extension's locked build toolchain moves to glob 14.0.6 and minimatch 11.0.9, past
  [GHSA-qxr8-q827-836c](https://github.com/advisories/GHSA-qxr8-q827-836c).** glob 13.0.5 to
  14.0.5 did not apply the `braceExpandMax` limit to `ignore` patterns. Both are development
  dependencies, so the packaged extension's file list is unchanged. The `overrides` floor for
  minimatch rises to `^11.0.5`, the range glob 14.0.6 declares, and the glob override now
  follows the direct dependency's spec (`$glob`) rather than repeating it.
