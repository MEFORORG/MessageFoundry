- **The VS Code extension's locked development dependencies take the fix for
  [GHSA-qxr8-q827-836c](https://github.com/advisories/GHSA-qxr8-q827-836c).**
  `ide/package-lock.json` moves `glob` from 14.0.3 to 14.0.6, which limits brace expansion in
  `ignore` patterns. It also moves `minimatch` from 11.0.3 to 11.0.9, because `glob` 14.0.6 needs
  11.0.5 or later, and `@isaacs/nonrecursive-glob-match` from 1.0.3 to 1.1.0, because that
  `minimatch` needs it. `npm audit` on that lock reported this one finding before the change and
  none after it. All three are development dependencies.
