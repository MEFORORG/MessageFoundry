- **On POSIX, the trust-anchor path check is stricter in four cases.** Each applies only to a file
  the engine did read; a file it cannot read is refused first, in either mode.
  - An entry missing from a sticky folder that a group or other can write, such as `/tmp`, when
    the check's own read finds it missing, was not settled and is now a definite finding. Where
    only `/` or `/.` follows the missing name it stays not settled. The refusal says the check did
    not confirm that another account can add the name.
  - A path that continues past a group- or other-writable file, or past a FIFO, device or other
    non-regular file, was not settled and is now a definite finding on that file.
  - A trailing `/` or `/.` after an otherwise safe file was already refused as unreadable, since
    the read refuses it before the path check runs. Where the path changes between the read and
    the path check so that one follows the file, the path check now finds it, and the result is
    not settled.

  A definite finding is refused at `[security].enforcement = enforce` whatever the pin, and only
  warns at `warn`. A result that is not settled warns at `warn`, and at `enforce` is refused unless
  a matching pin is set and the anchor's consumer loads the checked bytes; an anchor read again by
  path takes no pin. Each refusal shows these findings apart from the replaceable ones and names
  its fix: for a missing entry, restore a checked copy and point the setting or link at it, and
  for a path past a file, which changed while it was checked, check again, and if it is still
  refused, correct the path, check again, then fix only the permissions still reported. With `/` on a mount type the check cannot vouch for, or no mount table, no location
  passes.
  [How the trust-anchor path check judges a POSIX path](../docs/CONNECTIONS.md#how-the-trust-anchor-path-check-judges-a-posix-path)
  states the rule and its limits. (`BACKLOG #6063`)
