- **On POSIX, the trust-anchor path check now refuses two more cases at
  `[security].enforcement = enforce`, even with a matching pin.** One is an entry missing from a
  sticky folder that a group or other can write, such as `/tmp`, when the check's own read finds
  it missing; the check did not confirm that another account can add it, and the refusal says so.
  Where only `/` or `/.` follows the missing name it is not settled instead. The other is a
  finding on a file the path continues past, such as `/etc/ca.pem/x`; such a path on its own,
  `/etc/ca.pem/` and `/etc/ca.pem/.` included, is not settled. Each refusal shows these apart from
  the replaceable findings and names its fix: for the missing entry, restore a checked copy and
  point the setting or link at it, and for a path past a file, correct the path first, check
  again, then fix only the permissions still reported. With `/` on overlay, or no mount table, no
  location passes.
  [How the trust-anchor path check judges a POSIX path](../docs/CONNECTIONS.md#how-the-trust-anchor-path-check-judges-a-posix-path)
  states the rule and its limits. (`BACKLOG #6063`)
