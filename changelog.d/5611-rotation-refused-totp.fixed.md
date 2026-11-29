- **`rotate-key` leaves a refused account's TOTP secret as it is, and charges the AES-GCM bound
  after a lost write.** The generic cell loop no longer re-encrypts the TOTP secret of an account
  whose integrity seal the user re-seal pass refused; it rotates only the secrets of accounts with
  no seal, on all three backends, so a refused record is left as the pass reports it. The user pass
  now charges the AES-GCM invocation bound after every record it did not refuse, including one
  whose compare-and-set lost after its secret was re-encrypted. SQLite's `attachment_chunk` pass
  takes at most 16 rows a batch, as Postgres and SQL Server do, and both server backends gain a
  `shared_body` rotation pass at that batch. On a server backend, outside the opt-out, a plaintext
  `shared_body` row now stops the rotation, since only SQLite seals that surface at open.
