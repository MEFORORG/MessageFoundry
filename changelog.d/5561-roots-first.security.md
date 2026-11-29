- **`import-db-ca.ps1` offers and adds a file's self-signed roots before its other CAs.** It added
  them in file order and rolls nothing back, so an add that failed part-way through a file listing
  an issuing CA before its root could have left that CA in `LocalMachine\CA` alone, where the
  engine's Python TLS can use it as a trust anchor. The listing still shows the file's order. A
  failure's error now says that nothing already added was removed. (`BACKLOG #5561`)
