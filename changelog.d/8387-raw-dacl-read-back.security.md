- **The Windows installer's access-list read-back sees object and conditional entries.** The
  secrets, custody, data and config directory lockdowns read the list back from the security
  descriptor's binary form, not from Get-Acl's list of rules, which leaves an object entry out
  although Windows grants it. The secrets and custody lockdowns now refuse, and the data and
  config lockdowns name, every object, conditional (callback) or other entry that is not a plain
  allow or deny, whoever it names, the service account's own included. On the secrets and custody
  directories, other accounts' plain allow entries are removed by SID, so an APPLICATION PACKAGE
  AUTHORITY allow entry is removed rather than refused; the custody directory removes its explicit
  plain deny entries the same way. The data and config lockdowns still remove only the well-known
  broad groups, and warn about or return what is left. The secrets directory's read-back, which
  did not check deny entries, now refuses a plain deny entry on the directory that takes a right
  a read of it, or of a file made in it, needs; a file's own list is still not read. A
  reinstall over a directory carrying such an entry is refused where it passed before; the
  refusal names the entry. (`BACKLOG #8387`)
