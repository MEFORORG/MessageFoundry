- **A config edit refuses a live file whose status it cannot read.** The shared config-editor write
  path refused a config file that is a link, but passed one whose status read failed for a reason
  other than a missing name, and then restricted the replaced file to the editing account. It now
  refuses such an edit and leaves the live file as it was, at least for a permission failure and a
  Windows network path it could not reach. A status failure that says no file is there to lose,
  by the rule the editors' own file check uses, still goes on as a new file. On Windows, an owner
  that cannot be read from the file's security descriptor still leads to the owner-only rewrite
  (vault BACKLOG #5619).
