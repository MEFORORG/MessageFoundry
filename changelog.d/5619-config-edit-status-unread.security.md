- **A config edit refuses a live file whose status it cannot read.** The shared config-editor write
  path refused a config file that is a link, but passed one whose status read failed for a reason
  other than a missing name, and then restricted the replaced file to the editing account. It now
  refuses such an edit and leaves the live file as it was, at least for a permission failure and a
  Windows network path it could not reach. A path the system cannot take, at least one holding a
  NUL and on Windows one too long for it, is refused too. A status failure that says no file is
  there to lose, by the rule the editors' own file check uses, is not refused at this step: at
  least a missing file goes on as a new file, while a path whose folder is a file, or whose name
  the system refuses, can still fail at a later step of the edit. On Windows, a config file
  whose owner cannot be read from its security descriptor is now refused too, before anything is
  written, rather than restricted to the editing account, and so is one whose owner the edit
  cannot judge because this process's token, or for an Administrators owner its groups, cannot
  be read (vault BACKLOG #5619).
