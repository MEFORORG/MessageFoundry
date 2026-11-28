- **The uploads orphan sweep reads fewer faults as an uploads folder never made.** Take an uploads
  folder whose first read answers absence. When the check of whether its name is there then fails
  for another cause, as on a flapping share, the sweep now ends with a logged error and a warning
  naming that cause. It used to end as a silent clean pass. The exception is a folder that answers
  as a folder by the time the sweep looks again, which still reads as one a save just made. A
  missing uploads folder the upload store has already seen, through a save or an earlier sweep,
  now logs an error on every pass too. That lasts at least until an operator makes the folder
  again, a restart, or a new upload store instance, each of which also ends it while the folder
  is still missing. A save through a store that has seen its folder no longer makes a missing one
  again. It is refused as storage that cannot be reached, so the upload is not stored and the
  caller gets a 503, rather than written to whatever disk answers under that name, such as the
  local disk under a dropped mount point. The cases that still read as a clean pass are in the
  other #6575 entry (BACKLOG #6575).
