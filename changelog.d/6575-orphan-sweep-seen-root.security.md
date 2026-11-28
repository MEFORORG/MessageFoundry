- **The uploads orphan sweep reads fewer faults as an uploads folder never made.** Take an uploads
  folder whose first read answers absence. When the check of whether its name is there then fails
  for another cause, as on a flapping share, the sweep now logs a warning naming that cause. It
  then ends with a logged error, where it used to end as a silent clean pass. The exception is a
  folder that answers as a folder by the time the sweep looks again: that pass still removes
  nothing and returns as one a save just made, though it now warns. A missing uploads folder the
  upload store has already seen, through a save or an earlier sweep, now logs an error on every
  pass too. At least a restart, or a new upload store instance, ends that error while the folder
  is still missing. A save through a store that has seen its folder no longer makes it again
  while it is not a folder: the upload is refused as storage that cannot be reached, so it is not
  stored and the caller gets a 503. The refusal holds only while the root is no longer a folder.
  At least a root that is itself a dropped POSIX mount point, or one an unseen sibling or a
  restarted instance already made again locally, is still written to. The cases that still read
  as a clean pass are in the other #6575 entry (BACKLOG #6575).
