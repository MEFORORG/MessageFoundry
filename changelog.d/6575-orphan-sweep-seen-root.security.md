- **The uploads orphan sweep no longer reads a fault, or a root it has seen, as an uploads folder
  never made.** A read of whether the folder's name is there that fails for a cause other than
  absence, as on a flapping share, now ends the orphan sweep with a logged error rather than a
  silent clean pass. So does a missing uploads folder once the upload store has seen it as a
  folder, through a save or an earlier sweep, until a save makes it again. The cases that still
  read as a clean pass are in the other #6575 entry (BACKLOG #6575).
