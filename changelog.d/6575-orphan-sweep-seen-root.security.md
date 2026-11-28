- **The uploads orphan sweep no longer reads a fault, or a root it has seen, as an uploads folder
  never made.** A read of whether the folder's name is there that fails for a cause other than
  absence, as on a flapping share, now ends the orphan sweep with a logged error rather than a
  silent clean pass. So does a missing uploads folder once the engine process has seen it as a
  folder, through a save or an earlier sweep, until a save makes it again. A process that has not
  seen it, at least one just restarted, still reads a missing folder under a folder that answers
  as one no save has made (BACKLOG #6575).
