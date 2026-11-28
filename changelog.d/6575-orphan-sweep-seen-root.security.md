- **The uploads orphan sweep reads fewer faults as an uploads folder never made.** Take an uploads
  folder whose first read answers absence. When the check of whether its name is there then fails
  for another cause, as on a flapping share, the sweep now ends with a logged error. It used to
  end as a silent clean pass. The exception is a folder that answers as a folder by the time the
  sweep looks again, which still reads as one a save just made. A missing uploads folder the
  upload store has already seen, through a save or an earlier sweep, now logs an error on every
  pass too. That lasts until a save, or an operator, makes the folder again. The cases that still
  read as a clean pass are in the other #6575 entry (BACKLOG #6575).
