- **The DICOM C-STORE client (SCU) screens an exception none of its arms classifies.** On a send and
  on Test Connection, such an exception raised on the SCU's library span, at least while it
  associates or echoes, is re-raised as a `DicomLibraryError`, or `DicomLibraryTimeoutError`
  for a timeout, carrying the screened text rather than the library's own, which can hold a refused
  UID. The screened error is still handled as an internal error, so the lane's internal-error policy
  decides as before, and a timeout on Test Connection still reads as timed out. A `MemoryError` that
  reaches the screen leaves as a fresh one with no message. An exception an arm classifies first, at
  least any the C-STORE step's own arm turns into a retryable delivery error, is handled as before.
  What it carries, at least some of what still keeps its own text, and the stated limit for a
  hostile exception class are in [DICOM.md](../docs/DICOM.md).
  (`BACKLOG #6637`)
