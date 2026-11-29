- **The DICOM C-STORE client (SCU) screens an exception none of its arms classifies.** On a send and
  on Test Connection, such an exception raised while the SCU associates, stores or echoes is
  re-raised as a `DicomLibraryError`, or `DicomLibraryTimeoutError` for a timeout, carrying the
  screened text rather than the library's own, which can hold a refused UID. It is still handled as
  an internal error, so the lane's internal-error policy decides as before, and a timeout on Test
  Connection still reads as timed out. What it carries, what still keeps its own text, and the
  stated limit for a hostile exception class are in [DICOM.md](../docs/DICOM.md). (`BACKLOG #6637`)
