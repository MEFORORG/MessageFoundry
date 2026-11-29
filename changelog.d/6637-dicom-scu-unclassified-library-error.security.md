- **The DICOM C-STORE client (SCU) screens an exception none of its arms classifies.** From the
  step that builds its AE through the step that reads the peer's status, on a send and on Test
  Connection, an `Exception` that is not a delivery error or a `MemoryError` is re-raised as a
  `DicomLibraryError` whose message is only the screened text, with the file, line and function it
  was raised at, and whose chain names only the raised class. It carries none of the raised
  exception's traceback, so no frame below the screen is attached to it; the frames of its callers,
  which still hold the object being sent, join its traceback as it propagates, as any exception's
  do. A `TimeoutError` is re-raised as `DicomLibraryTimeoutError`, still a `TimeoutError`, so Test
  Connection still reports it as timed out. A `MemoryError` keeps its type and message, with its
  chain and the frames below the screen cut. Those steps are mostly pydicom's and pynetdicom's, and
  an engine fault raised there is screened the same way. It is still handled as an internal error,
  so the lane's internal-error policy decides as before, though the worker's log line, and under
  STOP its alert, now name `DicomLibraryError`, or `DicomLibraryTimeoutError` for a timeout. At
  least the row's `last_error`, the delivery worker's fault log and, except for a timeout, Test
  Connection's result detail get the screened text rather than the library's own, which can hold a
  refused UID. The stated limit for a library exception class with hostile code, in
  [DICOM.md](../docs/DICOM.md), still applies. (`BACKLOG #6637`)
