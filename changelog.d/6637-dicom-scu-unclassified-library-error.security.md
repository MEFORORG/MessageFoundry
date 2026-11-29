- **The DICOM C-STORE client (SCU) screens an exception none of its arms classifies.** From the
  step that builds its AE through the step that reads the peer's status, on a send and on Test
  Connection, an `Exception` that is not a delivery error or a `MemoryError` is re-raised as a
  `DicomLibraryError` holding only the screened text and the raised class's name. Those steps are
  mostly pydicom's and pynetdicom's, but an engine fault raised there is wrapped too, with its
  message withheld. It is still handled as an internal error, so the lane's internal-error policy
  decides as before, but the row's `last_error`, the delivery worker's fault log and Test
  Connection's result detail get the screened text rather than the library's own, which can hold a
  refused UID. The stated limit for a library exception class with hostile code, in
  [DICOM.md](../docs/DICOM.md), still applies. (`BACKLOG #6637`)
