- **The DICOM C-STORE client (SCU) screens a library exception none of its arms classifies.** On a
  send and on Test Connection, an `Exception` from pydicom or pynetdicom that is not a delivery error
  now leaves as a `DicomLibraryError` (a `DicomLibraryTimeout` for a library `TimeoutError`) holding
  only the screened text, which names the library class, and raised with no chain. It is still
  handled as an internal error, so the lane's internal-error policy decides as before, but the row's
  `last_error`, the delivery worker's fault log and Test Connection's result detail would no longer
  carry the library's own text, which can hold a refused UID. The worker's log line and alert now
  name `DicomLibraryError` rather than the library class. The screen covers only the calling thread,
  and the stated limit for a library exception class with hostile code still applies; both are in
  [DICOM.md](../docs/DICOM.md). (`BACKLOG #6637`)
