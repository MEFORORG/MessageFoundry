- **`restore` no longer reports a completed restore as failed when only its staging cleanup
  failed.** Where the restore placed the store and bundle and then could not remove its staging
  directory, it printed `restore failed (cleanup)` and none of a whole restore's summary. It now
  prints that summary, with the newest audit time, the session count and the list of changes to
  re-apply by hand, then reports the leftover on stderr under `restore completed, cleanup failed
  (cleanup)`, naming what is left where. It still exits 1, because the leftover needs the
  operator. Under `--json` the error object carries `"code": "cleanup"` and the summary under
  `"restored"`. An `OSError` the restore does not translate, such as an unreadable destination met
  before staging starts, now ends as one `restore failed (os)` line and exit 1 rather than a
  traceback. (`BACKLOG #5097`)
