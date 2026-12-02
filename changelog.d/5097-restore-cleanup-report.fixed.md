- **`restore` no longer reports a completed restore as failed when only its staging cleanup
  failed.** Where the restore placed the store or bundle and then could not remove its staging
  directory, and left a file in it that it could neither remove nor empty, it printed `restore failed (cleanup)` and none of a whole restore's summary. It now
  prints that summary, led by `RESTORED, CLEANUP FAILED` where a whole restore says `OK`, with the changes to re-apply by hand and, on the store route, the newest
  audit time and the session count, then reports the leftover on stderr under `restore cleanup
  failed (cleanup)`, naming what is left where. It still exits 1, because the leftover needs the
  operator, or 120 where stdout's reader has gone and the interpreter's exit flush fails. Under `--json` the error object carries `"code": "cleanup"` and the summary under
  `"restored"`. An `OSError` the restore does not translate, such as a `--config-to` directory it
  may not list, now ends as one `restore failed (os)` line and exit 1, rather than the generic
  uncaught-exception line. (`BACKLOG #5097`)
