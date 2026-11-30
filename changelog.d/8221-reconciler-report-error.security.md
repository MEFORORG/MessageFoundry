- **The directory session reconciler sends any notice due when the deferred report of a refused
  revoke attempt fails after its retry.** When the revoke with its audit row was refused, the
  retry without the row returned, and the deferred report of the refused attempt then failed,
  that failure was raised before the account's notice, so a disabled account would not be told.
  That failure is now held: any notice that is due is sent, with the count of sessions the revoke
  ended, and the failure is then raised. An earlier error the revoke held, such as a defect in its
  own audit row, is still the one raised, with the report's failure named on it; a held error of
  the role write is raised ahead of both. The reconciler's own line for the failure is logged at
  ERROR with only its class and the account, and its traceback at DEBUG. On main, this traceback
  was at ERROR when the role write had already held an error. It's now DEBUG only. The error that
  is raised is still logged by the reconciler's loop with its traceback at ERROR, as before, so
  where the report's failure is that error, its text still reaches ERROR. This change does not
  cover a failure of the committing attempt's own report, or a report that ends cancelled.
  (vault BACKLOG #8221)
