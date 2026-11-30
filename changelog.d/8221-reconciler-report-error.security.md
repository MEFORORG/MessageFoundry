- **The directory session reconciler sends any notice due when the report of its revoke fails.**
  When the revoke with its audit row was refused, the retry without the row returned, and the
  report of the refused attempt then failed, that failure was raised before the account's notice,
  so a disabled account would not be told. The failure is now held: any notice that is due is
  sent, with the count of sessions the revoke ended, and the failure is then raised. An error held
  before it, such as a defect in the revoke's own audit row, is still the one raised, with the
  report's failure named on it. The reconciler's own line for the failure is logged at ERROR with
  only its class and the account, and its traceback at DEBUG. On main, this traceback was at
  ERROR when the role write had already held an error. It's now DEBUG only. The error that is
  raised is still logged by the reconciler's loop with its traceback at ERROR, as before, so where
  the report's failure is that error, its text still reaches ERROR. (vault BACKLOG #8221)
