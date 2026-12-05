- **A File outbound's refused alternate credential stops the lane rather than retrying, and a
  file error keeps its Win32 code.** Before, a `CredentialLogonError`, or a share refusing the
  alternate credential with a Win32 logon code, was a retryable delivery error, so a backlog
  would have repeated the refused logon toward an account lockout. Now either is a credential
  fault: under the default `credential_fault_policy = "stop"` the lane stops and keeps its
  queue until the credential is fixed. At least codes 1326 (wrong user name or password) and
  1909 (account locked out) count; access denied (5) still retries. A send that meets a
  credential context a stop or reload closed now retries, where it escaped as an internal
  error. A Windows file error's text now reads `[WinError N]` where it read the C runtime's
  `[Errno N]` mapping, often 22, so the code names the cause. (`BACKLOG #8269`)
