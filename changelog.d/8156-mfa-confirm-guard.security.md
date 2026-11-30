- **A TOTP confirm that raises once it holds its rotated token, and before it returns, now asks the
  store to end the rotated session.**
  Before, a raise or a cancellation from `enable_totp`, or from the `auth.mfa_enrolled` audit write,
  left the rotated session live and stamped MFA-verified, with its token handed back to no one. The
  confirm now asks to end it before the exception propagates, and asks again when that does not
  land, unless a cancellation lands during the first ask. Except on a cancellation it records
  `auth.session_rotation_failed` with reason `raised`. TOTP is left as the raise found it, and a
  refused confirm keeps its own revoke. A raise or a cancellation after the rotation but before the
  confirm holds the token, and a cancellation or a code defect after the confirm returns, can still
  leave the session live. See
  [SECURITY.md](../docs/SECURITY.md#multi-factor-authentication-totp-wp-14). (`BACKLOG #8156`)
- **`POST /me/mfa/confirm` and the console's confirm no longer answer a bare `ValueError` as a 400.**
  A bare `ValueError`, such as aiosqlite's closed connection, is a fault rather than a refusal of the
  confirm, so it now goes to the generic `500` and its driver text no longer reaches the client. The
  confirm's own refusals still answer `400` with their message. (`BACKLOG #8156`)
