- **A `connection_error` alert shows an exception class name only when it is 1 to 64 ASCII
  letters.** Any other value, including an identifier with a digit or an underscore such as a
  dynamically built `Err_MRN12345`, shows as the fixed token `unnamed error`, in the log line and
  in every `[alerts]` transport. A real class name with a digit, such as `S3Error`, shows as the
  token too. (`BACKLOG #8194`)
