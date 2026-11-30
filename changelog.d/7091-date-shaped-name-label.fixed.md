- **A file-name label no longer reads as a date.** About one `safe_name` label in 14,000 opened
  with twelve digits starting `19` or `20`, and the redactor's date pass turned it into
  `[name:[redacted].hl7]`. Such a name now takes its twelve characters from the digest's second
  character, so its label survives the redactor and stays the same on every call. (`BACKLOG #7091`)
