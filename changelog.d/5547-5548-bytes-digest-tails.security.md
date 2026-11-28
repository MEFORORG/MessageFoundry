- **The log scrub masks more bytes literals and Digest headers.** A bytes literal after a
  credential label, such as `password=b'...'`, is now masked when it ends in base64 padding or
  holds a `\xNN` hex escape or an escaped backslash. A Digest `Authorization` header is now masked
  in a dict repr, with an unquoted first parameter, with an absolute `uri`, or with trailing `.`,
  `,`, `)` or `]`. Masking writes characters as `x`, so a masked line keeps its length. Shapes the
  scrub still prints include at least a bytes literal holding `:`, `%`, a bracket or a control
  character, a Digest header in JSON, and one followed by `;`; `messagefoundry/secretscrub.py`
  lists the residuals it knows of.
