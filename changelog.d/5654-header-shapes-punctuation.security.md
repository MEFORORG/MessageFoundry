- **The anonymization leak check reads a dashed SSN or a phone in the MSH header, or written with
  some dashes other than `-`, and the site-code scrub splits an escaped part at punctuation.** Before,
  a dashed SSN or a punctuated phone in a header field no rule rewrites, such as `MSH-4`, passed
  `anonymize_checked`, as did one written with a fullwidth hyphen, an en dash, another Unicode
  dash or the minus sign, and a site code that a comma or a full stop followed in a part holding
  an escape character was neither scrubbed nor refused. Now each header field from MSH-3 on that
  no rule rewrites, and MSH-2 past its encoding characters, is read for those shapes one field at
  a time, as the IPv6 check reads it; each shape reading that is not ASCII, the cut-shape check's
  included, is also read folded to Unicode compatibility form with each Unicode dash of category
  Pd and the look-alikes `_HYPHEN_LOOKALIKES` in `leak.py` names written `-`; and the site-code check
  splits such a part at every character that is neither a letter nor a digit, then replaces the
  whole part. A header whose control id or application name has an SSN or phone shape is now
  refused, and the refusal for a hit in MSH-2 no longer also advises extending the rule map,
  which no rule there can follow. (vault `BACKLOG #5654`)
