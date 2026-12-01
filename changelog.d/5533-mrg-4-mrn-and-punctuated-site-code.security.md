- **The site-code check finds a site code that punctuation sets apart, in a part holding an
  escape character** (BACKLOG #5654). Such a part's decoded reading was split at whitespace and
  delimiters only, so `Call 971234, today\.br\` passed both the scrub and `anonymize_checked`
  while the same code followed by a space was found. The reading is now split at least at
  whitespace and punctuation, so the scrub replaces the whole part with digits, as it already did
  for the spaced form. A number set apart by a hyphen, colon or full stop in such a part, such as
  an order number `ORD-971234` or the integer part of `971234.50`, now counts too. A part with no
  escape character is still never split at whitespace or punctuation.
