- **The anonymizer's default rules now key `MRG-4`, the prior patient id, as `mrn`, like `PID-2`**
  (BACKLOG #5533). It took `name`, so the same id written identically in `PID-2` and in `MRG-4`
  got two unrelated surrogates. It now gets the `PID-2` surrogate, and it keeps CX components 3
  to 6, 9 and 10 as captured, as every `mrn` field does, where `name` rewrote the whole
  repetition. An overlay that points `MRG-4` at `name` is now a retarget that
  `[hl7].retarget_acknowledged` must list, and one that sets it to `mrn` while listing it there
  is refused as a stray entry.
- **The site-code check finds a site code that punctuation sets apart, in a part holding an
  escape character** (BACKLOG #5654). Such a part's decoded reading was split at whitespace and
  delimiters only, so `Call 971234, today\.br\` passed both the scrub and `anonymize_checked`
  while the same code followed by a space was found. The reading is now split at least at
  whitespace and punctuation, so the scrub replaces the whole part with digits, as it already did
  for the spaced form. A number set apart by a hyphen, colon or full stop in such a part, such as
  an order number `ORD-971234` or the integer part of `971234.50`, now counts too. A part with no
  escape character is still never split at whitespace or punctuation.
