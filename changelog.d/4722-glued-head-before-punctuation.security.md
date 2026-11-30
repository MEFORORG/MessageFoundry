- **A quoted or XML PHI value cut by an HL7 field run is masked when its last word ends in a
  boundary-free head.** A value such as `{"given":"A^B^C Zqjohn"}` printed whole where its last word
  ended in a head of `MSH`, `BHS`, `FHS`, `nonnumeric` or `mfb` (`n`, `b`, `ms` and the rest), since
  a caller's glued text was taken to be able to complete it; the closing quote or tag that follows
  can complete no such head. It is now masked in place. A last word ending in a whole such word
  keeps that word as written (`ZqMSH"` becomes `XxMSH"`), since a JSON log can still read it as a
  delimiter declaration. ([PHI.md](../docs/PHI.md), `BACKLOG #4722`)
