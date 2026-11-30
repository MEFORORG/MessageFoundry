- **The default anonymization rules map 37 more person fields of PID, NK1, GT1, EVN, PD1, IN1 and
  IN2.** Before, plain `anonymize` passed them through as captured: among them the Medicare card,
  Medicaid case and military id numbers, the insured's phones and contact names, the mother's
  maiden name in `IN2-40`, the duplicate patient id in `PD1-10`, the job codes `NK1-11` and
  `GT1-50`, and the v2.7 telecoms `PID-40` and `NK1-40/41`. Each now takes a kind that writes the
  whole value afresh, in both the toolkit and the tee copies: the ids take `freetext`, so no
  component the sender wrote is kept, and no date is mapped.
  [ADR 0030](../docs/adr/0030-anonymization-test-harness-tee.md) lists them, and
  `messagefoundry_toolkit/anon/rules.py` names at least some fields of those segments still
  unmapped; the coverage report names every one a message carries. An
  overlay that names one of these fields with another kind, other than `drop`, `freetext` or
  `keep`, is now a retarget that `load_rules` refuses unless it is acknowledged.
  (vault `BACKLOG #5533`)
