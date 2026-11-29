- **The default anonymization rules map 48 more person fields of EVN, PD1, IN1, IN2, NK1 and
  GT1.** Before, plain `anonymize` passed them through as captured: among them the Medicare card,
  Medicaid case and military id numbers, the insured's phones and contact names, the mother's
  maiden name in `IN2-40`, the duplicate patient id in `PD1-10`, the job codes `NK1-11` and
  `GT1-50`, and their dates. Each now takes a kind, in both the toolkit and the tee copies.
  [ADR 0030](../docs/adr/0030-anonymization-test-harness-tee.md) lists them, and
  `messagefoundry_toolkit/anon/rules.py` names the fields of those segments still left unmapped
  on purpose. An overlay that names one of these fields with another kind, other than `drop`,
  `freetext` or `keep`, is now a retarget that `load_rules` refuses unless it is acknowledged.
  (vault `BACKLOG #5533`)
