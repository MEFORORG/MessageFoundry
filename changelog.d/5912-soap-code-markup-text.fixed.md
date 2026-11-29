- **A plain comment inside a SOAP fault code no longer decides whether the fault is a Sender or
  a Receiver one.** The SOAP destination read that class from the code element's raw text, so a
  class word inside a terminated comment or processing instruction there could decide it:
  `soap:Server<!-- was Client -->` dead-lettered as a Sender fault. That text is now left out
  first, so that reply retries as a Receiver fault, and `soap:Busy<!-- Server -->`, which retried,
  now dead-letters as an unrecognized fault. CDATA text still counts. This holds at least where
  the comment holds no `<`, and only for that class: a WS-Security code word inside such a
  comment still dead-letters the reply as a WS-Security fault. The `_classify_soap` docstring in
  [`transports/soap.py`](../messagefoundry/transports/soap.py) states the rule and its limits.
