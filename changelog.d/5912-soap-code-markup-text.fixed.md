- **A plain comment inside a SOAP fault code no longer decides the fault's class.** The SOAP
  destination read the Sender or Receiver class from the code element's raw text, so a class word
  inside a terminated comment or processing instruction there could decide it:
  `soap:Server<!-- was Client -->` dead-lettered as a Sender fault. That text is now left out
  first, so that reply retries as a Receiver fault, and `soap:Busy<!-- Server -->`, which retried,
  now dead-letters as an unrecognized fault. CDATA text still counts. This holds at least where
  the comment holds no `<`: the text of one holding a `</` or another `<` can still decide. Which element
  is read as the code is unchanged. The `_classify_soap` docstring in
  [`transports/soap.py`](../messagefoundry/transports/soap.py) states the rule.
