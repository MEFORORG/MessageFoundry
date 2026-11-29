- **A comment inside a SOAP fault code no longer decides the fault's class.** The SOAP
  destination read the Sender or Receiver class from the code element's raw text, so a class word
  inside a terminated comment or processing instruction there could decide it:
  `soap:Server<!-- was Client -->` dead-lettered as a Sender fault. That text is now left out
  first, so that reply retries as a Receiver fault, and `soap:Busy<!-- Server -->`, which retried,
  now dead-letters as an unrecognized fault. CDATA text still counts. Which element is read as the
  code is unchanged. [`docs/CONNECTIONS.md`](../docs/CONNECTIONS.md), the SOAP *Fault & delivery
  semantics* paragraph, says how the class is read.
