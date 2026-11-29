- **An HTTP request timeout above 2147483 seconds, and a negative or non-finite token expiry skew,
  are refused when the connection is built.** The REST, SOAP, FHIR and DICOMweb destinations,
  `FhirLookup()` and the SMART and OAuth2 token hops refuse a `timeout_seconds`,
  `smart_timeout_seconds` or `oauth2_timeout_seconds` above 2147483 seconds (about 24.8 days):
  Windows holds a socket timeout as a C `int` of milliseconds, so a larger one built a connection
  whose every request raised `OverflowError`. Set a shorter timeout. The SMART and OAuth2 token
  hops refuse a negative `smart_expiry_skew_seconds` or `oauth2_expiry_skew_seconds`, which was
  clamped to zero in silence; set `0` or more. A provider built directly in Python also refuses a
  NaN or infinite `expiry_skew_seconds`, which the settings keys already refused. Each refusal
  names the key and withholds the value. (`BACKLOG #5959`)
