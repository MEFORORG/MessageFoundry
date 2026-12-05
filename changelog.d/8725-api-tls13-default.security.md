- **The engine API's TLS floor defaults to TLS 1.3.** `[api].tls_min_version` now defaults to
  `"1.3"`, following NSA advisory PP-26-4956 (December 2026, version 1.0), which asks that TLS 1.2
  be kept only where TLS 1.3 is not possible. A client that offers only TLS 1.2 is refused at the
  handshake. `"1.2"` stays available for a client that cannot speak 1.3, or a site bound to NIST
  SP 800-52r2, and `serve` and `GET /security/posture` name it as a loosening where the engine
  serves TLS on its API bind. At least `curl.exe`, `Invoke-WebRequest` and a re-encrypting proxy
  that use the Windows TLS stack on Windows Server 2019 or Windows 10 cannot speak TLS 1.3;
  [SERVICE.md](../docs/SERVICE.md#verify-its-running) gives a health probe that works there, and
  the service installer now prints that probe. [SECURITY.md](../docs/SECURITY.md#the-proxy-to-engine-tls-floor)
  says what such a proxy needs. `[api].tls_ciphers` narrows only TLS 1.2 suites on Python 3.14, so
  at the new default it changes no handshake. Partner hops (MLLP, DICOM, remote file, database and the other connection
  TLS) keep their TLS 1.2 floor, and `[api].proxy_tls_min_version` is unchanged. At the 1.3
  floor, a failed API handshake whose cause is `UNSUPPORTED_PROTOCOL` now logs a WARNING that
  names the `"1.2"` setting as a loosening for a known client only.
  (`BACKLOG #8725`)
