- **An empty TLS key passphrase counts as none.** At the TLS key loaders (the API listener, MLLP,
  the HTTP listener, DICOM, FTPS and SOAP), a `tls_key_password` or `MEFOR_API_TLS_KEY_PASSWORD`
  set to the empty string is now treated as no passphrase. An encrypted key with it gets the
  key-wrap refusal, which names the empty setting, rather than a raw OpenSSL error. A key wrapped
  under an empty passphrase, which loaded before, is now refused: set the real passphrase, re-wrap
  the key under a non-empty one, or supply it unencrypted. The Kubernetes example Secret now reads
  the store key and passwords from files the operator writes, with `--from-file`, rather than
  putting them on a `kubectl` command line. (`BACKLOG #6182`)
