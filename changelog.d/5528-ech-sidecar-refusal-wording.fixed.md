- **An `[egress].allowed_ech_sidecar` refusal says what is wrong.** An entry refused at load
  now says which half is wrong, at least whether it names no port from 1 to 65535 or a host
  that is not this machine's loopback, where before every refusal read "is not a loopback
  'host:port'". Space around an entry's port is read
  as space around its host already was, so `127.0.0.1 : 8123` loads. A sidecar the gate refuses
  as not listed is named by its loopback host even when its path holds an encoded `@`, where
  before the host was withheld behind a credential note, and the gate no longer adds the
  sidecar URL to urllib's process-wide split cache. (`BACKLOG #5528`)
