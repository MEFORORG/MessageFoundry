- **With a finite `--timeout`, `samples/send_mllp.py` cannot be held by a peer that stops reading.
  It reports its failures in one line.** A finite `--timeout` still bounds the connect.
  The one overall deadline after it, which
  already bounded the reply, now also covers the send draining and the close, which had none, so
  a peer that stopped reading would have held the helper indefinitely. The whole transfer now
  counts against that deadline, so a large file on a slow link may need a larger `--timeout`. At
  least an unreadable file, a refused connection, a passed deadline, a peer that closes before its
  reply and a host name that cannot be encoded each end as one line on stderr naming the failure,
  never the reply's content, and exit status 1, where they ended as a Python traceback. A
  `--port` outside 1 to 65535 is a usage error. A close that fails after a framed reply arrived
  adds one line on stderr and still exits 0. A file refused by the frame rule still exits 3.
  (`BACKLOG #7169`)
