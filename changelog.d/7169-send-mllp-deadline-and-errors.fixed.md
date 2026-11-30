- **`samples/send_mllp.py` cannot be held by a peer that stops reading, and reports its failures
  in one line.** `--timeout` still bounds the connect. The one overall deadline after it, which
  already bounded the reply, now also covers the send draining and the close, which had none, so
  a peer that stopped reading would have held the helper indefinitely. The whole transfer now
  counts against that deadline, so a large file on a slow link may need a larger `--timeout`. At
  least an unreadable file, a refused connection, a passed deadline and a peer that closes before
  its reply each end as one line on stderr naming the failure, never the reply's content, and exit
  status 1, where they ended as a Python traceback. A file refused by the frame rule still exits
  3. (`BACKLOG #7169`)
