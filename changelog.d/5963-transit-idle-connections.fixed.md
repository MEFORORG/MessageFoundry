- **Under `vault_transit`, a store close now also closes the Vault connections idle in other
  threads' pools.** Before, a worker thread's pooled connections stayed open after the close until
  that thread's next Transit request or its exit. The close still never closes another thread's
  client or session: it closes only the connections idle in that client's pools at that moment, and
  a connection a request in flight has checked out stays open until its own thread releases the
  client, as before. A client whose pools cannot be read that way is left as it was.
