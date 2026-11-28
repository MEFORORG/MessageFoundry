- **The generated TLS key's remedy names a server store's mint folder for what it is.** With a
  PostgreSQL or SQL Server store, a refusal of the engine's own generated TLS key over the directory
  that holds it called that directory "the store's directory", though such a store keeps no data
  there. The remedy now says it is the folder of `[store].path`, by default the directory the
  engine was started in, where the engine mints its own pair (vault BACKLOG #5656).
