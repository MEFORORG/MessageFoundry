- **An administrator's account create writes the account, its roles and its `user.created` audit
  row in one store transaction, on SQLite, Postgres and SQL Server.** Before, the account row
  committed first and the roles second, so a failure or a crash between the two writes left an
  account with no role and no audit row, holding its username. A custom role deleted after the
  route's role check now refuses the whole create, with the same 400, and writes nothing, so the
  create no longer has to remove an account it had already committed. (`BACKLOG #5968`)
