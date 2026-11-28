- **A switched-off connection's directory `env()` no longer fails the project-root value-file
  check where no `.processed` archive sweep would read it.** Under an explicit project root with
  no value file, `serve`, an embedded managed app, its reloads, `validate`, `dryrun`, `graph`
  and `check` now leave
  out a `deployed = false` connection's directory settings when the effective
  `[retention].processed_archive_days` is 0, or a managed app is handed no retention settings,
  or no deployed inbound could archive (a File inbound counts unless its `after_read` is a
  literal other than `move`). Where a sweep could read them, or the window cannot be read, they
  still count. The offline commands read the window only from an explicit `--service-config`,
  with no default file and without this shell's `MEFOR_RETENTION_*` variables; otherwise they
  count. They still cannot see at least serve's own environment, so a service whose environment
  sets the window differently from that file is judged offline by the file. (`BACKLOG #5775`)
