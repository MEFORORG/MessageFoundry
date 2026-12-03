- **A trust anchor on a mount of its own under an overlay `/` can pass the Linux path check
  again.** Since that check stopped trusting an overlay mount, every anchor in a container whose
  `/` is overlay answered *could not settle*, a bind-mounted or volume one included, so an
  enforcing PHI start in any such container would have refused on first deployment. Where the
  walk reads nothing on the overlay but the folders that hold a trusted mount directly mounted on
  it, the overlay's finding is now dropped: the kernel refuses to rename or remove a mount point
  in the namespace that holds it, and those folders are still judged by owner and mode bits. The
  mount-boundary rule of `posix_path_verdict` in `messagefoundry/auth/anchor_path.py` states
  exactly when. An anchor on the overlay itself still answers *could not settle*. Trust files
  baked into an image are on the overlay, so mount them instead; read the overlay note in
  [docker/README.md](../docker/README.md#residuals--gotchas). (follow-up to vault `BACKLOG #8390`
  item 31)
