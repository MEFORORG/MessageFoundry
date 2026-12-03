- **A trust anchor on a mount of its own under an overlay `/` can pass the Linux path check
  again.** Since that check stopped trusting an overlay mount, every anchor in a container whose
  `/` is overlay answered *could not settle*, a bind-mounted or volume one included, so an
  enforcing PHI start in any such container would have refused on first deployment. An overlay's
  finding is now dropped when the walk read nothing on that overlay but the folders on the way
  down to a mount point of a type the check trusts: the kernel refuses to rename or remove a mount
  point in the namespace that holds it, and those folders are still judged by owner and mode bits.
  An anchor on the overlay itself, or reached through a link or a `..` on it, still answers
  *could not settle*, and a network file system above the mount still keeps its finding. Trust
  files baked into an image are on the overlay, so mount them instead; read the overlay note in
  [docker/README.md](../docker/README.md#residuals--gotchas). (follow-up to vault `BACKLOG #8390`
  item 31)
