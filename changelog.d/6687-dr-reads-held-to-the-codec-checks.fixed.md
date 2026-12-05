- The plaintext limb of a DR restore-verify holds the same staging cap as the decrypt beside it,
  and an archive over it is a `FAIL`. (`BACKLOG #6687`)
- The copy fallback that places a restored store refuses a copy that ends short of the staged
  store's size, and removes the partial file. (`BACKLOG #6687`)
- The backup's digest of its store snapshot refuses a read that returns `None`, and the archive
  magic sniff and the manifest read fill a short read rather than taking it for the whole. A refused read of the
  manifest is a refusal of the archive. (`BACKLOG #6687`)
- The DR copies' per-read check refuses a read size that is not a positive integer, `read(0)`
  included, before it reads, and no longer reports an error the source's own `read` raises as one
  of its refusals. (`BACKLOG #6687`)
