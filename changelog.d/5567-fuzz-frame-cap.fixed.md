- **The fuzz campaign no longer owes an acknowledgement for a frame over the engine's cap.** A
  case or replay holding a frame over the default 16 MiB frame cap was counted as owed one ACK
  per frame, so an engine that answered the frames before it and closed, as its listener does,
  failed the reply invariant. Frames are now counted only up to the first over-cap one. Where
  bytes follow that frame, the engine's close can reset the connection and lose ACKs it already
  wrote, so a reset once the send has gone past the start of an over-cap frame now passes with at
  most one ACK per frame before it. A reset before that, one on connect included, still fails. An
  inbound set to another `max_frame_bytes` is not predicted. (`BACKLOG #5567`)
