- **The fuzz campaign no longer owes an acknowledgement for a frame over the engine's cap.** A
  case or replay holding a frame over the default 16 MiB frame cap was counted as owed one ACK
  per frame, so an engine that answered the frames before it and closed, as its listener does,
  failed the reply invariant. Frames are now counted only up to the first over-cap one. Such a
  case is sent only up to the byte that trips the cap. The engine has then read all it was sent
  when it closes, and still owes each earlier frame its ACK. A reset still fails the case. An
  inbound set to another `max_frame_bytes` is not predicted, and is never sent an over-cap frame
  whole. (`BACKLOG #5567`)
