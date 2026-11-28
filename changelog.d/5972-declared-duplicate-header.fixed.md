- **A header that repeats one of its own encoding characters is no longer written.** Under
  `MSH|^^\&`, which names `^` twice, `Message.set("PID-5.2", "Y")` wrote `^Y`. That read back as
  a second repetition, so the write was lost with no error. Every `Message` write now refuses such
  a header with `ValueError`, as it refuses a short MSH-2 whose filled-in default is already
  another delimiter, and the message still reads as sent. Every check that shares that verdict
  now refuses such a header as well. That includes at least the batch head and members, the
  OBX-5 document read, detach and re-attach, retention's document strip, which skips such a body
  and logs it, and `split_by_obr`. (`BACKLOG #5972`)
