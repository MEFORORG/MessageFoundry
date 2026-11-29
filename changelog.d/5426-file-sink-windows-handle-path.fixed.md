- **The harness File sink judges a file it read on Windows by where its open handle really is.**
  On Windows the sink lists each folder by path, so a folder swapped for a junction during a scan
  is still listed and its files read; before, such a file was recorded as inside the sink
  directory whenever the folder was swapped back before it was judged. Now each regular file read
  there is also judged by its open handle's final path, so it is recorded with `inside` false and
  the scenario checks that read the sink fail on it. The listing race itself stays open on
  Windows. (`BACKLOG #5426`)
