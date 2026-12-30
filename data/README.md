# data/

Reduced snapshots of the **Offsec Harness Index** (D. Miessler, <https://offsecharnesses.ai/>,
the dataset cited as reference [5] of the IoAA paper), pulled 2026-12-30 from the index's own
published `harnesses.csv` / `sources.csv` (index status: evidence reviewed 2026-12-10).

* Kept: name, evidence tier, repo, kind, GitHub facts, phase tags, source ids.
* Dropped: the free-text incident narratives and actor lists. Go to the index and to the
  primary reports for those, and **cite the primary reports for any attack you repeat**, as the
  index asks.
* The index states the data "is free to use" and names no formal license. Treat these files as
  a convenience snapshot, not as redistributed authoritative data.
* Refresh with `python3 -m ioaax harness sync` (opt-in network call).
