---
name: callchain-evidence
description: Interpret static call graph edges and source evidence
---

Use each edge ID to connect a conclusion to a call site. Check the stable function identifiers before connecting edges. A null location is unknown. An unresolved target stays unresolved. An edge shows a statically possible call. Execution of a particular branch requires separate evidence. Keep conclusions local to this shard. The report reconstructs paths across shards.
