# Graph RAG tuning log (development results only)

Every change to the graph retriever, its reason and its observed effect. All results come from the
development benchmark and are never independent test performance.

| Version | Change | Reason | Observed effect |
| --- | --- | --- | --- |
| 0.1.0 | Seeds, bounded 3-hop paths, claim weights, fan-out penalty | First working retriever | check_response OK; governance hubs (approver USR-0001, ORG-0001) ranked high |
| 0.2.0 | Full-text seeds count once (best path); approver_id, review_policy_id and roles weighted 0.3 | Weak seeds were summed into hub nodes | Hubs dropped; PERM-0705 13 to 7, Monitoring source 5 to 2 |
