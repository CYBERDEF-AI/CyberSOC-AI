# Graph RAG tuning log (development results only)

Every change to the graph retriever, its reason and its observed effect. All results come from the
development benchmark and are never independent test performance.

| Version | Change | Reason | Observed effect |
| --- | --- | --- | --- |
| 0.1.0 | Seeds, bounded 3-hop paths, claim weights, fan-out penalty | First working retriever | check_response OK; governance hubs (approver USR-0001, ORG-0001) ranked high |
| 0.2.0 | Full-text seeds count once (best path); approver_id, review_policy_id and roles weighted 0.3 | Weak seeds were summed into hub nodes | Hubs dropped; PERM-0705 13 to 7, Monitoring source 5 to 2 |
| 0.2.0 sweep 1 | Variants: max_hops 2, hop_decay 0.7, max_seeds 12, fulltext_limit 20, max_degree 100 | Find the main ranking parameters | None adopted: all within 1-3 of 138 references of base (all r@20 0.666, MRR 0.826); h2 lowers investigation recall; seeds12 and decay07 add 40-55% latency |
| 0.2.0 sweep 2 | Optional max_per_kind cap (3, 4, 6), and cap 4 with fulltext_limit 20 | Test whether one record kind crowds the top 20 | Rejected: caps 3 and 4 lower investigation r@20 (0.495 to 0.456 and 0.450); cap 6 equals base (0.498) with 11% less context. Default stays off |
| 0.3.0 | Investigations: seeds from similar past alerts (5) and procedures (3) by kind-filtered full text, weight case_seed 1.0 | Investigation recall was 0.495 at 20 | Adopted case_seed 1.0: all r@20 0.666 to 0.688, investigation r@20 0.495 to 0.534, MRR unchanged (0.826); 2.0 raised recall to 0.691 but lowered investigation MRR to 0.861; 1.5, 12 seeds and 10 similar alerts gave no gain |
| 0.3.0, niveau 3 (all) | Graphe chargé avec AIT ; benchmark sans référence AIT : AIT non évalué. Chiffres identiques au niveau 2 (rappel@20 0.688, MRR 0.826). |
