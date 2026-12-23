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
| 0.3.0, 52 requests, line search | Investigations: one full-text search per alert line, merged by rank, in place of the general search | Test whether the long alert text hides useful matches | Rejected: investigation r@20 0.417 to 0.402, MRR 0.567 to 0.564, still 62 of 129 references found; questions unchanged |
| 0.3.0, 52 requests, own score | Factor 0.5 and 0.25 on the own score of text matches | Test whether text matches push out graph results | Rejected: 0.5 gives investigation r@20 0.417 to 0.422 with the same 62 references, question r@20 0.728 to 0.773 but r@5 0.473 to 0.438; 0.25 lowers investigation r@20 to 0.391. Diagnosis with the defaults: investigation recall is 0.417 at 20, 0.702 at 50 and 0.839 at 100, so the order is the main limit |
| 0.4.0 | Questions: the 100 best results are reordered by graph rank and by the rank of a text search over them (reciprocal rank fusion, constant 60) | At 0.3.0 recall was 0.585 at 20 but 0.876 at 100: the records are reached but ranked too low | Adopted for questions: r@20 0.728 to 0.806, r@5 0.473 to 0.494, MRR up, better on the original and on the added cases. Rejected for investigations: r@20 0.417 to 0.451 but still 62 of 129 references, and MRR falls from 0.573 to 0.414. A pool of 50 gives less: question r@20 0.782 |
