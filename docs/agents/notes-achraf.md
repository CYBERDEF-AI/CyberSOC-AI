# Agents research notes: Achraf

Owner: Achraf. Plan: [README](README.md).

## My scope
- `investigation.py`: opens the retrievers once, calls the 3 helpers, returns the findings.
- `helpers/rag.py`: what the documents say about the alert (vector retriever).
- `helpers/kg.py`: what is connected to the host and users of the alert (graph retriever).
- `helpers/threat_intel.py`: is the technique known, and which malware uses it.
- `helpers/common.py` (new, small): alert text, time check, shared types.
- My tests in `tests/agents/`, with fakes only.

## Questions I research
- Does the helper plan (README section 5) work with the real code?
- Does `effective_at` hide later alerts and conclusions?
- Can a helper return the answer of the same alert?
- Are outcome words blocked in searches?
- Do both retrievers read the alert text the same way?
- Speed and memory of both retrievers on 8 GB. What if Neo4j is down?
- Where do KEV and malware come from? Do the summaries fit in 4096 tokens?

## Findings
VERIFIED = read in the code, or run on the real corpus. ASSUMED = not proven yet. "Simulation" = the
real ranking code with a replacement for Neo4j or for the BGE vectors.

Time and leaks
- VERIFIED: graph-0.7.0 is in `main`, by pull request 14 from `feature/w2-graph-level3` (`src/cybersoc/retrieval/graph/retriever.py:44`).
- VERIFIED: `effective_at` only filters records that have a validity period (`src/cybersoc/data/validators/normalized.py:622`). No alert, observation, evidence, investigation, conclusion or review has one.
- VERIFIED: with `effective_at` = `assessment_at`, all 146 past conclusions stay searchable. They were written on 2026-12-15, after all 24 evaluation alerts.
- VERIFIED: the 12 AVX alerts are past alerts of the corpus. Their own conclusions are searchable. The 12 AVE alerts are not in the corpus.
- ASSUMED (simulation): the vector search returned the case's own investigation or conclusion for 5 of the 12 AVX alerts.
- VERIFIED: `event_window` does not help. It dates a conclusion by its alert (`src/cybersoc/data/validators/internal_release.py:129`).
- VERIFIED: `excluded_revisions` hides the whole case, but also its scenario family (`src/cybersoc/data/validators/normalized.py:512`). One tested alert hid 20 of 146 conclusions, and 126 stayed.
- VERIFIED: `available_at` cannot be the rule for every record. Inventory, policies and public records all carry a snapshot date of 2026-12-14 or 15.

Alert text
- VERIFIED: no retriever applies `PRIVATE_MARKERS`. The benchmark applies it to its own requests (`src/cybersoc/benchmark/cases.py:64`).
- VERIFIED: outcome words are also in 8 policy and playbook records, so blocking them in results would remove useful guidance.
- VERIFIED: a line break in the alert is read differently. Vector keeps the last value of a field or raises `ValueError` (`src/cybersoc/vector_rag/search/fusion.py:106`). Graph keeps the first (`src/cybersoc/retrieval/graph/investigation.py:39`).

Retrievers
- VERIFIED: both retrievers accept the same loaded corpus (`src/cybersoc/vector_rag/search/retriever.py:143`, `src/cybersoc/retrieval/graph/retriever.py:52`).
- VERIFIED: the vector cache has no limit (`src/cybersoc/vector_rag/search/links.py:135`). `eligibility_cache=False` turns it off.
- VERIFIED: vector returns at most 20 results (`src/cybersoc/vector_rag/search/fusion.py:60`) and no paths. Graph returns the relations.
- ASSUMED (simulation): with `domains=internal`, AIT alerts take 26 of 120 "similar alert" places and are then dropped. `case_same_domain=True` avoids it.
- VERIFIED: no graph edge joins ATT&CK to KEV. A KEV entry links only to CWE. None of the 24 alerts names a CVE.
- ASSUMED (simulation): a technique search finds 0 to 7 malware names with k = 20, and all of them for rare techniques with k = 100.
- VERIFIED: T1562 is not retrievable in our ATT&CK release, so a common ID can be unknown here.
- VERIFIED: without Neo4j, `connect()` still succeeds (`src/cybersoc/retrieval/graph/load.py:67`). In a test workspace, the first query failed after 62 s of retries, and `verify_connectivity()` failed at once.

Speed, memory, context
- ASSUMED on my PC: vector 2.2 GB with the corpus, 3.4 s per request (Ahmed's laptop, `docs/vector_rag/results.md:22`). Measure: `/usr/bin/time -v python scripts/vector_rag/search.py "account lockout" --vectors file`
- ASSUMED on my PC: both together about 2.5 GB, plus Neo4j, which has no memory limit. Measure: `/usr/bin/time -v python scripts/graph_query.py all --query "db-01"` and `docker stats --no-stream`
- ASSUMED (simulation): 20 full vector results are 3,000 to 98,000 characters. They do not fit in 4096 tokens, so my helpers must cut.

## Proposals for the shared contracts
Helper plan, README section 5 (Soulaimane to agree)
- RAG row: confirmed.
- KG row: confirmed. I also set `case_same_domain=True` in my own code.
- Threat intel row: change. Retriever = graph only, k = 100, query = technique ID only. The name comes from the record found. Filters: confirmed.

Section 5 text (all three)
- Lines 139-140: `effective_at` selects the right policy and inventory version. It does not hide later cases. My helpers remove them in Python after the search:
  - alert, observation, evidence, investigation, conclusion, review: keep only if `available_at <= assessment_at`;
  - work order: keep only if it ended before `assessment_at`;
  - other records: `effective_at` is enough.
- Lines 123-124: graph-0.7.0 is merged.

Section 6 (all three)
- `findings`: add `status` (found, nothing_found, not_applicable) and `flags` (injection warnings). Reason: "no technique" is a normal result, not an error.
- `triage.technique`: check the format `T1234` or `T1234.001`. Reason: a wrong ID gives false neighbours.
- Threat intel output: KEV only if the alert names a CVE.

Section 7 (Soulaimane)
- `investigation.run(state, tools) -> findings`. Reason: the retrievers are opened once and passed in.
- `llm.complete(messages, schema)`: confirmed. It must raise an error on an invalid answer.
- `audit.log_step`: confirmed.

Summaries (Soulaimane): Python writes the KG and threat intel summaries. The model summarises only RAG. Reason: two fewer model calls per alert, and no invented relation.

## Open questions
- Soulaimane: when is `state.py` in main? May I add my RAG prompt to `prompts/`? Do you agree with `run(state, tools)`?
- Soulaimane: if a helper raises an error, does the graph stop the case and log it?
- Anas: which fields of a finding will the screen show?
- Ahmed: can I have the vector files (about 200 MB)? May agents import `investigation_query` from `benchmark/cases.py`?
- Ahmed: do you agree that AVX needs the time check before any result is reported?
- Team: may the agent see work orders that ended before the alert, although the corpus dates them 2026-12-15?
- Team: where does the model run? The corpus, Neo4j and the model may not fit together in 8 GB.

---

## Appendix: architecture of my part
For later reading, not needed for the 5-minute review. It shows my proposal: the names and the
summary rule can change after the team agrees.

### Diagram 1: the full flow
```mermaid
flowchart TD
    subgraph START["At program start, only once"]
        OT["open_tools"] --> C["Shared corpus"]
        C --> V["Vector retriever"]
        C --> G["Graph retriever + Neo4j"]
        C --> R["records: types and dates"]
        V --> T["tools"]
        G --> T
        R --> T
        LLM["complete: the model"] --> T
    end

    subgraph CASE["For each alert"]
        TR["Triage (Soulaimane)"] --> S["state: alert + technique"]
        S --> RUN["investigation.run"]
        RUN --> A["1. RAG helper"]
        RUN --> B["2. KG helper"]
        RUN --> D["3. Threat intel helper"]
        A --> F["3 findings"]
        B --> F
        D --> F
        F --> RE["Response (Soulaimane)"]
    end

    T --> RUN
```

How to read it:
- Top part: loading is slow, so the corpus and both retrievers are opened once and kept in `tools`.
- Bottom part: for each alert, `run` receives the state and the tools, and calls the 3 helpers in order.
- The result is always 3 findings in the same order. Response reads them and gives the verdict. I never do.

### Diagram 2: the steps of each helper
```mermaid
flowchart TD
    subgraph RAG["rag.py: uses the model"]
        A1["case_query: 7-line text"] --> A2["Vector search, k = 20"]
        A2 --> A3["visible: remove later records"]
        A3 --> A4["About 5 numbered passages"]
        A4 --> A5["The model writes the summary"]
        A5 --> A6["Python: numbers to refs"]
        A6 --> A7["Finding: rag"]
    end

    subgraph KG["kg.py: no model"]
        B1["case_query: same text"] --> B2["Graph search, k = 20, internal"]
        B2 --> B3["visible: remove later records and their paths"]
        B3 --> B4["Python: one sentence per relation"]
        B4 --> B5["Finding: kg"]
    end

    subgraph TI["threat_intel.py: no model"]
        C1{"Valid ID format?"}
        C1 -- "No" --> C2["not_applicable"]
        C1 -- "Yes" --> C3["Graph search, k = 100, external, public"]
        C3 --> C4{"Same ID in the title?"}
        C4 -- "No" --> C5["nothing_found"]
        C4 -- "Yes" --> C6["Python: malware linked by uses"]
        C6 --> C7["found"]
    end
```

How to read it:
- RAG answers "what do the documents say?". The model sees numbered passages, never the refs. Python turns the numbers back into refs, so a source cannot be invented.
- KG answers "what is connected?": user, access, IP, network, policy. Python writes the sentences, because a relation is an exact fact.
- Threat intel answers "is the technique known?". A missing or unknown ID is a normal result, and the case continues. "Known" does not prove that an attack happened.
- A retriever error or an invalid model answer stops the case.

### Diagram 3: the date check `visible`
```mermaid
flowchart TD
    D["Record found"] --> Q1{"Which type?"}
    Q1 -- "Alert, observation, evidence, investigation, conclusion, review" --> Q2{"available_at not after assessment_at?"}
    Q1 -- "Work order" --> Q3{"Ended before assessment_at?"}
    Q1 -- "Inventory, policy, public" --> K["Keep"]
    Q2 -- "Yes" --> K
    Q2 -- "No" --> X["Remove"]
    Q3 -- "Yes" --> K
    Q3 -- "No" --> X
```

How to read it:
- The check runs after each search, because `effective_at` does not hide later cases.
- Example: the alert is from April 2026 and a conclusion was written on 2026-12-15. It is removed, because an analyst could not know it in April and it can hold the answer.
- Inventory, policy and public records are always kept. `effective_at` already picked the right version, and their `available_at` is only a snapshot date.
- The work order rule still needs the team's agreement.
