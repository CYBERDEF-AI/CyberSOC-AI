# Agents research notes: Achraf

Owner: Achraf. Plan: [README](README.md).

## My scope
- `investigation.py`: opens the retrievers once, calls the 3 helpers, returns the findings.
- `helpers/rag.py`: what the documents say about the alert (vector retriever).
- `helpers/kg.py`: what is connected to the host and users of the alert (graph retriever).
- `helpers/threat_intel.py`: is the technique known, which malware uses it, and is a CVE named in the alert in the KEV catalog.
- `helpers/common.py`: alert text, time check, sentences about the inventory.
- `prompts/rag-v1.txt`: the only prompt of my part.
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

Technique search (test asked by Soulaimane, real retrievers, 3 AVX alerts)
- VERIFIED: searching ATT&CK with the title and observation is not reliable. Graph found "Business Tempo" for logins before business hours, and vector found "Office Add-ins" for denied sign-ins. We keep the technique ID of Triage and check it.

Real model (Qwen3.5 4B, 3 alerts)
- VERIFIED: with the whole alert in the prompt, the model retold it and made a wrong claim about who did the action. My prompt now holds only the title, the category and the passages.
- VERIFIED: some AVX alerts found their own record in the corpus and cited it as a second proof. RAG now drops past cases from the time of the alert.

Speed, memory, context (measured on my PC, WSL with 7.6 GB, no GPU)
- VERIFIED: opening everything takes 132 to 153 s, once per program.
- VERIFIED: one alert takes 8 to 21 s without the model, and 40 to 83 s with it.
- VERIFIED: Python uses 2.3 GB and Neo4j 872 MiB. The model ran next to them.
- VERIFIED: the longest RAG prompt of the 3 alerts has 1,807 tokens. The limit is 3,584 (4,096 minus 512 for the answer).

## Proposals for the shared contracts
Agreed with Soulaimane and done
- `RetrievalInvestigator.run(case) -> InvestigationOutput`, with findings F1 rag, F2 kg, F3 threat_intel.
- `status` and `flags` in each finding. An unknown ID or no useful document is `nothing_found`.
- Python writes the KG and threat intel summaries. The model summarises only RAG. Reason: two fewer model calls per alert, and no invented relation.
- Any error of a helper stops the case.

Helper plan, README section 5 (Soulaimane to update)
- RAG row: confirmed. RAG then skips inventory records, because KG gives them.
- KG row: confirmed. I also set `case_same_domain=True` in my own code.
- Threat intel row: change. Retriever = graph only, k = 100, query = technique ID only. One more search for each CVE named in the alert. Filters: confirmed.

Section 5 text (Soulaimane to update)
- `effective_at` selects the right policy and inventory version. It does not hide later cases. My helpers remove them in Python after the search:
  - alert, observation, evidence, investigation, conclusion, review: keep only if `available_at <= assessment_at`;
  - work order: keep only if it ended before `assessment_at`;
  - other records: `effective_at` is enough.
- graph-0.7.0 is merged.

## Open questions
- Ahmed: may agents import `investigation_query` from `benchmark/cases.py`? My code does it now.
- Ahmed: do you agree that AVX needs the time check before any result is reported?
- Team: may the agent see work orders that ended before the alert, although the corpus dates them 2026-12-15? My code shows them now.
- Soulaimane and Anas: who writes the program that opens `open_investigator` and gives it to the graph and the API?
- Oussama: can the final runs use your GPU laptop?

---

## Appendix: architecture of my part
For later reading, not needed for the 5-minute review.

### Diagram 1: the full flow
```mermaid
flowchart TD
    subgraph START["At program start, only once"]
        OT["open_investigator"] --> C["Shared corpus"]
        C --> V["Vector retriever"]
        C --> G["Graph retriever + Neo4j"]
        C --> R["records: types and dates"]
        V --> T["RetrievalInvestigator"]
        G --> T
        R --> T
        LLM["complete: the model"] --> T
    end

    subgraph CASE["For each alert"]
        TR["Triage (Soulaimane)"] --> S["case: alert + technique"]
        S --> RUN["run(case)"]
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
- Top part: loading is slow, so the corpus and both retrievers are opened once and kept in `RetrievalInvestigator`.
- Bottom part: for each alert, `run` receives the case and calls the 3 helpers in order.
- The result is always 3 findings in the same order. Response reads them and gives the verdict. I never do.

### Diagram 2: the steps of each helper
```mermaid
flowchart TD
    subgraph RAG["rag.py: uses the model"]
        A1["case_query: 7-line text"] --> A2["Vector search, k = 20"]
        A2 --> A3["Remove inventory, later records and the alert itself"]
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
        C1{"A technique or a CVE?"}
        C1 -- "No" --> C2["not_applicable"]
        C1 -- "Yes" --> C3["Graph search by ID, external, public"]
        C3 --> C4{"Same ID in the title?"}
        C4 -- "No" --> C5["nothing_found"]
        C4 -- "Yes" --> C6["Python: malware linked by uses, or KEV entry"]
        C6 --> C7["found"]
    end
```

How to read it:
- RAG answers "what do the documents say?". The model sees the topic of the alert and numbered passages, never the refs or the details. Python turns the numbers back into refs, so a source cannot be invented.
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
- RAG has one more check, `same_event`: a past case from the time of the alert can be the alert itself, so it is not cited.
