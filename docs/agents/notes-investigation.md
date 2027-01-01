# Research notes: investigation and hybrid search

Design: [README](README.md).

## Scope
- `investigation.py`: opens the retrievers once, calls the 3 helpers, returns the findings.
- `helpers/rag.py` combines vector search with the shared internal graph results.
- `helpers/kg.py` selects graph facts about the hosts and people in the alert evidence.
- `helpers/threat_intel.py` checks selected ATT&CK techniques and named CVEs in public records.
- `helpers/common.py`: alert text, time check, sentences about the inventory.
- `prompts/rag-v2.txt` guides the agent and hybrid multi evaluation.
- `single.py` budgets the single prompt. `evaluation.py` supports isolated retrieval.
- The investigation unit tests in `tests/agents/` use test doubles. The measurements
  below identify which runs used live retrievers or a real model.

## Hybrid RAG in the investigation agent

`RetrievalInvestigator.run` calls `hybrid_evidence`, which shares one internal Neo4j
response between `rag.search` and `kg.summarise`. Threat intelligence can make separate
external queries.
RAG also requests 20 vector results. It checks both sources at `assessment_at`, excludes
inventory from the prompt and drops an item if any node on a returned path fails the time
or same-event checks. These checks cover returned evidence only. Earlier ranking stages
can still be influenced by records that are removed later.

Each eligible reference gets one vote per source. Weighted reciprocal rank fusion (RRF)
adds `0.65 / (60 + vector_rank)` and `0.35 / (60 + graph_rank)`, with ranks starting at 1
and zero contribution from an absent source. Shared references use the vector text.
RAG considers the top five, limits each passage body to 1,400 characters and checks the
estimated prompt budget of 3,584 tokens. The agent then moves the first budgeted vector
passage to the front only if it survived the hybrid selection. All other passages keep
their relative order. The model cites positions and Python maps them to the final references.

### Decision rules from policies and playbooks

The investigation agent enables `guidance_only=True` for both search and generation.
Before fusion, it keeps only internal documents whose kind and namespace are both
`policy`. Access permissions also have kind `policy`, but belong to the inventory namespace.

The helper selects authorized activities, restrictions and exceptions together for a policy.
For a playbook, it keeps each assessment outcome with its condition. If Neo4j returns a
partial passage, the helper verifies its span against the same normalized revision before
extracting the rules. It skips unrecognized or incomplete blocks and blocks over 1,400
characters. When no passage remains, the RAG helper returns `nothing_found` without calling
the model. The other helpers can still contribute findings.

The agent uses `rag-v2` for budgeting and generation. It asks for conditional rules with
thresholds and exceptions, and an empty `used` list when no rule applies. Python maps
the cited positions to references. The response schema and the three findings are unchanged.

### Development results with decision rules

We replayed the same filtered vector and graph responses for 24 investigation alerts
from `dev/retrieval`. Recall and MRR score the document references in each prompt.
Character counts include the system prompt and the rendered user message.
This replay did not call Qwen or score agent decisions.

| Configuration | Recall@5 | MRR@5 | Passages per alert | Characters per prompt |
| --- | ---: | ---: | ---: | ---: |
| Reordered hybrid at `fce845d` | 45.41% | 0.7146 | 5.00 | 7,710 |
| Restrict sources | 48.39% | 0.8118 | 4.79 | 8,170 |
| Extract rules with `rag-v1` | 48.39% | 0.8118 | 4.79 | 5,165 |
| Extract rules with `rag-v2` | 48.39% | 0.8118 | 4.79 | 5,454 |

The source filter accounts for the 2.98 percentage point recall gain. Extraction reduced
prompt length, and the final configuration used 29.3% fewer characters than the baseline.
All 24 alerts retained passages. The final prompts contained 58 policy excerpts and
57 playbook excerpts. Of these 115 excerpts, 58 extended past character 1,400 in the
source. No masked references reached the outputs and no prompt failed the budget check.
Mean filtered lookup time was 3.92 s for vector search and 3.85 s for the shared graph.

Local tests passed for 656 agent tests and 138 search tests. The search run excluded
`tests/retrieval/graph/test_graph_neo4j.py`. To isolate the effect of the prompt,
compare `rag-v1` and `rag-v2` on identical excerpts with the same model. Measure
citation recall and abstentions, then check whether the summaries preserve conditions
and exceptions. The retrieval scores alone cannot answer those questions.

### Earlier hybrid baseline at `fce845d`

The following measurements predate the document filter, rule extraction and `rag-v2`.

We used the alert subsets of [evaluation v1.1.0](../../evaluation/README.md) and the official
leak filter. The table scores references in the agent's prompt at assessment time.
The full search benchmark also includes questions and uses detection time for alerts.
We applied the official scorer to each alert subset and rescaled its macro means by
the total retrieval count divided by the alert count, because omitted questions score zero.

| Set | Method | Recall@5 | MRR@5 | Recall of references cited by Qwen |
| --- | --- | ---: | ---: | ---: |
| dev (24) | Vector | 45.19% | 0.7111 | 34.61% |
| dev (24) | RRF 65/35 | 45.41% | 0.6660 | 31.84% |
| dev (24) | RRF 65/35 with reordering | 45.41% | 0.7146 | 34.24% |
| check (20) | Vector | 5.07% | 0.2250 | Unmeasured |
| check (20) | RRF 65/35 | 13.87% | 0.3892 | Unmeasured |
| check (20) | RRF 65/35 with reordering | 13.87% | 0.3642 | Unmeasured |

We selected the ordering rule on `dev` and kept it fixed for `check`. On `check`, fusion
improved recall by 8.80 percentage points over vector search. Reordering preserved recall
and reduced MRR by 0.0250 relative to plain RRF. The ordering improvement on `dev` did
not repeat. Absolute recall remains low. All 20 alerts were scored, with zero hidden
references in the output and zero failures to fit a passage. No settings were tuned on
`check`. These 20 alerts tested the earlier ordering rule. They do not validate the
later source filter, rule extraction or `rag-v2`.

Mean filtered lookup time on `check` was 5.08 s for vector search and 4.97 s for Neo4j.
Their sequential sum was 10.06 s per alert using unrounded measurements. KG already
needs that graph lookup. The comparison reused the same responses across all three
methods. These timings exclude startup, generation and the rest of the pipeline.

On `dev`, Qwen 3.5 4B cited references on all 24 alerts for each method. The longest
successful prompt used 1,877 tokens. Identical prompts within an alert shared a call.
Timeouts required resuming the run, so timing comparisons across model calls are tentative.
With a simulated model, the integrated agent reproduced the tested order on all 24 alerts
using 24 vector lookups, 24 shared internal graph lookups and 24 fusions.
The local test runs passed 643 agent tests and 138 search tests, excluding
`tests/retrieval/graph/test_graph_neo4j.py`.

The evaluator at `bab5813` still ran RAG and KG separately with `--search both`.
The current evaluator uses the agent's hybrid selection as described below.

## Threat intelligence in the investigation agent

The helper uses the local public graph without a model. It makes two independent checks.

| Source | When to query | What qualifies as a match |
| --- | --- | --- |
| MITRE ATT&CK | Triage marks the alert suspicious and supplies a technique | Exact technique ID at the start of the title and a MITRE attack pattern |
| CISA KEV | The alert title, observation or initial evidence names a CVE, regardless of triage | Exact CVE in both the title prefix and the KEV entity key |

The helper checks the first three distinct CVEs in input order, ignoring case. It keeps
one finding (`F3`) with status `not_applicable` if neither check applies, `nothing_found`
if no query matches, or `found` if at least one matches. A short summary reports technique
membership and the number of KEV matches when applicable. Only matching techniques and
KEV entries can supply references. The helper excludes malware names and references
and keeps identifiers out of the summary. A catalog match cannot establish that an
attack occurred on the host.

### Functional checks with local Neo4j

We ran four simulated triage states on each of the 30 `dev/agents` alerts, crossing
suspicious or non-suspicious with a proposed technique or none. We rotated the 22 menu
techniques across alerts to test lookup coverage. None of the 30 alerts named a CVE.

- All 120 scenarios passed. With a proposed technique, the helper queried ATT&CK for
  30 of 30 suspicious scenarios and 0 of 30 non-suspicious ones. The previous rule
  would have made 30 additional queries in this simulation.
- All 22 techniques were found. The 30 filtered graph lookups averaged 2,350.36 ms each.
  The longest summary was 92 characters. No unexpected query, masked reference,
  malware name or malware reference appeared in the results.
- A separate run with six synthetic alerts passed all six checks. It found three distinct
  KEV entries and covered an absent CVE, duplicate mentions, the three-CVE limit and a
  combined ATT&CK and KEV lookup. The ten graph queries averaged 690.27 ms each.

The two runs used different queries and timing procedures. Neither ran Qwen.
The 120 scenarios exercise the query rules on 30 alerts. They cannot estimate how
often a model will trigger a lookup. Measuring the effect on decisions would require
comparing runs with and without threat intelligence while keeping triage fixed.

Local regression tests passed for 662 agent tests and 138 vector and graph tests,
excluding `tests/retrieval/graph/test_graph_neo4j.py`.

## Knowledge graph evidence in the investigation agent

The KG helper builds finding `F2` from the internal Neo4j response shared with RAG.
It filters each relation separately after the time and same-event checks. These
additional KG rules leave the shared response and the RAG ranking unchanged.

- The alert host is in scope. Other hosts must appear by full name in the alert
  observation or in initial evidence observed and available by `assessment_at`.
  Matching ignores case and rejects partial hostnames and account names.
- A host's registered primary user provides context. Ownership alone cannot establish
  who performed an action or bring other machines owned by that person into scope.
- A policy must apply directly to a matching host or person. For a permission, the
  observations must name the user by display name or account. If the resource is a host,
  that host must also match.
- Address assignments, software installations and work orders must match their own host.
  The helper resolves the subjects of these facts and permissions from inventory keys.
  Missing or conflicting names across retrievable revisions exclude the affected facts.
- A work order must have an actual execution period with
  `actual.start <= detected_at <= actual.end <= assessment_at`. The KG checks the host
  and period even when the order is an intermediate node on a path.

The helper removes duplicate sentences, puts the alert host first and keeps at most
five facts, with at most two per group. It returns `nothing_found` with no references
when no qualifying fact remains.

### Before and after on 30 development alerts

We compared a local reconstruction of the KG at `f8e18a2` with the updated helper on
`dev/agents` from evaluation v1.1.0. Both versions used the same filtered Neo4j response
for each alert. The official leak filter covered the returned records and path nodes.
All 30 alerts were processed. No masked reference appeared in either output.

| Measure | Before | After |
| --- | ---: | ---: |
| Alerts with at least one KG fact | 28/30 | 27/30 |
| Selected facts | 110 | 84 |
| References across alerts | 138 | 104 |
| Mean summary length in characters | 276.5 | 208.4 |
| Longest summary in characters | 434 | 385 |
| Selected facts outside the new rules | 35 | 0 |
| Work orders cited | 10 | 0 |
| Mean time to build a summary in ms | 0.19 | 0.33 |

Mean summary length fell by 24.6%, counting empty-result messages. The shared graph
lookup averaged 3,536.75 ms including filtering. Summaries or references changed on
19 alerts. Matching by fact group and ordered references, the KG retained 75 facts,
removed 35 and selected 9 new ones. The one alert that lost all facts had no previous
fact meeting the new individual rules.

The diagnostic reproduced these totals. Sixteen alerts returned work orders across
30 distinct alert and order-revision pairs. Two pairs lacked an actual period, 27 ended
before detection and one started after detection. All ten previously cited orders
ended before detection. On the seven alerts with an earlier order on an in-scope host,
no available initial observation fell within that order's actual period.

No order in this sample qualified. Unit tests cover qualifying periods and both time
boundaries. The comparison measures adherence to the filter and summary length.
Coverage fell by one alert, from 28/30 to 27/30. The effect of the KG changes on
decisions remains unmeasured because the model comparison below uses the same KG
rules for both models. Local runs passed 698 agent tests and 138 vector and graph
tests, excluding `tests/retrieval/graph/test_graph_neo4j.py`.

## Hybrid evaluation, prompt budget and memory

With `--search both`, the preflight check, single evaluation and multi investigation
use the agent's `hybrid_evidence` function. Each alert gets one vector lookup, one
shared internal graph lookup and one 65/35 fusion. The evaluator checks both rankings
and their path nodes for the case's own records before fusion. Multi uses `rag-v2`
when passages qualify. Single sends the selected passages and KG facts directly
to `single-v1`. Vector-only and graph-only runs remain separate baselines.

### Single prompt budget

The 4,096-token context reserves 512 tokens for the answer. `prepare_single` first
estimates the original prompt. Above 3,584 tokens it compacts the JSON, then removes
whole documents from the end of the ranking only as needed. It preserves the alert,
initial evidence and KG facts. The prompt, allowed citation IDs and audit references
all use the retained results. If the estimate still exceeds the limit, single stops
before the model call. The evaluator also checks the token count returned by the model.

With the previous selection, 9 of 30 development prompts exceeded the estimated limit.
With hybrid selection, 28 prompts fit unchanged, one needed only compact JSON and
one needed compaction and removal of one document. All 30 then fit the estimate.

### Optional isolation through Python

The shared launcher `scripts/agents/evaluate.py` still opens search in the main process.
Choosing `both` enables fusion. To also isolate retrieval, pass
`IsolatedSearch(root, before_search=release_model, opener=filtered_opener)` as the
`search` argument of `run_evaluation` from a Python entry point guarded by
`if __name__ == "__main__":`. The caller supplies a callback that ensures the model
is unloaded or raises, and a spawn-compatible opener that applies the evaluation
filter. The evaluator does not unload Ollama automatically.

1. Multi saves each successful triage in the graph checkpoint. Failed model calls
   at triage stay in the results as failures. Single skips triage.
2. The callback runs before a child process opens the engines once for the batch.
   The child prepares evidence without a model and transfers it through a pipe.
   A detected leak aborts the batch.
3. After the child exits, the parent checks the run IDs and the input and triage
   digest for each case. Multi resumes at investigation and pauses for approval.
   Single builds the budgeted prompt. Neither mode executes actions.

### Development validation on WSL

Two independent runs used the same 30 `dev/agents` alerts from evaluation v1.1.0,
the official leak filter, live vector and Neo4j searches, and simulated model calls.
The simulated triage triggered no public searches. Both modes selected identical
passages and KG facts. All 60 audits matched, with no masked references in the outputs.

| Measure | Multi, both | Single, both |
| --- | ---: | ---: |
| Peak search process RSS (MiB) | 2,284 | 2,308 |
| WSL memory available before process exit (MiB) | 3,392 | 3,444 |
| WSL memory available after process exit (MiB) | 5,542 | 5,635 |
| Increase in available WSL memory (MiB) | 2,150 | 2,191 |
| Kernel OOM kills during the run | 0 | 0 |
| Mean evidence preparation per alert (ms) | 8,248.01 | 8,247.88 |
| Largest estimated prompt (tokens) | 3,048 | 3,462 |

Multi ran 30 simulated triages, 25 RAG calls and 30 responses. Five alerts had no
eligible passage. The estimated maxima were 2,206 tokens for triage, 1,828 for RAG
and 3,048 for response. WSL memory includes other applications. The preparation
averages exclude engine startup, shutdown and generation. Each case time includes
its own retrieval work. `search_batch_seconds` measures the whole search batch,
including worker startup and shutdown.

Local regression runs passed 732 agent tests and 138 vector and graph tests.
The latter excluded `tests/retrieval/graph/test_graph_neo4j.py`. The WSL simulation
verified phase ordering without loading or unloading a real model.

### D01 development run with Qwen

[D01](../benchmark/results/roles-v3-dev-hybrid-20270101-1/README.md) ran base Qwen
and roles-v3 once each on the same 30 development alerts with `mode=multi` and
`search=both`. The [benchmark runner](../../scripts/benchmark/run_roles_dev.py)
unloaded each model after triage and checked that Ollama reported no loaded models
before starting isolated retrieval. RAG and response generation resumed after
the search process exited.

- **Prompt budget.** The input guard rejected the same alert for both models.
  Base Qwen reached 3,716 tokens and roles-v3 reached 3,660 against a limit of 3,584.
  The earlier 30/30 result for `single` used estimated lengths and a different prompt.
- **Memory.** D01 recorded GPU allocations. Peak GPU memory and peak process RAM
  during generation remain unknown. The WSL figures above measure the change in
  available system memory when the search process exited.
- **Decision quality.** Base Qwen scored 16/30 and roles-v3 scored 19/30 overall.
  They detected 5/8 and 3/8 attacks respectively. Both used hybrid retrieval, so
  these scores cannot isolate the contribution of any one helper.

## Early investigation experiments

The questions, observations and proposals below document the initial design.
They refer to the code and corpus examined at the time. The sections above describe
the current implementation and later evaluations.

### Research questions
- Does the helper plan (README section 5) work with the real code?
- Does `effective_at` hide later alerts and conclusions?
- Can a helper return the answer of the same alert?
- Are outcome words blocked in searches?
- Do both retrievers read the alert text the same way?
- Speed and memory of both retrievers on 8 GB. What if Neo4j is down?
- When should the agent consult ATT&CK and KEV? Do the summaries fit in 4096 tokens?

### Findings

`VERIFIED` marks a code inspection or a measurement on the corpus. `ASSUMED`
marks an unconfirmed hypothesis. In this section, simulations used the ranking
code with a substitute for Neo4j or the BGE vectors.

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
- The graph has no direct ATT&CK to KEV edge. The helper checks each source independently.
- VERIFIED: T1562 is not retrievable in our ATT&CK release, so a common ID can be unknown here.
- VERIFIED: without Neo4j, `connect()` still succeeds (`src/cybersoc/retrieval/graph/load.py:67`). In a test workspace, the first query failed after 62 s of retries, and `verify_connectivity()` failed at once.

Technique search (real retrievers, 3 AVX alerts)
- VERIFIED: searching ATT&CK with the title and observation is not reliable. Graph found "Business Tempo" for logins before business hours, and vector found "Office Add-ins" for denied sign-ins. We keep the technique ID of Triage and check it.

Real model (Qwen3.5 4B, 3 alerts)
- VERIFIED: with the whole alert in the prompt, the model retold it and made a wrong claim about who did the action. The prompt now holds only the title, the category and the passages.
- VERIFIED: some AVX alerts found their own record in the corpus and cited it as a second proof. RAG now drops past cases from the time of the alert.

Speed, memory, context (measured on a PC, WSL with 7.6 GB, no GPU)
- VERIFIED: opening everything takes 132 to 153 s, once per program.
- VERIFIED: one alert takes 8 to 21 s without the model, and 40 to 83 s with it.
- VERIFIED: Python uses 2.3 GB and Neo4j 872 MiB. The model ran next to them.
- VERIFIED: the longest RAG prompt of the 3 alerts has 1,807 tokens. The limit is 3,584 (4,096 minus 512 for the answer).

### Original proposals for the shared contracts

Investigation interface
- `RetrievalInvestigator.run(case) -> InvestigationOutput`, with findings F1 rag, F2 kg, F3 threat_intel.
- `status` and `flags` in each finding. An unknown ID or no useful document is `nothing_found`.
- Python writes the KG and threat intel summaries. The model summarises only RAG. Reason: two fewer model calls per alert, and no invented relation.
- Any error of a helper stops the case.

Helpers, README section 5
- RAG row: confirmed. RAG then skips inventory records, because KG gives them.
- KG uses `case_same_domain=True` and filters the shared graph response by subject and time.
- Threat intel uses the public graph for a technique on suspicious alerts (`k = 100`) and for up to three named CVEs on any alert (`k = 5` each).

Time rules, README section 5
- `effective_at` selects the right policy and inventory version. It does not hide later cases. The helpers remove them in Python after the search:
  - alert, observation, evidence, investigation, conclusion, review: keep only if `available_at <= assessment_at`;
  - KG keeps work orders on matching hosts when execution covered detection and ended by assessment.
  - other records: `effective_at` is enough.
- graph-0.7.0 is merged.

## Open question

Should KG also consider earlier observations explicitly linked to the same host?
The current rule uses detection time.

---

## Appendix: architecture of the investigation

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
        TR["Triage"] --> S["Alert, suspicion flag and optional technique"]
        S --> RUN["run(case)"]
        RUN --> H["hybrid_evidence: one vector and one internal Neo4j lookup"]
        H --> A["RAG: summarize eligible passages"]
        H --> B["KG: select facts from the shared graph response"]
        RUN --> D["Threat intelligence: conditional public lookups"]
        A --> F["Findings in order: RAG, KG, threat intelligence"]
        B --> F
        D --> F
        F --> RE["Response"]
    end

    T --> RUN
```

The agent opens both retrievers once. For each alert, `hybrid_evidence` shares
the internal graph response between RAG and KG. Threat intelligence can query
the public graph separately. The arrows show data dependencies. On success,
the agent returns three findings in a fixed order. Response makes the decision.

### Diagram 2: the steps of each helper
```mermaid
flowchart TD
    subgraph RAG["rag.py: uses the model"]
        A1["case_query: 7-line text"] --> A2["Vector search, k = 20"]
        A2 --> A3["Check time and event, keep internal policies and playbooks"]
        A3 --> RULES["Extract complete rule blocks up to 1,400 characters"]
        RULES --> RRF["Weighted RRF, 65% vector and 35% graph"]
        RRF --> A4["Keep up to five passages within budget, reorder and number"]
        A4 --> P{"Any passages left?"}
        P -- "No" --> EMPTY["nothing_found without a model call"]
        P -- "Yes" --> A5["Summarize rules with rag-v2"]
        A5 --> A6["Map cited positions to references"]
        A6 --> A7["RAG finding"]
        EMPTY --> A7
    end

    subgraph KG["kg.py: no model"]
        B1["case_query: same text"] --> B2["One shared internal graph search, k = 20"]
        B2 --> B3["Check dates and exclude the same event on returned paths"]
        B3 --> B6["Match subjects to the alert host and available observations"]
        B6 --> B7["Check work order host and actual execution period"]
        B7 --> B4["Keep up to five distinct facts, at most two per group"]
        B4 --> B5["KG finding with references or nothing_found"]
    end
    B2 --> A3


    subgraph TI["threat_intel.py: no model"]
        C1["Take the technique only if suspicious"] --> C0{"Any IDs to check?"}
        C8["Take up to three named CVEs regardless of triage"] --> C0
        C0 -- "No" --> C2["not_applicable"]
        C0 -- "Yes" --> C3["Query the public graph for each ID"]
        C3 --> C4{"Any exact ATT&CK technique or KEV match?"}
        C4 -- "No" --> C5["nothing_found"]
        C4 -- "Yes" --> C6["Summarize matches and cite only matching records"]
        C6 --> C7["found"]
    end
```

How to read it:
- RAG sends the alert topic and numbered passages to the model. Python maps cited
  positions to supplied references. A valid position alone cannot prove that the
  passage supports the summary.
- KG selects facts for each matching host or user. A shared path alone cannot make an unrelated fact eligible.
- Threat intel checks the technique and named vulnerabilities independently. Response receives a short summary and status even when the helper skips all searches.
- A retriever error or an invalid model answer stops the case.

### Diagram 3: the date check `visible`
```mermaid
flowchart TD
    D["Record found"] --> Q1{"Which type?"}
    Q1 -- "Alert, observation, evidence, investigation, conclusion, review" --> Q2{"available_at not after assessment_at?"}
    Q1 -- "Work order" --> Q3{"Actual period ended by assessment_at?"}
    Q1 -- "Inventory, policy, public" --> K["Keep"]
    Q2 -- "Yes" --> K
    Q2 -- "No" --> X["Remove"]
    Q3 -- "Yes" --> K
    Q3 -- "No" --> X
```

How to read it:
- The check runs after each search, because `effective_at` does not hide later cases.
- Example: the alert is from April 2026 and a conclusion was written on 2026-12-15. It is removed, because an analyst could not know it in April and it can hold the answer.
- Inventory, policy and public records pass this date check because `effective_at`
  selects the applicable version. Their snapshot dates do not determine eligibility.
  Each helper still applies its own relevance rules.
- After `visible`, KG also checks that the work order concerns an in-scope host and covers detection time.
- RAG and KG both use `same_event` to exclude records from the event under investigation.
