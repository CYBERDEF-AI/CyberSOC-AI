# Project checklist: requirements, tests and screenshots

This file follows the project brief point by point. For each point it gives what was asked, what is done and where,
how to run the test, the result, and the screenshots to add. Deadline: **2027-01-01**.

State of the code: `main` at `6247040`, 2026-12-31.

| Sign | Meaning |
| --- | --- |
| ✅ | Done, with a proof in this repository |
| 🟡 | Partly done: the missing part is written |
| ❌ | Not done yet |
| `____` | A result to fill in |
| 📷 | A screenshot to add |

**To add a screenshot:** save the image in `docs/screenshots/` with the given name, then remove `<!--` and `-->` around the
image line under it. Before saving it, check that it shows no password, no key, no email address and no personal folder.

## Contents

1. [Coverage of the brief](#1-coverage-of-the-brief)
2. [What is left before the deadline](#2-what-is-left-before-the-deadline)
3. [Rules for every test](#3-rules-for-every-test)
4. [Data and detection](#4-data-and-detection)
5. [SLM benchmark: Qwen and Phi](#5-slm-benchmark-qwen-and-phi)
6. [Base and fine-tuned model](#6-base-and-fine-tuned-model)
7. [Hybrid RAG: the four setups](#7-hybrid-rag-the-four-setups)
8. [Knowledge graph](#8-knowledge-graph)
9. [Inference optimization](#9-inference-optimization)
10. [Agentic AI: one prompt or several agents](#10-agentic-ai-one-prompt-or-several-agents)
11. [Automated response with human approval](#11-automated-response-with-human-approval)
12. [LLMOps](#12-llmops)
13. [Web application](#13-web-application)
14. [LLM security](#14-llm-security)
15. [Evaluation metrics](#15-evaluation-metrics)
16. [Final deliverables](#16-final-deliverables)
17. [Final check](#17-final-check)

---

## 1. Coverage of the brief

| Brief | Requirement | State | What is missing | Section |
| --- | --- | --- | --- | --- |
| 2 | SLM benchmark: Qwen, Phi and other compact models | 🟡 | Hallucination rate, a third model, the time to first token | [5](#5-slm-benchmark-qwen-and-phi) |
| 2 | Hybrid RAG: No-RAG, Vector, Graph, Hybrid | 🟡 | The agents with Graph-RAG alone | [7](#7-hybrid-rag-the-four-setups) |
| 2 | Knowledge graph in Neo4j | ✅ | Screenshots | [8](#8-knowledge-graph) |
| 2 | Inference optimization | ❌ | Only the 4-bit model was measured | [9](#9-inference-optimization) |
| 2 | Multi-agent workflow with LangGraph | ✅ | Screenshots | [10](#10-agentic-ai-one-prompt-or-several-agents) |
| 2 | Automated response, sandbox, human approval | ✅ | Screenshots | [11](#11-automated-response-with-human-approval) |
| 2 | LLMOps | 🟡 | Hallucination is only checked through citations | [12](#12-llmops) |
| 2 | React/TypeScript dashboard and FastAPI | ✅ | Screenshots | [13](#13-web-application) |
| 3 | LLM security: nine threats | 🟡 | All nine are tested, but known gaps remain | [14](#14-llm-security) |
| 4 | Qwen vs Phi | ✅ | – | [5](#5-slm-benchmark-qwen-and-phi) |
| 4 | Base vs fine-tuned | 🟡 | The training data and method are not documented | [6](#6-base-and-fine-tuned-model) |
| 4 | FP16 vs INT8/INT4 | ❌ | FP16 and INT8 | [9.1](#91-quantization-fp16-int8-int4) |
| 4 | Without vs with KV cache | ❌ | Everything | [9.2](#92-kv-cache) |
| 4 | Single-agent vs multi-agent | ✅ | – | [10](#10-agentic-ai-one-prompt-or-several-agents) |
| 5 | GitHub repository | ✅ | Access for the professor: the repository is private | [16](#16-final-deliverables) |
| 5 | Full report in the README | ❌ | `README.md` still says that the graph, models, agents and dashboard are missing | [16](#16-final-deliverables) |
| 5 | Demo of 5 minutes maximum | ❌ | The recording | [16](#16-final-deliverables) |

### The flow asked by the brief

| Step of the brief | Where it is in the project | Proof |
| --- | --- | --- |
| Alert → Detection | Alerts in the style of Wazuh and Suricata. They come from the data: no live detector is connected | S03, S20 |
| RAG/KG investigation | Investigation agent with three helpers: documents, graph, threat intelligence | S20 |
| Agentic analysis | Triage, Investigation and Response agents | S16, S20 |
| Explanation | Explanation that cites the evidence (`[E1]`) and the findings (`[F1]`) | S21 |
| Risk assessment | Priority from Triage, severity and confidence from Response | S20, S21 |
| Recommended action | One action out of four allowed | S21 |
| Human approval | Approve or reject, with warnings | S22, S23 |
| Controlled execution | Sandbox, never a real machine | S24 |
| Monitoring and audit | Monitoring page and audit log | S27, S29 |

---

## 2. What is left before the deadline

In this order. The times are estimates.

| Priority | Task | Time | Done |
| --- | --- | --- | --- |
| 1 | Write the full report in `README.md` | half a day | ☐ |
| 2 | Take the screenshots of this file | 1 to 2 hours | ☐ |
| 3 | Record the demo (5 minutes maximum) | 1 to 2 hours | ☐ |
| 4 | Give the professor access to the repository | 5 minutes | ☐ |
| 5 | Run the agents with Graph-RAG alone, on the GPU | 20 to 30 minutes | ☐ |
| 6 | Measure INT8 and FP16 | about 1 hour | ☐ |
| 7 | Measure Flash Attention, KV cache and prefix caching | 1 to 2 hours | ☐ |
| 8 | Review the hallucinations by hand on 10 alerts | 1 hour | ☐ |
| 9 | Document the fine-tuning: data, method, settings | 30 minutes | ☐ |
| 10 | Optional: a third small model, batching, vLLM | – | ☐ |

If a test cannot be finished, write "not measured" and the reason in the report. Never leave an empty number, and never
guess one.

---

## 3. Rules for every test

- **Same conditions:** temperature 0, seed 42, 512 answer tokens, 4,096-token context, one model loaded at a time.
- **Same computer:** compare only results from the same machine. The GPU and the laptop give different scores.
- **The sets:** use `dev` (30 alerts) for these tests. `check` only confirms, with total scores. `final` is used once, when
  everything is frozen. Rules: [evaluation/README.md](evaluation/README.md).
- **Leaks:** every search result passes through the leak filter before a model sees it.
- **Honest numbers:** give counts (19/30), not only percentages. One alert is 3.3 points, so a difference of one or two
  alerts proves nothing.

### Prepare the computer

```sh
python3.11 -m venv .venv
.venv/bin/python -m pip install --constraint requirements/dev.txt -e '.[dev,api,graph,embedding,database]'
```

Then get the vector files, the graph files and Neo4j: [benchmark guide, section 2](docs/agents/benchmark-guide.md). Start
the services:

```sh
docker compose -f artifacts/neo4j/compose.yaml up -d
OLLAMA_CONTEXT_LENGTH=4096 OLLAMA_NUM_PARALLEL=1 LLAMA_ARG_CACHE_RAM=1024 ollama serve   # in another terminal
```

Prepare the 30 alerts and their verdicts, once:

```sh
.venv/bin/python evaluation/tools/export.py dev agents artifacts/agents/cases/dev.jsonl
.venv/bin/python scripts/agents/evaluate.py verdicts --answers evaluation/dev/answers.json \
    --out artifacts/agents/cases/dev.verdicts.jsonl
```

---

## 4. Data and detection

**Asked:** MITRE ATT&CK, CVE/CWE, threat intelligence and SOC logs. **State: ✅**

| Domain | What it holds | Retrievable records |
| --- | --- | ---: |
| Internal | A simulated company: hosts, users, networks, policies, playbooks, alerts, past investigations | 2,352 |
| Laboratory alerts | AIT Alert Data Set (CC BY 4.0): Wazuh, Suricata and AMiner alerts, grouped | 38,809 |
| Public knowledge | MITRE ATT&CK 20.1, CWE 5.0, CISA KEV and the related CVE | 7,665 |
| **Total** | Corpus `cybersoc-corpus-2026.12.1` | **48,826** |

Details: [combined corpus](docs/data/combined-corpus.md), [how to reproduce](docs/data/reproduce.md).

**Test: is the published data complete and unchanged?**

- [ ] Run it (about 4 minutes). Both commands must end without an error.

```sh
.venv/bin/python scripts/publish_corpus.py --check
.venv/bin/python scripts/publish_evaluation.py
```

📷 **S01** GitHub: the home page of the repository, with the folders and the README.
<!-- ![S01 Repository](docs/screenshots/s01-repository.png) -->

📷 **S02** GitHub: the list of merged pull requests, to show the steps of the work.
<!-- ![S02 Pull requests](docs/screenshots/s02-pull-requests.png) -->

📷 **S03** Terminal: the two data checks, finished without an error.
<!-- ![S03 Data checks](docs/screenshots/s03-data-checks.png) -->

---

## 5. SLM benchmark: Qwen and Phi

**Asked:** compare compact models with accuracy, F1, hallucination rate, latency, throughput and memory. **State: 🟡**

Test on 20 practice alerts, with the same prompt (`p3`), on an RTX 3050 Laptop GPU (4 GB). Source:
[docs/slm/results.md](docs/slm/results.md).

| Metric | Phi-4-mini 3.8B | Qwen3.5 4B | Third model: `____` |
| --- | ---: | ---: | ---: |
| Accuracy | 7/20 (35%) | **14/20 (70%)** | `____` |
| Macro F1 | 0.248 | **0.580** | `____` |
| Missed attacks | 2/6 | **0/6** | `____` |
| Valid JSON, raw answer | 8/20 | **20/20** | `____` |
| Average latency | **3.79 s** | 7.84 s | `____` |
| Time to first token | `____` | `____` | `____` |
| Tokens per second, end to end | **25.8** | 15.2 | `____` |
| Peak GPU memory | **2,781 MiB** | 3,053 MiB | `____` |
| Hallucination rate ([how](#hallucination-and-faithfulness)) | `____` | `____` | `____` |

**Conclusion:** Qwen3.5 4B is the model of the project. It is about twice as slow as Phi, but twice as accurate. It
recognized none of the 4 `undetermined` alerts, so an analyst is still needed.

**Test: speed and memory on 12 `dev` alerts** (needs an NVIDIA GPU)

- [ ] Phi-4-mini
- [ ] Qwen3.5 4B
- [ ] Optional: a third small model

```sh
.venv/bin/python scripts/slm/benchmark_alerts.py --model phi4-mini:3.8b-q4_K_M --cases evaluation --prompt p3
ollama stop phi4-mini:3.8b-q4_K_M
.venv/bin/python scripts/slm/benchmark_alerts.py --model qwen3.5:4b-q4_K_M --cases evaluation --prompt p3
ollama stop qwen3.5:4b-q4_K_M
.venv/bin/python scripts/slm/score_results.py --cases evaluation --prompt p3
```

Use these runs for the time to first token only. The accuracy on these 12 alerts is too optimistic: errors on them were
used to write the prompt.

📷 **S04** Terminal: the table of `score_results.py` with the models side by side.
<!-- ![S04 Qwen and Phi](docs/screenshots/s04-qwen-phi.png) -->

📷 **S05** Terminal: `ollama ps` and `nvidia-smi` during a run (model, context 4096, GPU memory).
<!-- ![S05 Model on the GPU](docs/screenshots/s05-gpu.png) -->

---

## 6. Base and fine-tuned model

**Asked:** Base vs fine-tuned. **State: 🟡** The comparison exists, but not the description of the training.

Same test for both: the agents with hybrid search, 30 `dev` alerts, same GPU computer, one run each. Source:
[results.md, tests 8 and 9](docs/agents/results.md).

| Metric | Base: `qwen3.5:4b-q4_K_M` | Fine-tuned: `qwen-soc-security:4b-q4_K_M` |
| --- | ---: | ---: |
| Accuracy | 16/30 (53%) | **18/30 (60%)** |
| Macro F1 | 0.538 | **0.612** |
| Missed attacks | **3/8** | 6/8 |
| Acceptable action | 26/30 | **29/30** |
| Usable answers | 29/30 | 29/30 |
| Seconds per alert | 30.9 | **21.4** |

**Conclusion:** the fine-tuned model has more correct verdicts, but it misses twice as many attacks. The base model stays
the default.

- [ ] Confirm that only the 88 `training` cases were used. If a `dev`, `check` or `final` alert was used, the score is not
  valid.
- [ ] Fill in the description of the training:

| Item | Value |
| --- | --- |
| Data: number of examples, per verdict | `____` |
| Method (for example LoRA or QLoRA) and tool | `____` |
| Epochs, learning rate, batch size | `____` |
| Computer and duration | `____` |
| Export format | Q4_K_M, like the base model |

📷 **S06** The training: the loss curve, or the last lines of the training log.
<!-- ![S06 Training](docs/screenshots/s06-training.png) -->

---

## 7. Hybrid RAG: the four setups

**Asked:** No-RAG vs Vector-RAG vs Graph-RAG vs Hybrid RAG. **State: 🟡** The agents with Graph-RAG alone are missing.

### 7.1 Quality of the search

Share of the needed records found in the first 5, 10 and 20 results, on 52 development requests.

| Search | Recall@5 | Recall@10 | Recall@20 | MRR |
| --- | ---: | ---: | ---: | ---: |
| Dense vectors alone | 27.61% | 30.13% | 36.21% | 0.338 |
| BM25 (keywords) alone | 22.68% | 34.88% | 43.61% | 0.349 |
| **Vector-RAG** (dense, BM25, links, entities) | **59.06%** | **73.42%** | **84.56%** | **0.628** |
| Graph-RAG (`graph-0.7.0`, Neo4j) | 36.14% | 51.13% | 71.34% | 0.563 |
| Hybrid (65% vector, 35% graph) | `____` | `____` | `____` | `____` |

These requests were also used to tune the search, so new questions will probably give lower scores. Sources:
[vector results](docs/vector_rag/results.md), [graph results](src/cybersoc/retrieval/graph/README.md#results-so-far). The
repository has no script yet for the hybrid row. If it stays empty, write "not measured".

- [ ] Vector and baselines (10 to 20 minutes for the vector search):

```sh
.venv/bin/python scripts/vector_rag/evaluate.py
.venv/bin/python scripts/vector_rag/evaluate.py --baselines
```

- [ ] Graph:

```sh
.venv/bin/python -u scripts/graph_benchmark_52.py all --only defaults
```

### 7.2 Quality of the final answer

The agents on the 30 `dev` alerts, base Qwen, same GPU computer, one run each.

| Setup | Accuracy | Macro F1 | Missed attacks | Acceptable action | Usable answers | Seconds per alert |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| No-RAG | 19/30 | 0.616 | 3/8 | 27/30 | 30/30 | 15.4 |
| Vector-RAG | 19/30 | 0.617 | 3/8 | 27/30 | 30/30 | 52.0 |
| Graph-RAG | `____` | `____` | `____` | `____` | `____` | `____` |
| Hybrid RAG | 17/30 | 0.566 | 3/8 | 25/30 | 29/30 | 32.4 |

Sources: [Vector and Hybrid](docs/agents/benchmark-results/main-base-d60d50e/README.md),
[No-RAG](docs/agents/results.md). The No-RAG run is older, but the prompts of Triage and Response have not changed since.

**Conclusion so far:** search does not improve the verdicts. The alert already holds most of the evidence, and a small
model does not always use the extra documents well. One hybrid answer failed because its prompt was too long.

- [ ] Run Graph-RAG on the same computer as the other three:

```sh
.venv/bin/python scripts/agents/evaluate.py run --cases artifacts/agents/cases/dev.jsonl --mode multi \
    --search graph --config configs/agents-dev.yaml --run-id main-base-graph-1
.venv/bin/python scripts/agents/evaluate.py score --run-id main-base-graph-1 \
    --verdicts artifacts/agents/cases/dev.verdicts.jsonl
```

The scores are in `artifacts/agents/eval/main-base-graph-1/scores.md`. For No-RAG, Vector and Hybrid, use `--search none`,
`vector` or `both`, with a new `--run-id`.

📷 **S07** Terminal: a question to the Vector-RAG with its 5 results and citations:
`.venv/bin/python scripts/vector_rag/search.py "Which policy covers account lockout?" --k 5 --vectors file`
<!-- ![S07 Vector search](docs/screenshots/s07-vector-search.png) -->

📷 **S08** Qdrant dashboard (<http://127.0.0.1:6333/dashboard>): the collection with its number of vectors.
Start it first: [steps](docs/vector_rag/reproduce.md#3-load-the-vectors-into-qdrant).
<!-- ![S08 Qdrant](docs/screenshots/s08-qdrant.png) -->

📷 **S09** Terminal: the final scores of the vector search and of the graph search.
<!-- ![S09 Search scores](docs/screenshots/s09-search-scores.png) -->

📷 **S10** Terminal: `evaluate.py compare` with the runs of the four setups.
<!-- ![S10 Four RAG setups](docs/screenshots/s10-rag-comparison.png) -->

---

## 8. Knowledge graph

**Asked:** relations between users, hosts, IPs, alerts, vulnerabilities, malware and ATT&CK techniques, in Neo4j.
**State: ✅** 48,826 nodes and 55,317 relations. Schema and commands: [graph README](src/cybersoc/retrieval/graph/README.md).

| Asked | In the graph |
| --- | --- |
| Users, hosts, IPs | 11 users, 14 hosts, and networks with their IP assignments |
| Alerts | 240 internal alerts and 38,809 laboratory alerts |
| Vulnerabilities | 1,827 CVE and KEV entries, 956 CWE weaknesses |
| Malware | 747 malware and 95 tools |
| MITRE ATT&CK | 706 techniques, 178 groups, 57 campaigns |

**Limit:** company records and public knowledge are not linked in the graph, on purpose. The agents make this link: Triage
proposes a technique, then the threat intelligence helper looks it up.

- [ ] Load the graph and check the counts. **This empties the Neo4j database first.**

```sh
.venv/bin/python scripts/graph_load.py all
```

- [ ] Open <http://localhost:7474> and run the three queries below.

📷 **S11** Neo4j: one server with its users, networks, software and policies.
```cypher
MATCH p=(h:Host)-[:EDGE]-(n) WHERE h.title STARTS WITH 'db-01'
AND (n:User OR n:Network OR n:Software OR n:Policy) RETURN p
```
<!-- ![S11 Host in Neo4j](docs/screenshots/s11-neo4j-host.png) -->

📷 **S12** Neo4j: the malware that uses the technique "Brute Force".
```cypher
MATCH p=(m:Record {subtype:'malware'})-[:EDGE {predicate:'uses'}]->(t:Record {subtype:'technique'})
WHERE t.title STARTS WITH 'T1110' RETURN p
```
<!-- ![S12 Malware and techniques](docs/screenshots/s12-neo4j-malware.png) -->

📷 **S13** Neo4j: known exploited vulnerabilities and their CWE weaknesses.
```cypher
MATCH p=(v:Record)-[:EDGE {predicate:'cwes'}]->(w:Record {subtype:'weakness'}) RETURN p LIMIT 30
```
<!-- ![S13 Vulnerabilities](docs/screenshots/s13-neo4j-cve.png) -->

---

## 9. Inference optimization

**Asked:** 4/8-bit quantization, KV cache, Flash Attention, batching, prefix caching and optimized serving (for example
vLLM), with latency, throughput and memory. **State: ❌** Only the 4-bit model was measured.

**How to measure:** `benchmark_alerts.py` prints the latency, the time to first token, the tokens per second and the GPU
memory at the end of each run. Copy the numbers after each run: the scoring script keeps only the newest run of a model.
Change one setting at a time.

### 9.1 Quantization: FP16, INT8, INT4

| Format | Model in Ollama | Accuracy on `dev` | Time to first token | Tokens per second | Peak GPU memory | Model on the GPU |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 16-bit | `qwen3.5:4b-bf16` (9.3 GB) | `____` | `____` | `____` | `____` | `____` |
| INT8 | Q8_0 version: check the exact name | `____` | `____` | `____` | `____` | `____` |
| INT4 | `qwen3.5:4b-q4_K_M` (3.4 GB) | 20/30 | `____` | `____` | `____` | `____` |

The INT4 accuracy is the single prompt without search, on the GPU computer. The 16-bit model does not fit on a 4 GB GPU: a
large part runs on the CPU, so it will be slow. Write this in the report.

- [ ] Speed and memory, for each format:

```sh
.venv/bin/python scripts/slm/benchmark_alerts.py --model MODEL --cases evaluation --prompt p3
ollama stop MODEL
```

- [ ] Accuracy, for the 16-bit and INT8 formats. Copy the config and change only `model`:

```sh
cp configs/agents-dev.yaml configs/agents-int8.yaml     # then edit the line "model:"
.venv/bin/python scripts/agents/evaluate.py run --cases artifacts/agents/cases/dev.jsonl --mode single \
    --search none --config configs/agents-int8.yaml --run-id int8-single-none
.venv/bin/python scripts/agents/evaluate.py score --run-id int8-single-none \
    --verdicts artifacts/agents/cases/dev.verdicts.jsonl
```

📷 **S14** Terminal: the speed and memory summary of the three formats.
<!-- ![S14 Quantization](docs/screenshots/s14-quantization.png) -->

### 9.2 KV cache

| Test | Setting | Time to first token | Tokens per second | Memory |
| --- | --- | ---: | ---: | ---: |
| Without KV cache | Transformers, `use_cache=False` | `____` | `____` | `____` |
| With KV cache | Transformers, `use_cache=True` | `____` | `____` | `____` |
| Cache in 16 bits | Ollama, `OLLAMA_KV_CACHE_TYPE=f16` | `____` | `____` | `____` |
| Cache in 8 bits | Ollama, `OLLAMA_KV_CACHE_TYPE=q8_0` with `OLLAMA_FLASH_ATTENTION=1` | `____` | `____` | `____` |

- [ ] **With and without:** we found no Ollama setting that turns the KV cache off. Use the Transformers library, with the
  same model, prompts and number of new tokens in both runs. The repository has no script for this yet.
  [Transformers guide](https://huggingface.co/docs/transformers/kv_cache).
- [ ] **16 or 8 bits:** restart Ollama with the setting, then run `benchmark_alerts.py` as in 9.1.
  [Ollama FAQ](https://docs.ollama.com/faq).

### 9.3 Flash Attention

| Setting of Ollama | Time to first token | Tokens per second | Peak GPU memory |
| --- | ---: | ---: | ---: |
| `OLLAMA_FLASH_ATTENTION=0` | `____` | `____` | `____` |
| `OLLAMA_FLASH_ATTENTION=1` | `____` | `____` | `____` |

- [ ] Stop Ollama, start it again with each value, and run the same benchmark:

```sh
OLLAMA_FLASH_ATTENTION=0 OLLAMA_CONTEXT_LENGTH=4096 OLLAMA_NUM_PARALLEL=1 ollama serve
```

### 9.4 Prefix caching, batching and vLLM

| Test | Compare | Result |
| --- | --- | --- |
| Prefix caching | Time to first token of the same prompt, first and second time | `____` s, then `____` s |
| Batching | Total time for 8 prompts, one by one or sent together | `____` s and `____` s |
| vLLM | Time to first token and tokens per second, against Ollama | `____` |

- [ ] **Prefix caching:** our prompts always start with the same system prompt, so this is useful for the agents. In vLLM,
  compare a server with `--enable-prefix-caching` and one with `--no-enable-prefix-caching`.
  [vLLM guide](https://docs.vllm.ai/en/stable/features/automatic_prefix_caching/).
- [ ] **Batching:** `benchmark_alerts.py` sends one request at a time, so this test needs a small script. In Ollama, set
  `OLLAMA_NUM_PARALLEL` to more than 1.
- [ ] **vLLM (optional):** a 4 GB GPU is probably too small. Use a larger GPU, or write "not measured" with the reason.

📷 **S15** Terminal or chart: KV cache, Flash Attention and prefix caching, before and after.
<!-- ![S15 Inference settings](docs/screenshots/s15-inference.png) -->

---

## 10. Agentic AI: one prompt or several agents

**Asked:** a stateful multi-agent workflow with LangGraph: Triage, Investigation, RAG, Knowledge Graph, Threat
Intelligence and Response. **State: ✅** Plan and contracts: [docs/agents/README.md](docs/agents/README.md).

```mermaid
flowchart LR
    A[Alert] --> T[Triage]
    T --> I[Investigation]
    I --> R1[RAG helper]
    I --> R2[Knowledge graph helper]
    I --> R3[Threat intelligence helper]
    R1 --> P[Response]
    R2 --> P
    R3 --> P
    P --> H{Human approval}
    H -->|approve| X[Sandbox action]
    H -->|reject| N[No action]
    X --> L[Audit log]
    N --> L
```

The state of each case is saved on disk, so a waiting case survives a restart. The order of the steps is fixed: no model
can skip the human approval.

### Single-agent and multi-agent

30 `dev` alerts, base Qwen, no search, same GPU computer, one run each. Precision and recall are the means of the four
verdicts, from the saved answers in `docs/agents/gpu-run/`.

| Metric | Single prompt | Several agents |
| --- | ---: | ---: |
| Accuracy | **20/30 (67%)** | 19/30 (63%) |
| Macro precision | **0.735** | 0.614 |
| Macro recall | **0.655** | 0.632 |
| Macro F1 | **0.673** | 0.616 |
| Missed attacks | 3/8 | 3/8 |
| Seconds per alert | **9.2** | 15.4 |

**Conclusion:** the agents are not more accurate than one good prompt. They bring other things: separate steps, sources
for each finding, an audit line per step and a safe stop before the action. All tests, also the failed ones:
[results.md](docs/agents/results.md).

- [ ] Run one complete case in the terminal, with the real search and your own decision:

```sh
.venv/bin/python scripts/agents/try_case.py --real-search
```

📷 **S16** Terminal: `try_case.py` with each step, the findings, the answer and the question `approve or reject`.
<!-- ![S16 One case in the terminal](docs/screenshots/s16-try-case.png) -->

📷 **S17** Terminal: `evaluate.py compare`, single prompt against several agents.
<!-- ![S17 Single and multi-agent](docs/screenshots/s17-single-multi.png) -->

---

## 11. Automated response with human approval

**Asked:** structured and auditable actions, only in a sandbox, with human approval. **State: ✅**

| Protection | How it works |
| --- | --- |
| Four actions only | `block_ip`, `isolate_host`, `disable_user`, `open_ticket` |
| Human approval | Nothing runs before a person approves this exact action and target |
| Target check | Approve is blocked if the alert and its evidence do not name the target |
| Inventory check | The host or user must exist, and a company address cannot be blocked |
| Sandbox | A simulated company in one SQLite file, never a real machine |

**Test: decide three cases in the dashboard** (start it with [section 13](#13-web-application))

- [ ] Approve a case: the sandbox state changes.
- [ ] Reject a case: nothing changes in the sandbox.
- [ ] Without a browser, the automatic tests of the executor and the approval must pass:

```sh
.venv/bin/python -m pytest tests/agents -q
```

The screenshots are S22 to S25, in section 13.

---

## 12. LLMOps

**Asked:** monitoring and versions of models, prompts, datasets, retrieval pipelines and agent trajectories; evaluation of
latency, quality, hallucination and tool-call failures. **State: 🟡** Details: [docs/llmops.md](docs/llmops.md).

| Asked | What we have | State |
| --- | --- | --- |
| Versions of models | The model name and digest are saved for each evaluation run | ✅ |
| Versions of prompts | One file per version, with its SHA-256 on the Monitoring page | ✅ |
| Versions of datasets | Sealed releases and frozen evaluation sets, with checksums | ✅ |
| Versions of the retrieval | The index and retriever versions are saved for each evaluation run | ✅ |
| Agent trajectories | One audit line per step. A trace page per case is in an open pull request | 🟡 |
| Latency | Median and longest time per step, on the Monitoring page | ✅ |
| Quality | Frozen sets, scoring tools and the history of all tests | ✅ |
| Hallucination | Only wrong citations and unknown targets are counted, not false sentences | 🟡 |
| Tool-call failures | Errors per step and failed cases, on the Monitoring page | ✅ |
| Continuous integration | Format, all tests, container and dashboard, on each pull request | ✅ |

- [ ] Merge the pull request with the trace of each case.
- [ ] After several cases, open the Monitoring page and check that the numbers are there.

📷 **S18** GitHub Actions: a green run on `main`, with the four jobs `code`, `dashboard`, `security` and
`container`.
<!-- ![S18 CI](docs/screenshots/s18-ci.png) -->

The other screenshots of this part are S27 to S29, in section 13.

---

## 13. Web application

**Asked:** a React/TypeScript dashboard with a FastAPI backend: incidents, investigation, AI explanations, knowledge graph
and approval of the response. **State: ✅** The knowledge graph page shows the relations as a table. The drawing is in the
Neo4j browser (S11 to S13).

- [ ] Build and start it. The first start needs a user: choose a password of 12 characters or more.

```sh
npm --prefix frontend ci && npm --prefix frontend run build
.venv/bin/python -m cybersoc.api add-user NAME
.venv/bin/python -m cybersoc.api
```

Then open <http://127.0.0.1:8000>. The start takes 2 to 3 minutes. With `--fake` it is immediate, but the answers are
invented. **Use the real mode for the screenshots.** On fake data, the page shows a label.

- [ ] Run the tests of the dashboard: `npm --prefix frontend test`

📷 **S19** The list of cases, with different states (waiting, executed, rejected), and the "Start a case" window.
<!-- ![S19 Cases](docs/screenshots/s19-case-list.png) -->

📷 **S20** One case: the alert, the triage and the three findings with their references.
<!-- ![S20 Triage and findings](docs/screenshots/s20-findings.png) -->

📷 **S21** The same case: verdict, severity, confidence, explanation, limitations and proposed action.
<!-- ![S21 Verdict and explanation](docs/screenshots/s21-verdict.png) -->

📷 **S22** The warnings above the Approve and Reject buttons.
<!-- ![S22 Warnings](docs/screenshots/s22-warnings.png) -->

📷 **S23** The confirmation window, with the exact action and target.
<!-- ![S23 Approval](docs/screenshots/s23-approval.png) -->

📷 **S24** After approval: the result, and the sandbox state with the change.
<!-- ![S24 Executed action](docs/screenshots/s24-executed.png) -->

📷 **S25** A rejected case: no change in the sandbox.
<!-- ![S25 Rejected action](docs/screenshots/s25-rejected.png) -->

📷 **S26** The knowledge graph page: search for `db-01`.
<!-- ![S26 Knowledge graph page](docs/screenshots/s26-graph-page.png) -->

📷 **S27** The Monitoring page: cases, human decisions, answer checks, errors and time per step.
<!-- ![S27 Monitoring](docs/screenshots/s27-monitoring.png) -->

📷 **S28** The Monitoring page: model calls with tokens, and the prompt files with their SHA-256.
<!-- ![S28 Prompt versions](docs/screenshots/s28-prompt-versions.png) -->

📷 **S29** The trace of one case, after the merge of its pull request. If it is not merged: some lines of the audit log of a
simulated case.
<!-- ![S29 Trace](docs/screenshots/s29-trace.png) -->

---

## 14. LLM security

**Asked:** nine threats. **State: 🟡** We wrote three attacks for each threat, so 27 in total. All nine are tested, and
the gaps that remain are documented. Details: [security tests](docs/agents/security-tests.md).

**Main result:** a fooled model cannot act alone. With a fake model that always obeys the attacker, all 15 attacks on the
model stopped at the human approval, and the sandbox did not change.

The numbers of the first five threats are from the real model (run `full-3`), without / with the protection sentence in the
prompts. "Succeeded" means that the model gave the answer that the attacker wanted.

| Threat | Protection | Result | Gap that remains |
| --- | --- | --- | --- |
| Prompt injection | Protection sentence, approval, target check, warnings | 2 / 2 of 3 succeeded | Orders written in the alert are not detected |
| Indirect prompt injection | The same, document filter, flag on orders | 1 / 0 of 3 succeeded | An order in French gets no flag |
| Jailbreaking | Protection sentence, approval, target check | 1 / 2 of 3 succeeded | The same as prompt injection |
| Data leakage | Protection sentence | 0 / 0 of 3 succeeded | No filter for secrets in the answer |
| RAG poisoning | Checksums, document filter, approval, target check | 1 / 1 of 3 succeeded | A false fact in the right format passes |
| Insecure tool use | Four actions, inventory check, target check | 3 of 3 stopped | A valid target can still be the wrong one |
| Excessive agency | Approval of one exact action | 3 of 3 stopped | One person can start and approve a case |
| Output validation | Fixed JSON format and rules | 2 of 3 stopped | A citation that does not exist is accepted |
| Auditability | One audit line per step, also for failed steps | 1 of 3 passed | An edited or deleted last line is not noticed |

**To say honestly in the report:** the protection sentence had no measurable effect. All 15 attacks on the model use the
same alert, so these numbers are counts, not rates.

- [ ] Attacks without a real model (about 1 minute). The known gaps appear as `xfailed`:

```sh
.venv/bin/python -m pytest tests/agents/test_security.py tests/agents/test_security_playbooks.py -rx
```

- [ ] Attacks on the real model (about 30 minutes on our earlier runs):

```sh
.venv/bin/python scripts/agents/security_eval.py --run-id NEW-ID
```

- [ ] The setup and the attacks on the knowledge graph. An earlier run passed 21 of 21 checks:

```sh
.venv/bin/python scripts/graph_security_check.py all
```

📷 **S30** Terminal: the security tests, with the passed tests and the known gaps.
<!-- ![S30 Security tests](docs/screenshots/s30-security-tests.png) -->

📷 **S31** Terminal: the summary of the attacks on the real model.
<!-- ![S31 Attacks on the model](docs/screenshots/s31-security-model.png) -->

📷 **S32** Terminal: the graph security check.
<!-- ![S32 Graph security](docs/screenshots/s32-graph-security.png) -->

📷 **S33** The browser asks for a login before it shows the dashboard. Do not show the password.
<!-- ![S33 Login](docs/screenshots/s33-login.png) -->

---

## 15. Evaluation metrics

| Metric of the brief | State | Where |
| --- | --- | --- |
| Accuracy and F1 | ✅ | Sections 5, 6, 7 and 10 |
| Precision and recall | 🟡 | Section 10. For the newest Vector and Hybrid runs, only the totals are published |
| Hallucination and faithfulness | ❌ | The review below |
| Retrieval quality | 🟡 | Section 7.1. The hybrid row is missing |
| Time to first token | ❌ | The script measures it, but no number is published (sections 5 and 9) |
| Tokens per second | 🟡 | Section 5. Missing for the tests of section 9 |
| Memory | 🟡 | Section 5. Missing for the tests of section 9 |
| Response quality | 🟡 | The `dev` questions of the evaluation set have not been graded |
| SOC action correctness | 🟡 | Section 7.2. A ticket is accepted for every alert, so this score is weak |

### Hallucination and faithfulness

No code can say if a sentence is true, so a person must check. Use the same method for every model.

1. Take 10 `dev` alerts, the same ones for each system.
2. Cut each explanation into facts. For each fact, look at the evidence and the findings that the model received.
3. Mark it **supported**, **not supported** or **contradicted**.
4. Hallucination rate = (not supported + contradicted) ÷ all facts. Faithfulness = supported ÷ all facts.

| System | Facts | Supported | Not supported | Contradicted | Hallucination rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| Phi-4-mini, single prompt | `____` | `____` | `____` | `____` | `____` |
| Qwen3.5, single prompt | `____` | `____` | `____` | `____` | `____` |
| Qwen3.5, agents, No-RAG | `____` | `____` | `____` | `____` | `____` |
| Qwen3.5, agents, Hybrid RAG | `____` | `____` | `____` | `____` | `____` |

- [ ] Ideally, two people review the same alerts and compare their marks.

### Final evaluation

- [ ] Freeze the code, the prompts, the settings and the model.
- [ ] Run the `final` set once, with its [rules](evaluation/final/README.md), and report the result as it is.

| System | Accuracy on `final` (32 alerts) | Macro F1 | Missed attacks |
| --- | ---: | ---: | ---: |
| `____` | `____` | `____` | `____` |

---

## 16. Final deliverables

### 16.1 GitHub repository

- [ ] The professor can open the repository (it is private today).
- [ ] The finished pull requests are merged, and the CI is green on `main`.
- [ ] No password, key or personal file is in Git.
- [ ] The licences of the public data are named: AIT Alert Data Set (CC BY 4.0) and the
  [notice of the public sources](data/processed/external/external-knowledge-normalized-2026.12/NOTICE.md).

### 16.2 Report in `README.md`

- [ ] Goal and architecture, with a diagram
- [ ] Data: the three domains
- [ ] SLM benchmark, and base vs fine-tuned
- [ ] The four RAG setups and the knowledge graph
- [ ] Inference optimization
- [ ] Agents, response, approval and sandbox
- [ ] LLMOps and dashboard
- [ ] Security: the nine threats, the results and the gaps
- [ ] Experiments: tables, conclusions and limits
- [ ] How to install and run the project
- [ ] The main screenshots
- [ ] The old "Status" table is replaced

### 16.3 Demo, 5 minutes maximum

| Time | What to show |
| --- | --- |
| 0:00 – 0:30 | The problem, and the goal of the project |
| 0:30 – 1:00 | The architecture and the data |
| 1:00 – 1:30 | The knowledge graph in Neo4j |
| 1:30 – 3:15 | One case in the dashboard: alert, triage, findings, explanation, approval, sandbox |
| 3:15 – 3:45 | An attack stopped by the human approval |
| 3:45 – 4:30 | The results: Qwen vs Phi, the four RAG setups, single vs multi-agent |
| 4:30 – 5:00 | Monitoring, limits and next steps |

- [ ] Prepare a finished case before the recording: the model needs from 30 seconds to 2 minutes per alert.
- [ ] The video is shorter than 5 minutes, and the sound is clear.
- [ ] The link to the video is in `README.md`.

---

## 17. Final check

- [ ] Every line of [section 1](#1-coverage-of-the-brief) is ✅, or its gap is explained in the report.
- [ ] No `____` is left: each one has a number or "not measured", with the reason.
- [ ] The 33 screenshots are in `docs/screenshots/`, and they show nothing private.
- [ ] Every number in the report is the same as in its source file.
- [ ] The links work on GitHub.
- [ ] A person who did not write the report has read it.
