# Results of the agents

Every test of the agents on the same 30 alerts, oldest first. Each new version is compared with the
ones before it. How to run a test: [scripts/agents/README.md](../../scripts/agents/README.md).

**Development results, N=30 `dev` alerts** ([evaluation/README.md](../../evaluation/README.md)). One alert is
worth 3.3 points, so a difference of one or two alerts proves nothing. `check` and `final` were not used.

## Test 1: baseline, 2026-12-29

The agents as they are on `main` (`be1cce4`), with the real Qwen. No agent code or prompt was changed.

**The agents do not beat a single prompt.** One prompt without search gets 19/30, the agents with search
get 15/30. The gap is 4 alerts and one run each, so it is a sign, not a proof.

| Metric | Single prompt, no search | Agents, no search | Agents with search |
| --- | ---: | ---: | ---: |
| Accuracy | **19/30 (63%)** | 17/30 (57%) | 15/30 (50%) |
| Macro F1 | **0.657** | 0.560 | 0.496 |
| Recall `true_positive` | 5/8 (63%) | 5/8 (63%) | 4/8 (50%) |
| Recall `benign_positive` | 5/7 (71%) | 4/7 (57%) | 4/7 (57%) |
| Recall `false_positive` | 2/4 (50%) | 2/4 (50%) | 2/4 (50%) |
| Recall `undetermined` | 7/11 (64%) | 6/11 (55%) | 5/11 (45%) |
| Missed attacks | 3/8 | 3/8 | 4/8 |
| Usable final answers | 29/30 | 29/30 | 29/30 |
| Wrong answers with high confidence | 6 | 9 | 12 |
| Explanations with no citation | 5 | 8 | 7 |
| Citations of an id that does not exist | 0 | 0 | 0 |
| Model calls per alert | 1.0 | 2.0 | 2.9 |
| Tokens per alert | 1,642 | 2,946 | 4,529 |
| Seconds per alert | 28.7 | 59.7 | 108.8 |

Always answering `undetermined` would give 11/30, with a macro F1 of 0.134. Ahmed's `score.py` gives the
same accuracy, macro F1 and missed attacks.

### By origin of the alert

| Group | Single prompt | Agents, no search | Agents with search |
| --- | ---: | ---: | ---: |
| `AVE`, written for evaluation (12) | 10/12 | 7/12 | 7/12 |
| `INV`, past cases (18) | 9/18 | 10/18 | 8/18 |

The `AVE` scores are optimistic: errors on these 12 alerts motivated the decision rules that all our prompts
share ([docs/slm/results.md](../slm/results.md)). The `INV` scores are the more honest ones.

### Confusion matrix, agents with search

Rows are correct verdicts, columns are answers.

| | true | benign | false | undetermined | no answer |
| --- | ---: | ---: | ---: | ---: | ---: |
| **true_positive** | 4 | 0 | 2 | 1 | 1 |
| **benign_positive** | 0 | 4 | 3 | 0 | 0 |
| **false_positive** | 1 | 0 | 2 | 1 | 0 |
| **undetermined** | 2 | 4 | 0 | 5 | 0 |

### What went wrong, agents with search

One main cause per wrong answer, found by reading the audit log of all three runs. One reviewer (Claude) did
this, so check a sample before relying on it.

| Main cause | Alerts | Which |
| --- | ---: | --- |
| Response repeats the opinion of Triage | 6 | `AVE-AI-003`, `AVE-AI-004`, `INV-0029`, `INV-0032`, `INV-0161`, `INV-0191` |
| A finding misleads Response | 3 | `AVE-AI-001`, `AVE-AI-006`, `INV-0207` |
| Qwen misreads or guesses, with no clear outside cause | 3 | `AVE-AI-009`, `INV-0067`, `INV-0220` |
| The explanation contradicts the verdict | 2 | `INV-0023`, `INV-0047` |
| The Response prompt is too long | 1 | `INV-0137` |

- **Triage opinion.** Triage writes "the alert is a false positive" when it means "harmless", and Response
  then answers `false_positive` instead of `benign_positive` (`AVE-AI-004`, `INV-0029`). The single prompt has
  no Triage and is right on `AVE-AI-003`, `AVE-AI-004` and `INV-0029`. For the other three alerts the cause is
  probable, not shown: the single prompt is wrong there too.
- **Findings.** On `INV-0207`, RAG names a "Managed package scan playbook" that does not exist: its passages
  were only past alerts, shown without their record type. Response cites it. Without search it was right. On `AVE-AI-006`, Response cites the
  list of malware as support and proposes to isolate a healthy server. On `AVE-AI-001`, the graph gives the
  owner of the server, not the account of the person named in the evidence.
- **Contradiction.** On `INV-0047`, the explanation says "expected maintenance rather than an attack" and the
  verdict is `true_positive`. The model writes the verdict before the explanation.
- **Prompt size.** `INV-0137` has 16 evidence items. Its Response prompt has 3,789 tokens, and our limit is
  3,584 (4,096 context minus 512 for the answer). Without that limit it might have been answered.
- **Usernames.** Both runs without search saw the attack of `AVE-AI-001`, but gave a target that is not a
  valid username, so the whole answer was rejected.
- **Effect of search on the agents:** it fixed 1 alert (`INV-0064`) and broke 3 (`INV-0137`, `INV-0161`,
  `INV-0207`).

### Not seen here

Every rejected agent answer of Oussama's run (`feature/w3-slm-benchmark`) gave a severity to an alert that was
not `true_positive`. This happened 0 times here. His alerts, model file and context size (8,192) differ, so his
4/20 and these numbers cannot be compared.

### Leak protection

Every search result passes through Ahmed's leak filter before a model sees it. On the 18 `INV` alerts it hid
136 of 360 vector results and 61 of 360 graph results. The older check then found 0 leaks. After the filter, 4
`INV` alerts have no document left for RAG: `INV-0047`, `INV-0050`, `INV-0161` and `INV-0191`.

### Limits of this test

- **The run with search is made of three parts.** Linux killed Ollama (out of memory) at alert 23, so the
  last 8 alerts failed. They were run again with the same code, model and settings. That run stopped at
  `INV-0137` (prompt too long), and a third one answered the last 5. `INV-0137` counts as wrong.
- One run per setup, so stability was not measured.
- The best action is `open_ticket` for 29 of the 30 alerts. This set cannot show whether the agents choose
  containment well.
- Single and agents differ in more than the number of calls: their prompts are not identical.

### Settings

`qwen3.5:4b-q4_K_M` (`d8b0f5e9760c`), Ollama 0.40.21, CPU only, 14 GB RAM, context 4,096, temperature 0, seed 42,
512 answer tokens. Prompts `single-v1`, `triage-v2`, `rag-v1`, `response-v2`. The evaluation code had uncommitted
changes (the leak filter). Raw files, ignored by Git: `artifacts/agents/eval/base-single-none`, `base-multi-none`
and `base-multi-both-joined`.
