# Evaluation

Everything needed to measure Vector, Graph and Hybrid search, generation and the agents on the same
cases. Version 1.1.0, frozen on 2026-12-29.

## Start in 5 minutes

Install the project first ([Quick start](../README.md#quick-start)). Run every command from the
repository root, with the virtual environment active (`source .venv/bin/activate`).

```sh
python evaluation/tools/verify.py                                            # 1. the files are intact
python evaluation/tools/export.py dev retrieval artifacts/my-run/cases.jsonl # 2. get your cases
#                                                                              3. run your system on them
python evaluation/tools/leak_filter.py outputs.jsonl clean.jsonl             # 4. hide leaked answers
python evaluation/tools/score.py dev retrieval clean.jsonl                   # 5. get your score
```

To see a score before you have a system, use an example file:

```sh
python evaluation/tools/score.py dev retrieval evaluation/examples/retrieval.jsonl
```

It holds only 2 of the 52 cases, so the score is low: a missing case counts as wrong.

## The four sets

| Set | When to use it | What you may look at |
| --- | --- | --- |
| `dev` | Every day, to find and fix problems | Everything |
| `check` | Only to confirm a fix that already works on `dev` | The scores, never single cases or answers |
| `final` | Once per system, when everything is frozen | Nothing before the end. [It is not in Git](final/README.md) |
| `training` | Fine-tuning only | Everything |

Why not one set? A system tuned on a set gets good at that set. `check` shows whether a fix also works
on other cases, and `final` gives the honest number for the report.

## Your part

| You work on | `export.py` layer | `score.py` layer | `dev` | `check` | `final` |
| --- | --- | --- | --- | --- | --- |
| Vector, Graph or Hybrid search | `retrieval` | `retrieval` | 52 | 30 | 22 |
| Generation | `generation` | `alerts` and `questions` | 30 alerts, 10 questions | 20 alerts, 10 questions | 32 alerts, 10 questions |
| Agents | `agents` | `alerts` | 30 | 20 | 32 |
| Fine-tuning | - | - | - | - | - |

### Search

1. Export the `retrieval` cases. Build each request with
   `cybersoc.benchmark.cases.build_request(case_id, input, k)`, so that every system gets the same query and date.
2. Save the ranked records of each case ([example](examples/retrieval.jsonl)).
3. Apply the leak filter, then score.

The filter removes some results. To still have 20, ask for more (for example `k=50`), filter, and
keep the first 20. Do the same for every system that you compare.

**Score to beat on `dev`**, Vector RAG with 20 results per request:

| | Recall@5 | Recall@10 | Recall@20 | MRR |
| --- | --- | --- | --- | --- |
| Published, without the filter | 59.06% | 73.42% | 84.56% | 0.628 |
| **With the filter: compare with this one** | 60.03% | 76.30% | 84.56% | 0.628 |

The filter also hides 2 of the correct `dev` records, because they belong to the alert's own past case
(`AVX-AI-010` and `AVX-AI-011`). The highest possible Recall@20 on `dev` is therefore 98.1%, for every system.

### Generation

1. Export the `generation` cases. If the model gets search results, filter them **before** the model sees them:

   ```python
   import sys
   sys.path.insert(0, "evaluation/tools")
   from leak_filter import LeakFilter

   allowed = LeakFilter().clean(case_id, records)  # each record: (dataset, version, record_id)
   ```

2. Save the alert answers ([example](examples/alerts.jsonl)) and score them with `alerts`.
3. A person grades the question answers, then `questions` counts the grades. See [Grade the questions](#grade-the-questions).

### Agents

Export the `agents` cases. The file is already in the format of `scripts/agents/evaluate.py run --cases`, so
skip its `convert` step. Save the verdict, action and target of each case
([example](examples/alerts.jsonl)), then score with `alerts`.

### Fine-tuning

Use only the 88 cases listed in [`training/cases.json`](training/cases.json). Build them, then check that you
have the official files:

```sh
python scripts/slm/build_practice_split.py
sha256sum -c evaluation/training/practice-split.sha256
```

Every line must say `OK`. The same command also writes `validation` files, which are the 20 `check` alerts,
and `test` files, which are 20 of the `final` alerts. Never train or tune on them.

## Output formats

One JSON object per line. Copy the [examples](examples/).

| Layer | Fields |
| --- | --- |
| `retrieval` | `case_id`, `ranked`: list of `[dataset, version, record_id]`, best first |
| `alerts` | `case_id`, `classification`, `action`, `target` (`null` for a ticket) |
| `questions` | `case_id`, `facts`: one `true` or `false` per required fact |

- `classification`: `true_positive`, `benign_positive`, `false_positive` or `undetermined`.
- `action`: `open_ticket`, `block_ip`, `isolate_host` or `disable_user`. The target is an IP address, a
  full host name (`ws-01.astervale.example`) or a username (`omar.tazi`).

## Grade the questions

1. Find the question in `answers.json` of the set. Its `facts` list what a good answer must say.
2. For each fact marked `required`, in the same order: `true` if the answer says it, in any words, and `false` if it
   is missing or wrong. Skip the facts marked `optional`.
3. Write one line per question ([example](examples/questions.jsonl)).

Hide which system wrote each answer. For `check`, the grader must be someone who does not tune that
system, and gives the team only the scores.

## Read the scores

| Score | Meaning |
| --- | --- |
| `recall_at_20` | Share of the needed records found in the first 20 results. The main search score |
| `mrr` | How high the first correct record is: 1 means always first |
| `cases_with_hidden_records` | Must be 0. If not, answers leaked: use the filter |
| `macro_f1` | Verdict quality, with equal weight for the four verdicts. The main alert score |
| `accuracy` | Share of correct verdicts |
| `missed_attacks` | Real attacks not called `true_positive`: lower is better |
| `acceptable_action`, `best_action` | Weak scores, see [Limits](#limits) |
| `facts_found` | Average share of required facts in the question answers |

## Rules

1. **Never tune on `check` or `final`.** Do not use them for prompts, examples, settings or training.
2. **Always hide leaked answers.** Many alerts are real past cases, and their conclusions are in the corpus.
3. **Never give `answers.json` to a search system or a model.** Tell your AI assistant not to open `check/` and `final/`.
4. **Compare systems on the same cases, model and settings.** One alert of 20 is 5 points, so a difference
   of one or two cases proves nothing.
5. **Never edit a set.** If you find a mistake, tell the team: it needs a new version.

## Limits

- **Actions:** a ticket is accepted for every alert of every set, and it is the only correct action for all
  20 `check` alerts. A high action score does not prove that an agent chooses containment well.
- **Records to find:** the lists may be incomplete, and their length differs between sets. Compare
  systems on one set, never two sets.
- **Earlier use:** the 20 `check` alerts were used to choose prompts, and 20 of the `final` alerts once, to
  compare Qwen and Phi. The other 12 alerts and the 10 questions of `final` are new.
- **Origin:** 12 of the `final` alerts, the `check` and `final` questions, their lists of records and the
  accepted actions were written for this project. They do not come from real incidents. They were then
  reviewed and corrected.

## If something goes wrong

| Message | What to do |
| --- | --- |
| `changed: ...` | Someone edited a frozen file. Run `git restore evaluation` |
| `line N needs case_id and ...` | The output format is wrong: compare with [examples](examples/) |
| `not in this set and layer` | You ran another set or layer: export the cases again |
| `WARNING: these outputs hold records that reveal answers` | Run `leak_filter.py` first |
| `No module named 'cybersoc'` | Install the project and activate the virtual environment |
| `final/... is not here` | Normal: see [final](final/README.md) |

## Files

| File | Content |
| --- | --- |
| `dev/`, `check/` | `inputs.json` (what a system may see) and `answers.json` (what it may never see) |
| `training/` | The 88 case IDs for fine-tuning, and the checksums of the official split |
| `leak-filter.json` | The records to hide for each alert, without any verdict |
| `manifest.json` | The version, the cases of each layer and the checksums |
| `tools/` | `verify.py`, `export.py`, `leak_filter.py`, `score.py` |
| `tests/` | Run them with `python -m pytest evaluation/tests` |

`dev` holds copies of the original [internal](../data/evaluation/internal/README.md) and
[representative](../data/evaluation/representative/README.md) cases. A test checks that they are the same.
