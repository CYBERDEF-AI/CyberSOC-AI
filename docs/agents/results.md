# Results of the agents

Every test of the agents on the same 30 alerts, oldest first. Each new version is compared with the
ones before it. How to run a test: [scripts/agents/README.md](../../scripts/agents/README.md).

**Development results, N=30 `dev` alerts** ([evaluation/README.md](../../evaluation/README.md)). One alert is
worth 3.3 points, so a difference of one or two alerts proves nothing. `check` and `final` were not used.

## Newer results

The tests below end with the first fine-tuned model. Two later experiments on the same 30 alerts have their own pages.
Each setup ran once. Compare only the two rows of one experiment, because the code and the use of the GPU differ.

| Experiment | Setup | Correct | Macro F1 | Missed attacks | Seconds per alert |
| --- | --- | ---: | ---: | ---: | ---: |
| [Vector or hybrid search](benchmark-results/main-base-d60d50e/README.md), same document filter | Vector | 19/30 | 0.617 | 3/8 | 52.0 |
| | Hybrid | 17/30 | 0.566 | 3/8 | 32.4 |
| [Normal or new fine-tuned model](../benchmark/results/roles-v3-dev-hybrid-20270101-1/README.md), hybrid search | Normal Qwen | 16/30 | 0.538 | 3/8 | 29.8 |
| | Fine-tuned Qwen (`roles-v3`) | 19/30 | 0.657 | 5/8 | 18.0 |

The normal model stays the default, because it misses fewer attacks.

## The historical reference: the first search

**`gpu-multi-both`: the agents with the first version of the search, run on a GPU.** It uses the default prompts
`triage-v2` and `response-v4`. The hybrid search was first compared with this run, and got 16/30: see
[test 8](#test-8-the-agents-with-the-hybrid-search). The application now uses the hybrid search.

| Metric | Reference | Goal set for the next search |
| --- | ---: | --- |
| Accuracy | **15/30 (50%)** | first 19/30 (the agents without search), then more than 20/30 (one prompt) |
| Macro F1 | **0.479** | first 0.616, then more than 0.673 |
| Missed attacks | **4/8** | 3/8 or less |
| Wrong answers with high confidence | **11** | 9 or less |
| Usable final answers | **29/30** | 30/30 |
| Seconds per alert | **32.7** | |

The 15 wrong alerts of the reference:

| Correct verdict | Alerts, with the answer of the reference |
| --- | --- |
| `true_positive` | `AVE-AI-009` (benign), `INV-0064` (undetermined), `INV-0137` (prompt too long), `INV-0161` (false) |
| `benign_positive` | `INV-0032` (true) |
| `false_positive` | `AVE-AI-002` (benign), `AVE-AI-006` (true), `INV-0067` (undetermined) |
| `undetermined` | `AVE-AI-003` (benign), `INV-0023` (true), `INV-0047` (true), `INV-0086` (true), `INV-0191` (benign), `INV-0207` (true), `INV-0220` (benign) |

**The first search caused four of these errors:** `AVE-AI-002`, `INV-0086`, `INV-0137` and `INV-0207`. The agents are
right on them without search. The causes are in [test 7](#test-7-the-agents-with-the-first-search-on-two-pcs).

Two rules to compare a new run with this reference, with the same model, prompts and settings:

1. **Run it on the same GPU computer.** Another PC gives other answers (13/30 on the laptop).
2. **Run it once.** To be sure, run it a second time: the answers with search are not fully stable.

Do not run `gpu_run.py` again: it would replace the reference files.

```sh
# 1. The alerts, and their verdicts for the scoring (once)
python evaluation/tools/export.py dev agents artifacts/agents/cases/dev.jsonl
python scripts/agents/evaluate.py verdicts --answers evaluation/dev/answers.json \
    --out artifacts/agents/cases/dev.verdicts.jsonl

# 2. The new search (a new name for each run)
python scripts/agents/evaluate.py run --cases artifacts/agents/cases/dev.jsonl --mode multi \
    --search both --config configs/agents-dev.yaml --run-id my-run-1

# 3. The score of both, side by side
mkdir -p artifacts/agents/eval/gpu-multi-both
cp docs/agents/gpu-run/gpu-multi-both/* artifacts/agents/eval/gpu-multi-both/
for R in gpu-multi-both my-run-1; do
  python scripts/agents/evaluate.py score --run-id $R --verdicts artifacts/agents/cases/dev.verdicts.jsonl
done
python scripts/agents/evaluate.py compare --run-ids gpu-multi-both my-run-1
```

## Test 1: baseline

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

Always answering `undetermined` would give 11/30, with a macro F1 of 0.134. The official `score.py` gives the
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

One main cause per wrong answer, found by reading the audit log of all three runs. An AI assistant did
this review alone, so check a sample before relying on it.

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

Every rejected agent answer of the earlier GPU run (`feature/w3-slm-benchmark`) gave a severity to an alert that was
not `true_positive`. This happened 0 times here. The alerts, model file and context size (8,192) of that run differ, so its
4/20 and these numbers cannot be compared.

### Leak protection

Every search result passes through the leak filter before a model sees it. On the 18 `INV` alerts it hid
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

## Test 2: Response no longer sees the opinion of Triage

**One change:** the prompt `response-v4` shows Response only the technique and the priority of Triage, not its
`suspicious` answer or its reasoning. It also says that the triage suggestion is not evidence. The decision rules
are the same as in `response-v2`. Agents without search, same 30 alerts, model and settings.

**Small gain, not a proof:** 18/30 instead of 17/30. Two of the three expected alerts were repaired. The agents are
still behind the single prompt.

| Metric | Single prompt | Agents, `response-v2` (test 1) | Agents, `response-v4` |
| --- | ---: | ---: | ---: |
| Accuracy | **19/30 (63%)** | 17/30 (57%) | 18/30 (60%) |
| Macro F1 | **0.657** | 0.560 | 0.594 |
| Recall `true_positive` | 5/8 (63%) | 5/8 (63%) | 4/8 (50%) |
| Recall `benign_positive` | 5/7 (71%) | 4/7 (57%) | **6/7 (86%)** |
| Recall `false_positive` | 2/4 (50%) | 2/4 (50%) | 2/4 (50%) |
| Recall `undetermined` | 7/11 (64%) | 6/11 (55%) | 6/11 (55%) |
| Missed attacks | 3/8 | 3/8 | 4/8 |
| Usable final answers | 29/30 | 29/30 | 29/30 |
| Wrong answers with high confidence | 6 | 9 | 9 |
| Explanations with no citation | 5 | 8 | 9 |
| Seconds per alert | 28.7 | 59.7 | 55.3 |

- **Repaired:** `AVE-AI-004` and `INV-0029`, `false_positive` to `benign_positive`, as expected.
- **Not repaired:** `AVE-AI-003`. Response reaches the same wrong answer alone, so Triage was not its cause.
- **Lost:** `INV-0161`, an attack. In test 1 the verdict was right, but its explanation called the event "a known,
  non-malicious condition", so it was right by luck.
- **Correction of test 1:** the opinion of Triage was named as the main cause of 6 errors. This test confirms it for
  2 of them. The other 4 (`AVE-AI-003`, `INV-0032`, `INV-0161`, `INV-0191`) stay wrong without it, so Response makes
  these errors itself. Test 1 counted the run with search, this one is without search.
- **Still there:** the explanation says "legitimate" or "authorized" but the verdict is `true_positive` on `INV-0023`,
  `INV-0047` and `INV-0191`. The username of `AVE-AI-001` is still rejected.
- The answers of Triage were identical in both runs, so the difference comes only from Response.

Raw files: `artifacts/agents/eval/a1-multi-none`. The default of the agents is still `response-v2`.

## Test 3: new Triage prompt

**One change:** the prompt `triage-v4` rewrites three rules of `triage-v2`: when to say `suspicious`, when to give no
technique, and no verdict words in the reasoning. Only Triage ran, not the full agents, on the same 30 alerts, model
and settings.

**It failed, so `triage-v4` is not used.** Triage misses two more attacks, and most harmless alerts still get a
technique.

| Metric | `triage-v2` | `triage-v4` | Goal |
| --- | ---: | ---: | --- |
| Attacks marked suspicious | **7/8** | 5/8 | 7 or 8 |
| `undetermined` marked suspicious | 5/11 | 6/11 | higher |
| `benign_positive` marked suspicious | 0/7 | 0/7 | 0 |
| `false_positive` marked suspicious | 1/4 | 1/4 | 0 |
| No technique, when not suspicious | 0/17 | 5/18 | all |
| Reasoning with "false positive", "true positive" or "benign" | 7/30 | 4/30 | 0 |
| Valid answers | 30/30 | 30/30 | 30/30 |

- **Lost:** the attacks `INV-0123` and `INV-0137`. Both have repeated denied access by an identity that is not approved.
  Triage now calls this "a scheduled housekeeping task" and "part of the normal workflow", with a low priority.
- **Still missed:** the attack `INV-0161`.
- **Gained:** `AVE-AI-003`, now suspicious because information is missing.
- **Probable cause:** the new rule asks whether the evidence explains the alert. Qwen accepts the first harmless
  explanation and repeats the words of the prompt ("No hostile behavior or missing information is present").
- **Limit:** one run, 30 alerts. The effect on the final verdict was not measured.

`triage-v4` was removed from the code. Raw file: `artifacts/agents/triage/dev-v4/results.jsonl`. The default of the
agents is still `triage-v2`.

## Test 4: Response explains first

**Two changes, tested together** against test 2:

1. The prompt `response-v5`: as `response-v4`, but the explanation comes before the verdict, and an unknown IP address,
   hostname or username means `open_ticket`.
2. A rule in Python: when Triage says "not suspicious", its technique is removed. This changed the technique to none on
   17 of the 30 alerts. The other answers of Triage were identical to test 2.

**It failed: 13/30 instead of 18/30.** `response-v5` was removed from the code. The technique rule is still there, but
its own effect is not known yet.

| Metric | Single prompt | Agents, `response-v4` (test 2) | Agents, `response-v5` and the rule |
| --- | ---: | ---: | ---: |
| Accuracy | **19/30 (63%)** | 18/30 (60%) | 13/30 (43%) |
| Macro F1 | **0.657** | 0.594 | 0.430 |
| Recall `true_positive` | 5/8 (63%) | 4/8 (50%) | 1/8 (13%) |
| Recall `benign_positive` | 5/7 (71%) | 6/7 (86%) | 5/7 (71%) |
| Recall `false_positive` | 2/4 (50%) | 2/4 (50%) | 4/4 (100%) |
| Recall `undetermined` | 7/11 (64%) | 6/11 (55%) | 3/11 (27%) |
| Missed attacks | 3/8 | 4/8 | 7/8 |
| Usable final answers | 29/30 | 29/30 | 29/30 |
| Wrong answers with high confidence | 6 | 9 | 13 |
| Explanations with no citation | 5 | 9 | 14 |
| Seconds per alert | 28.7 | 55.3 | 54.0 |

- **Lost (7):** `AVE-AI-004`, `AVE-AI-005`, `INV-0033`, `INV-0050`, `INV-0086`, `INV-0137`, `INV-0207`.
- **Gained (2):** `AVE-AI-006`, `INV-0067`.
- **Cause of 5 of the 7 losses: the new prompt.** On `AVE-AI-005`, `INV-0033`, `INV-0050`, `INV-0137` and `INV-0207`
  the technique did not change, so only the prompt was different. On `AVE-AI-004` and `INV-0086` both changed, so the
  cause is not known.
- **Probable reason:** when Qwen explains first, it writes a harmless story and then follows it. It answered
  `benign_positive` 15 times instead of 8. On `INV-0033`, an attack, it says the last sign-in was accepted, so
  everything is normal.
- **The username rule did not work.** `AVE-AI-001` still gives "Nadia Benali" as username, so its answer is rejected.
- **The contradictions are gone, with no gain.** `INV-0023`, `INV-0047` and `INV-0191` now say `benign_positive`, which
  agrees with their explanation, but the correct verdict is `undetermined`.

Raw files: `artifacts/agents/eval/b-multi-none`. The default of the agents is still `response-v2`.

## Test 5: the technique rule alone

**One change** against test 2: the Python rule of test 4 (not suspicious means no technique), with `response-v4`.

**No effect on the score: 18/30, the same verdict on all 30 alerts.** Macro F1 0.594 and missed attacks 4/8 are the
same as in test 2. Explanations with no citation went from 9 to 12.

- **The rule stays.** It does not improve the verdicts, but it stops giving an attack technique to 17 alerts that Triage
  calls harmless. With search, threat intel will no longer look up these techniques. That effect is not measured yet.
- **Test 4 is now clear.** With the rule alone, `AVE-AI-004` and `INV-0086` are still right. So `response-v5` lost them,
  alone or together with the rule, and the rule alone does not explain any of the 7 losses.
- **Stability.** On the 13 alerts with the same input, the verdict, confidence and action were the same in both runs,
  but 11 explanations were worded differently and one severity changed. So the text is not fully repeatable, even with
  temperature 0 and a fixed seed.

**`response-v4` is now the default of the agents.** After this test, one line break moved in its introduction, with the
same words, so that the security tests find their protection sentence. The new layout has not been run with Qwen yet.

Raw files: `artifacts/agents/eval/a1-rule-multi-none`.

## Test 6: an invalid target no longer loses the verdict

**One change** against test 5, in Python (`ResponseAnswer` in `src/cybersoc/agents/state.py`). When the model answers
`true_positive` with a target that its action cannot take, the verdict is kept, the action becomes `open_ticket`, and a
limitation says what the model proposed. Before, the whole answer was refused. Every other rule still refuses it. This
is one exception to "no repair of a model answer": it can only replace an action with a ticket.

The single prompt lost `AVE-AI-001` for the same reason, so the rule is used for both.

**It works as expected: 19/30 for the agents, and 20/30 for the single prompt.** The gap between them does not change.

| Metric | Single prompt, test 1 | Single prompt with the rule | Agents, test 5 | Agents with the rule |
| --- | ---: | ---: | ---: | ---: |
| Accuracy | 19/30 (63%) | **20/30 (67%)** | 18/30 (60%) | 19/30 (63%) |
| Macro F1 | 0.657 | **0.676** | 0.594 | 0.613 |
| Missed attacks | 3/8 | **2/8** | 4/8 | 3/8 |
| Usable final answers | 29/30 | 30/30 | 29/30 | 30/30 |

- **Repaired:** `AVE-AI-001`, for both. The limitation says: "The model proposed disable_user on 'Nadia Benali', but
  disable_user needs a username as target."
- **How the second column was made:** only `AVE-AI-001` was run again with the single prompt. The other 29 answers come
  from test 1: they were valid, so the rule does not change them.
- **One other verdict changed, without effect:** `INV-0023`, from `true_positive` to `benign_positive`. Both are wrong.
  Its input is the same, except for the line break that moved in `response-v4` after test 5.
- Wrong answers with high confidence: still 9 for the agents.

Raw files: `artifacts/agents/eval/target-multi-none` and `target-single-none-first1`.

## Test 7: the agents with the first search, on two PCs

The defaults after test 6 (`triage-v2`, `response-v4`, the two Python rules), with the first version of RAG, graph and
threat intelligence. The three setups ran on a PC with a GPU, and the search setup ran again on a laptop (CPU). The model
file, prompts, alerts and search versions are the same: the `settings.json` files were compared.

**The first search makes the agents worse.** They go from 19/30 to 15/30 on the GPU, and to 13/30 on the CPU. The
single prompt stays the best, with 20/30.

| Metric | Single prompt, GPU | Agents, no search, GPU | Agents with search, GPU | Agents with search, CPU |
| --- | ---: | ---: | ---: | ---: |
| Accuracy | **20/30 (67%)** | 19/30 (63%) | 15/30 (50%) | 13/30 (43%) |
| Macro F1 | **0.673** | 0.616 | 0.479 | 0.416 |
| Recall `true_positive` | 5/8 (63%) | 5/8 (63%) | 4/8 (50%) | 3/8 (38%) |
| Recall `benign_positive` | 6/7 (86%) | 6/7 (86%) | 6/7 (86%) | 5/7 (71%) |
| Recall `false_positive` | 2/4 (50%) | 2/4 (50%) | 1/4 (25%) | 1/4 (25%) |
| Recall `undetermined` | 7/11 (64%) | 6/11 (55%) | 4/11 (36%) | 4/11 (36%) |
| Missed attacks | 3/8 | 3/8 | 4/8 | 5/8 |
| Usable final answers | 30/30 | 30/30 | 29/30 | 29/30 |
| Wrong answers with high confidence | 6 | 9 | 11 | 14 |
| Seconds per alert | 9.2 | 15.4 | 32.7 | 102.2 |

- **Search repaired no alert on either PC.** It lost 4 on the GPU, and 6 on the CPU (compared with test 6).
- **Lost on both PCs:**
  - `INV-0086`: RAG presents "Service state near maintenance", the title of old alerts, as a playbook that requires a
    ticket number. Response cites this rule and answers `true_positive`.
  - `INV-0207`: RAG presents "Managed package scan", also a title of old alerts, as a playbook. The GPU run answers
    `true_positive` and proposes to isolate the domain controller. The CPU run answers `benign_positive`.
  - `AVE-AI-002`: the graph says that Adam El Fassi has access to PostgreSQL. The GPU answer gives this access to Salma
    Idrissi, and calls the alert benign.
  - `INV-0137`: the Response prompt is too long, 3,714 and 3,744 tokens for a limit of 3,584.
- **Lost on the CPU only:** `AVE-AI-001` and `INV-0179`.
- **Search makes the answers less stable.** Without search, the two PCs give the same verdict on 29 alerts of 30. With
  search, on 25. The graph finding was the same for all 30 alerts, but the RAG summary, which Qwen writes, was the same
  for only 9.
- **The technique rule of test 5 works with search:** threat intelligence now has nothing to say on 17 alerts. This did
  not improve the verdicts.
- **Memory:** no crash. The cache of Ollama is limited to 1 GB (`LLAMA_ARG_CACHE_RAM=1024`).

**This was the score to beat for the hybrid search: 15/30 on the GPU, 13/30 on the CPU.** One run per setup, so a small
difference proves nothing. Compare runs from the same PC.

Raw files: `docs/agents/gpu-run/` (GPU) and `artifacts/agents/eval/v4-multi-both` (CPU).

## Test 8: the agents with the hybrid search

The same agents (`triage-v2`, `response-v4`) with the new hybrid search. Three helpers changed together: RAG joins the vector
and graph results and keeps only the rules of policies and playbooks (`rag-v2`), the graph keeps only facts about the
hosts and people of the alert, and threat intelligence searches less often. Details: [notes-investigation.md](notes-investigation.md).
It ran once (`hybrid-1`, commit `91e1fc2`) on the same GPU PC, with the same model file, alerts and context as the reference.

**The hybrid search is one alert better than the first one, 16/30 against 15/30. This is too small to prove an improvement.** The
agents are still better without search (19/30), and the single prompt stays the best (20/30).

| Metric | First search (reference) | Hybrid search | Agents, no search | Single prompt |
| --- | ---: | ---: | ---: | ---: |
| Accuracy | 15/30 (50%) | 16/30 (53%) | 19/30 (63%) | **20/30 (67%)** |
| Macro F1 | 0.479 | 0.538 | 0.616 | **0.673** |
| Missed attacks | 4/8 | 3/8 | 3/8 | 3/8 |
| Acceptable action | 24/30 | 26/30 | 27/30 | 27/30 |
| Best action | 23/30 | 25/30 | 26/30 | 26/30 |
| Usable final answers | 29/30 | 29/30 | 30/30 | 30/30 |
| Seconds per alert | 32.7 | 30.9 | 15.4 | 9.2 |

All columns are GPU runs, scored with `evaluation/tools/score.py`. It gives the same accuracy, F1 and missed attacks as our
own scorer on the three earlier runs.

| Goal set before the run | Result |
| --- | --- |
| Accuracy: first 19/30, then more than 20/30 | not reached (16/30) |
| Macro F1: first 0.616, then more than 0.673 | not reached (0.538) |
| Missed attacks: 3/8 or less | reached (3/8) |
| Usable final answers: 30/30 | not reached (29/30, one answer has the error `cut`) |
| Wrong answers with high confidence: 9 or less | not published |

- **No leak:** no hidden record was found in the references of the audit log.
- **Correct answers per verdict:** `true_positive` 5/8, `benign_positive` 5/7, `false_positive` 2/4 and `undetermined`
  4/11 ([recovered results](../benchmark/results/recovered-history/README.md), experiment H05).
- **Not published:** the answers of each alert. So this page cannot say which alerts were repaired or lost, or which of
  the three helpers still hurts.

One run only, so a second run could give a slightly different score.

Raw files: `docs/agents/hybrid-results/hybrid-1/` (`summary.json` and `scores-aggregate.json`). How the run was made:
[hybrid-LLM.md](hybrid-LLM.md).

## Test 9: the hybrid search with a fine-tuned Qwen

The same test as test 8, with another model: `qwen-soc-security:4b-q4_K_M` (digest `97c40196271d`) in place of the normal
`qwen3.5:4b-q4_K_M`. It ran once (`hybrid-ft-1`, commit `0235c5b`). Same number of alerts, prompt versions, context and scorer.

**The fine-tuned model has more correct verdicts, 18/30 against 16/30, but it misses twice as many attacks: 6 of 8 against
3 of 8.** For a SOC, a missed attack is the worst error, so this model does not replace the normal one.

| Metric | Hybrid search, normal Qwen (test 8) | Hybrid search, fine-tuned Qwen | Agents, no search, normal Qwen | Single prompt, normal Qwen |
| --- | ---: | ---: | ---: | ---: |
| Accuracy | 16/30 (53%) | 18/30 (60%) | 19/30 (63%) | **20/30 (67%)** |
| Macro F1 | 0.538 | 0.612 | 0.616 | **0.673** |
| Missed attacks | **3/8** | 6/8 | **3/8** | **3/8** |
| Correct on the 8 attacks | **5/8** | 2/8 | **5/8** | **5/8** |
| Correct on the 22 other alerts | 11/22 | **16/22** | 14/22 | 15/22 |
| Acceptable action | 26/30 | **29/30** | 27/30 | 27/30 |
| Best action | 25/30 | **28/30** | 26/30 | 26/30 |
| Usable final answers | 29/30 | 29/30 | **30/30** | **30/30** |
| Seconds per alert | 30.9 | 21.4 | 15.4 | **9.2** |

- **What changed:** 5 more correct verdicts on the alerts that are not attacks, 3 fewer on the attacks. The biggest
  gain is on `undetermined`, 8/11 against 4/11 ([recovered results](../benchmark/results/recovered-history/README.md),
  experiment H05).
- **The good action scores are not a proof of quality.** `score.py` warns that always answering `open_ticket` scores high on
  "acceptable action" and "best action". On the only alert where containment is the best action, every run fails (0/1).
- **This score is provisional.** The training data of this first model is not documented. If it holds `dev` alerts, the
  score is not valid: only the 88 `training` cases of [evaluation/](../../evaluation/README.md) are allowed. The newer
  model `roles-v3` was checked, and no `dev` alert is a source of its training examples.
- **Not tested:** the fine-tuned model without search and with a single prompt. So we cannot tell how much comes from the
  model alone.

One run only: 2 alerts of difference on 30 prove nothing.

Raw files: `docs/agents/hybrid-results/hybrid-ft-1/` (totals only).
