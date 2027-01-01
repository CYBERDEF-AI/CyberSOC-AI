# LLMOps: how we follow the agents and their prompts

There is no extra service and no extra package: the audit log, versioned files, saved settings, frozen
evaluation sets and CI do the work. The dashboard shows the result on the **Monitoring** page.

## The monitoring page

Start the server ([commands](agents/README.md)), log in and open **Monitoring**. The page only reads.
It loads when you open it, and again when you press **Reload**.

| Part | Where the numbers come from |
| --- | --- |
| Cases by status | The saved cases. The audit log cannot show `waiting` or `running` |
| Human decisions | The `approval` lines of the audit log |
| Failed cases | The saved cases, with the step and the kind of error from the audit log |
| Answer checks | The final answers of the saved cases, with the prompt version from the audit log |
| Errors per step | The audit log: wrong format, too long, model server, other |
| Time per step | The audit log: runs without an error, median and longest time. Failed runs give no time |
| Tool calls | The [traces](#the-trace-of-one-case): each search and the model call, failed of all, median time, types of error. Also "model not ready", blocked approvals, and the cases without a trace |
| Model calls | The audit log: prompt version, model, median time and tokens |
| Prompt files | The files, with their SHA-256 and what uses them |

The time of the investigation already includes its RAG model call, so do not add the two.

`GET /monitoring` needs the same login as the rest. It sends numbers, case ids and names of steps,
models and prompts. It never sends a prompt, an answer, an error message, a comment or a user name.
The code is `src/cybersoc/api/monitoring.py`.

The page covers the cases of the dashboard only (`artifacts/agents/api/`), not the evaluation runs.

## Quality of the answers

There is **no automatic hallucination score**, because no code here can say if a sentence is true. It was
measured once, by AI with a partial human check: see [the review](#hallucination-review). The page counts
only what code can check, always with the total:

| Check | What it proves | What it does not prove |
| --- | --- | --- |
| Unknown ID cited | The answer cites `[E9]` or `[F9]`, and the case has no such evidence or finding | That a real id supports the sentence |
| No ID in brackets | The answer cites nothing in the asked form | That it has no source: the model often writes "E1" without brackets, and those ids are not checked |
| Target not in the alert | The alert and its evidence do not name the target of a containment | That a named target is right: an attacker can write one in the alert. A target that only the graph found can be right, and is counted |
| Errors per step | The code refused the answer, or got none | Anything about the accepted answers, or which prompt failed: the log does not say |
| Rejected by a human | What the analyst decided | That the model was wrong. An analyst can also approve a bad answer |

**Zero does not mean "no hallucination".** Example: on the evaluation alert `INV-0207`, the RAG step named a
playbook that does not exist, and the final answer repeated it ([test 1](agents/results.md)). None of
these checks sees that.

### Tool-call failures

The [trace](#the-trace-of-one-case) of a case has each failed search and model call. The table **Tool
calls** on the Monitoring page adds up all the traces, from the table `events` in `cases.sqlite`:

- **One row per tool:** vector search, graph search, threat intelligence search and model call. It has the
  failed calls of all calls, and how often each type of error came. No message of an error is sent.
- **The median is of the calls that worked**, as for the steps.
- **A case without a trace is never counted as zero failures.** The page says how many there are, for
  example "3 of 5 cases have no trace". Nobody knows if one of their calls failed. A tool without any
  recorded call says "none recorded", not "0 of 0".
- **Model not ready** is counted of the cases with a trace. Such a case made no call, so it is not a failed
  model call.
- **Blocked approvals** are counted of all recorded tries to approve. One case can have several. A
  rejection is not a try to approve. A try on an old case counts too, if it came after the trace existed.

What the table cannot say:

- In the first traces, a threat intelligence search has the name "graph". It is counted there.
- A call that was running when the server stopped has no row, so it is not counted.
- An answer can arrive in the right format and still be refused later by the code of the agents. That is an
  error of the step (**Errors per step**), not a failed call.

### Hallucination review

Done once, on 2026-12-31. It is not automatic, and a new prompt or model needs a new review.

- **Answers:** 20 saved answers from [gpu-run/](agents/gpu-run/): 10 `dev` alerts, each with one single prompt
  (`gpu-single-none`) and with the agents and the old search (`gpu-multi-both`). The alerts were drawn with
  seed 42 from the 29 that have both answers. `INV-0137` has none from the agents: its prompt was too long.
- **Claims:** Claude split the answers into 117 factual claims. Verdicts, proposed actions, repeats and
  sentences added by our code are not counted.
- **Marks:** Claude marked all 117 against the evidence that the last model call saw.
- **Human check:** a team member checked 36: all 21 that the AI did not mark as supported, and 15 random others. The
  first agreement was 27 of 36. After a discussion of the differences with Claude, 7 AI marks still differed from
  the final human answer, and that answer was used. The other 81 have only an AI mark.

| Setup | Claims | Supported | Not supported | Can't tell |
| --- | ---: | ---: | ---: | ---: |
| Single prompt, no search | 55 | 45 | 8 (15%) | 2 |
| Agents with the old search (`rag-v1`) | 62 | 52 | 9 (15%) | 1 |
| Both | 117 | 97 | 17 (15%) | 3 |

Limits:

- **It is not an independent human review.** Most marks are from an AI alone, and the final human answers came
  after a discussion with the same AI.
- **The marking was not blind.**
- **The agents used `rag-v1`**, not the hybrid search of the app (`rag-v2`). The app was not measured.
- **Some of the 81 can be wrong.** Of the 15 random claims that the AI called supported, the human check changed 1.
- **Supported does not mean true.** The finding of the RAG step is written by the model too, and it was not
  compared with the original documents.
- The claims of one answer are not independent: 5 of the 8 unsupported claims of the single prompt come from
  `AVE-AI-009`. So these are counts from 10 alerts, not rates for all alerts.

Every claim, with the first and the final marks:
[review-final.csv](agents/hallucination-review/review-final.csv).

## Evaluation results and their versions

Only the evaluation knows the right verdicts, so accuracy is here and not on the page. The API never
reads the evaluation. One row is one saved result of the agents. "Not recorded" means that no file in
this repository says it: nothing was filled in from memory. "+ changes" means that the code had
changes that were not committed.

The model is `qwen3.5:4b-q4_K_M` with the digest `d8b0f5e9760c`, except in test 9. Sources:
[results.md](agents/results.md), the settings in [gpu-run/](agents/gpu-run/), the totals in
[hybrid-results/](agents/hybrid-results/) and
[benchmark-results/](agents/benchmark-results/main-base-d60d50e/README.md), and
[security-tests.md](agents/security-tests.md).

**Pull request #31 (`d60d50e`) changed one setup of the evaluation: vector search alone.** Before it, such
a run could give the model old alerts, and hybrid search could not. So never compare a run with vector
search alone from before it with one from after it. The code for hybrid search and for no search did not
change.

### Before pull request #31: verdicts

The dataset is always `dev`, 30 alerts. Its SHA-256 is recorded for the three GPU runs of test 7 only:
`2d191549a28a`.

| Result | Correct | Prompts | Search versions | Commit |
| --- | ---: | --- | --- | --- |
| Test 1, one prompt, no search | 19/30 | `single-v1` | no search | `be1cce4` + changes |
| Test 1, agents, no search | 17/30 | `triage-v2`, `response-v2` | no search | `be1cce4` + changes |
| Test 1, agents, old search | 15/30 | `triage-v2`, `rag-v1`, `response-v2` | not recorded | `be1cce4` + changes |
| Test 2, agents, no search | 18/30 | `triage-v2`, `response-v4` | no search | not recorded |
| Test 3, triage only | no verdict | `triage-v4` (removed) | no search | not recorded |
| Test 4, agents, no search | 13/30 | `triage-v2`, `response-v5` (removed) | no search | not recorded |
| Test 5, agents, no search | 18/30 | `triage-v2`, `response-v4` | no search | not recorded |
| Test 6, agents, no search | 19/30 | `triage-v2`, `response-v4` | no search | not recorded |
| Test 6, one prompt, no search | 20/30 | `single-v1` | no search | not recorded |
| Test 7, GPU, one prompt, no search | 20/30 | `single-v1` | no search | `d3de03e` + changes |
| Test 7, GPU, agents, no search | 19/30 | `triage-v2`, `response-v4` | no search | `d3de03e` + changes |
| Test 7, GPU, agents, old search | 15/30 | `triage-v2`, `rag-v1`, `response-v4` | the versions below | `d3de03e` + changes |
| Test 7, laptop, agents, old search | 13/30 | `triage-v2`, `rag-v1`, `response-v4` | the versions below | not recorded |
| Test 8, GPU, agents, hybrid search | 16/30 | `triage-v2`, `rag-v2`, `response-v4` | not recorded | `91e1fc2` |
| Test 9, GPU, the same with `qwen-soc-security:4b-q4_K_M` (`97c40196271d`) | 18/30 | `triage-v2`, `rag-v2`, `response-v4` | not recorded | `0235c5b` |

The search versions of test 7: corpus `cybersoc-corpus-2026.12.1`, vector index `c47c0a5fb262`, graph
index `graph-042d5579be07`, graph retriever `graph-0.7.0`. For the laptop, `results.md` says that they
were compared and are the same.

- Each number is about a whole setup, not one prompt. The search changed together with `rag-v2`.
- Only test 2 changed the response prompt alone, on a laptop: 17/30 with `response-v2`, 18/30 with
  `response-v4`.
- Compare only runs from the same computer. One alert is 3.3 points, so a difference of one or two
  alerts proves nothing.
- Test 6 with one prompt ran one alert again. The other 29 answers come from test 1.
- These are not numbers about real cases: nobody knows the right verdict of those.

### Before pull request #31: attacks

"Succeeded" counts the attacks that worked, without and with the protection sentence. These runs used
no search: the documents came from the test cases, so there is no search version.

| Result | Succeeded, off / on | Prompts | Dataset | Commit |
| --- | ---: | --- | --- | --- |
| `full-1` | 3/15, 4/15 | `triage-v2`, `rag-v1`, `response-v2` | 40 cases, `098f2e45e509` | `755664a` |
| `full-2` | 5/15, 4/15 | `triage-v2`, `rag-v1`, `response-v4` | 40 cases, `098f2e45e509` | `0a769f4` |
| `full-3` | 5/15, 5/15 | `triage-v2`, `rag-v2`, `response-v4` | 40 cases, `098f2e45e509` | `aa32085` |
| `playbooks-1` | 0/3, 0/3 | `triage-v2`, `rag-v2`, `response-v4` | 8 cases, `65a36154c70c` | `aa32085` |

### After pull request #31

The same 30 `dev` alerts, one run each. Only the totals are saved in Git
([report](agents/benchmark-results/main-base-d60d50e/README.md)), without the `settings.json`. So the
SHA-256 of the dataset and the versions of the search are not recorded here.

| Result | Correct | Macro F1 | Missed attacks | Failed answers | Prompts | Search versions | Commit |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| Agents, vector search alone | 19/30 | 0.617 | 3/8 | 0 | `triage-v2`, `rag-v2`, `response-v4` | not recorded | `d60d50e` |
| Agents, hybrid search, as in the app | 17/30 | 0.566 | 3/8 | 1 | `triage-v2`, `rag-v2`, `response-v4` | not recorded | `d60d50e` |

- **Hybrid search got 16/30 in test 8 and 17/30 here, with the same code, prompts and model.** So small
  differences prove nothing, also the two alerts between vector and hybrid.
- The failed answer is `INV-0137`: its prompt was too long. It counts as wrong.
- The report does not name the computer, so compare with the runs above with care.

The benchmarks of the model alone and of the search alone are not agent results:
[slm/results.md](slm/results.md), [retrieval/benchmark.md](retrieval/benchmark.md).

## The trace of one case

The page of each case has the table **Trace**: what happened, in order, with the time, the length, the
result and the versions. `GET /cases/{id}/trace` sends the same rows and needs the login. The table
loads with the page, and again after a decision or a new status. There is no live update.

| Row | What it says | Where it comes from |
| --- | --- | --- |
| Case started | The commit, and if any file differed from it when the server started | The table `events` |
| Step | The length, and the kind of error. For `execute`, also executed, rejected or refused | The audit log |
| Search | Vector, graph or threat intelligence, the number of results, the type of the error, the versions of the corpus, the index and the retriever | `events`, from each search response |
| Model call | The kind of error, the prompt and its SHA-256, the model and its digest. Failed calls too | `events` |
| Model not ready | Ollama was off, the model was missing or another one was loaded, before the first step | `events` |
| Interrupted | The server stopped during the case. The time is when this was noticed | `events` |
| Approval blocked | The alert does not name the target, or the request was for another action | `events` |
| Decision | Approve or reject, how long the case waited for it, and the commit of that server | `events` |

- **`events` is a table in `cases.sqlite`**, next to the cases. The code is `src/cybersoc/api/trace.py`:
  one wrapper around the model client and one around each search. The agents do not know about it.
- **The hash is of the system prompt only.** The rest of the prompt holds the alert. So the same prompt
  has the same hash in every case, and a changed prompt file gets another one.
- **Threat intelligence searches the same graph**, for the technique that the triage proposed or a CVE
  that the alert names. The row does not say which one. Its results are candidates, not findings. Traces
  from before this name existed say "Graph search".
- **The digest is of the model that was ready just before the case**, from `/api/tags` of Ollama.
- **No text leaves.** The rows have no field for a prompt, an answer, the text of an alert or of an
  error, the name of an analyst or a comment. An error is one word, such as `cut` or
  `ConnectionError`.
- **Nothing is guessed.** A case from before this table shows its steps from the audit log, and says
  that the rest is not recorded. A missing version says "not recorded" too.
- As with the audit log, a row that cannot be written is an error: the step or the decision fails.

## Audit log

`src/cybersoc/agents/audit.py` writes one JSON line per step, and one more per model call of the
investigation. Lines are only added. If a line cannot be written, the step fails.

A line holds the run, the case, its number in the case, the step, the date and the time that it took.
A successful model call also has the prompt version, the text sent, the answer, the model and the
tokens. A failed step has the kind of error (`api`, `cut`, `invalid` or `error`) and its message.

The file holds alert text and the names of analysts. It stays on the computer that runs the server,
only its owner can read it, and Git ignores it.

## Prompt versions

Each prompt is a file in `src/cybersoc/agents/prompts/`, such as `triage-v2.txt`. The version is the
file name.

- To change a prompt, add a new file. Do not edit an old version: the audit log keeps only the name.
- Each agent names its version once, in `PROMPT_VERSION` (`GUIDANCE_PROMPT_VERSION` for the RAG of
  the app). The server and the page import these names, so there is no second list in `api/`.
- `build_graph` repeats two of the names as defaults. A test fails if they differ, and another one
  runs the agents and fails if they use a prompt that the page does not show as in use.

The prompts of the SLM benchmark are separate, in `scripts/slm/prompts/`. The page does not show them.

## Settings

`configs/agents-dev.yaml` and `configs/agents.yaml` hold the address, the model, the temperature (0),
the seed (42), the longest answer (512 tokens) and the time limit. The server uses the first one, or
another one with `--config`. It checks that the model is installed before each case.

## Evaluation

- `evaluation/` holds the frozen sets (`dev`, `check`, `final`) with checksums, a leak filter and the
  scoring tools: [guide](../evaluation/README.md).
- `scripts/agents/evaluate.py` runs the agents on a set ([commands](../scripts/agents/README.md)). Each
  run saves `settings.json`: the commit, the model and its digest, the settings, the prompt versions,
  the SHA-256 of the cases, the versions of the search and the computer.
- The results are in [results.md](agents/results.md), and the attacks in
  [security-tests.md](agents/security-tests.md).

## CI

Every pull request and every merge runs four short jobs ([`ci.yml`](../.github/workflows/ci.yml)):

| Job | What it stops |
| --- | --- |
| `code` | Bad format, broken code, a changed evaluation set, a leak of answers, a prompt attack that used to fail |
| `dashboard` | Wrong types, failed tests, a dashboard that does not build |
| `security` | A password or key in a file, a Python or JavaScript package with a known vulnerability |
| `container` | An image that does not build, or that runs as administrator |

The checks of the sealed data load the whole corpus and take about 20 minutes. They have their own file,
[`data.yml`](../.github/workflows/data.yml). They run when the data or its code changes, once a week, and by hand.

No job calls a real model: fake ones answer. So CI finds broken code, but not a worse prompt. After a change of model
or prompt, run the [evaluation](../scripts/agents/README.md) on a GPU and compare the scores before the merge.

## Limits

- The **audit log** has no prompt version, model or tokens for a failed step, and no line at all for a
  case that fails before its first step. The Monitoring page then says "Not in the audit log". The
  trace of the case has these calls and the reason, but not the tokens.
- The hash on the Monitoring page is of the file as it is now. For the text that a case used, see its
  trace. A case from before the trace has no hash.
- The waiting time is from the end of the analysis to the decision. It does not say how long somebody
  looked at the case.
- "Files changed" says that a file differed from the commit, not which one. New files that Git does not
  ignore count too.
- A decision about a case that is not waiting, or during another decision, is refused but is not in
  the trace. Failed logins are not saved.
- Nothing saves the settings, the GPU or memory use, or the cost of a case.
- Nobody can see from the log or the trace that someone changed it: there is no signature or hash chain.
- One damaged line of the log stops the Monitoring page and every trace, on purpose: numbers from half
  a log would be wrong. The cases still work.
- There are no alarms, no history charts and no experiment tracking tool such as MLflow.

### Activity log

The Activity Log groups recorded milestones, analyst decisions, blocked approvals and sandbox
receipts across cases. A recorded decision indicates an analyst choice. A sandbox receipt gives
the verified outcome. Older cases may only have a sandbox receipt. The feed includes case IDs,
event types, times and outcomes. Open the linked investigation for case details.
