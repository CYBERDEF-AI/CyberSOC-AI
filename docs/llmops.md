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
| Model calls | The audit log: prompt version, model, median time and tokens |
| Prompt files | The files, with their SHA-256 and what uses them |

The time of the investigation already includes its RAG model call, so do not add the two.

`GET /monitoring` needs the same login as the rest. It sends numbers, case ids and names of steps,
models and prompts. It never sends a prompt, an answer, an error message, a comment or a user name.
The code is `src/cybersoc/api/monitoring.py`.

The page covers the cases of the dashboard only (`artifacts/agents/api/`), not the evaluation runs.

## Quality of the answers

There is **no hallucination score**, because no code here can say if a sentence is true. The page counts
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

### Accuracy per prompt version

Only the evaluation knows the right verdicts, so accuracy is here and not on the page. The API never
reads the evaluation. These runs used the 30 `dev` alerts, on the same GPU computer and with the same
model, once each. Details: [results.md](agents/results.md).

| Setup | Prompts | Correct |
| --- | --- | ---: |
| One prompt, no search | `single-v1` | 20/30 |
| Agents, no search | `triage-v2`, `response-v4` | 19/30 |
| Agents, old search | `triage-v2`, `rag-v1`, `response-v4` | 15/30 |
| Agents, hybrid search, as in the app | `triage-v2`, `rag-v2`, `response-v4` | 16/30 |

- Each number is about a whole setup, not one prompt. The search changed together with `rag-v2`.
- Only test 2 changed the response prompt alone: `response-v2` got 17/30 and `response-v4` 18/30, on a
  laptop without search.
- One alert is 3.3 points, so a difference of one or two alerts proves nothing.
- These are not numbers about real cases: nobody knows the right verdict of those.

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

GitHub runs `.github/workflows/ci.yml` on each pull request and on `main`: format, all Python tests,
the data container, then the types, the tests and the build of the dashboard. It calls no real model:
fake ones answer. So CI finds broken code, but not a worse prompt. For that, run the evaluation.

## Limits

- A failed step has no prompt version, model or tokens in the log. If the investigation fails after
  its model call, that call is lost too.
- A case that fails before its first step, for example because Ollama is off, has no line at all. The
  page then says "Not in the audit log".
- The log has the version of a prompt but not its hash. The hash on the page is of the file as it is
  now, so it does not prove which text an old case used.
- The time that an analyst takes to decide is not measured.
- The log has no model digest, settings, GPU or memory use, or cost. It has no refused approvals from
  the target check and no failed logins.
- Nobody can see from the log that someone changed it: there is no signature or hash chain.
- One damaged line stops the whole page, on purpose: numbers from half a log would be wrong. The
  cases still work.
- There are no alarms, no history charts and no experiment tracking tool such as MLflow.
