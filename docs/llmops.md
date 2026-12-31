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
| Time per step | The audit log: runs, errors, median and longest time. Failed runs give no time |
| Model calls | The audit log: prompt version, model, median time and tokens |
| Prompt files | The files, with their SHA-256 and what uses them |

The time of the investigation already includes its RAG model call, so do not add the two.

`GET /monitoring` needs the same login as the rest. It sends numbers, case ids and names of steps,
models and prompts. It never sends a prompt, an answer, an error message, a comment or a user name.
The code is `src/cybersoc/api/monitoring.py`.

The page covers the cases of the dashboard only (`artifacts/agents/api/`), not the evaluation runs.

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
