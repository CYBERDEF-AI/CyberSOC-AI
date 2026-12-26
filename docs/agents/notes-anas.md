# Agents research notes: Anas

Owner: Anas. Plan: [README](README.md).

## My scope

- `src/cybersoc/agents/executor.py` and `sandbox.py`: written, tests in `tests/agents/`.
- `src/cybersoc/api/` and `frontend/`: not started.

## Questions I research

1. How do we make sure that only the exact action a human approved can run?
2. What happens if the same case is executed twice?
3. Which IP addresses may `block_ip` accept?
4. How does a paused LangGraph workflow resume, and what happens with bad resume data?

## Findings

Checked on 2026-12-26. The LangGraph tests used langgraph 1.3.6 and langgraph-checkpoint-sqlite
3.2.0 in a temporary environment. Those test scripts are not in the repo.

### The approval is for one exact action

- VERIFIED: the approval holds `case_id`, `action` and `target`. If one of them differs from the
  call, the result is `refused` (`executor.py:32-35`).
- VERIFIED: only exactly `approve` executes and only exactly `reject` rejects. Any other value is
  refused (`executor.py:36-39`).
- VERIFIED: an approved but unknown action gives `refused`, not an exception (`executor.py:40`).
  If the human rejects it, the result is `rejected`.

### One final result per case

- VERIFIED: `executed` and `rejected` are final. A unique index in SQLite allows only one of them
  per case (`sandbox.py:51-52`). The result and the state change are saved together or not at all.
- VERIFIED: `refused` is recorded, and the case can be tried again with a new approval.
- VERIFIED: the same call again returns the first result, and the action is applied once. This also
  worked after a crash between `execute()` and the LangGraph checkpoint.
- VERIFIED: approve and reject sent at the same moment, on 20 cases, gave one final result each.
- Result of this rule: a new evaluation run needs a new sandbox file and new checkpoints. With the
  old file, a case returns its old result, or `refused` if the action is different.

### IP checks for `block_ip`

- VERIFIED: the IP is normalized. Loopback, multicast, link-local, unspecified and reserved
  addresses are refused, and so are the Aster Vale networks (`executor.py:61-84`).
- VERIFIED: the outside IPs in the internal records and evaluation inputs are `192.0.2.x` and
  `198.51.100.44`. Python calls them private, so `is_private` and `is_global` would refuse them
  all. We do not use these two checks.
- ASSUMED: `192.0.2.98` is an attacker. The data only shows it sending traffic to `app-01`.

### LangGraph: a bad answer can block a case

- VERIFIED: if the pause node raises an error on bad resume data, the case is stuck. LangGraph keeps
  the bad answer, so correct data sent later fails too.
- VERIFIED: the fix is to catch the error and call `interrupt()` again in a loop. The case then
  accepts correct data, also after a restart.
- VERIFIED: a FastAPI endpoint that takes an `Approval` answers HTTP 422 to missing or wrong fields,
  before the data reaches LangGraph.
- VERIFIED: a paused case can be approved from a new process when the checkpoint is on disk.
- VERIFIED: Pydantic objects in the graph state give a warning that LangGraph will block them in a
  future version. Plain dicts give no warning.

## Proposals for the shared contracts

The first two are already written in README sections 6 and 7. The team still has to agree on all four.

- Resume data: `case_id`, `action`, `target`, `decision`, `decided_by`, and an optional `comment`.
- `Executor(sandbox, inventory).execute(case_id, action, approval)` takes the full approval, not
  only the decision.
- Soulaimane writes the pause node in `graph.py`. I write the API call that resumes it.
- Store plain dicts in the graph state.

## Open questions

- Soulaimane: do you agree with the resume data, and that you write the pause node? README section
  3.1 gives me "pause and resume", but `graph.py` is your file.
- Ahmed: can we add `fastapi` and `uvicorn` to `pyproject.toml`?
- Team: how do we know who approved? `decided_by` is only text until the API has a login.
- Known gap: a broken Unicode character (a lone surrogate) in the text raises an error instead of
  `refused`. Nothing is executed, but nothing is recorded.
- Known gap: an approval from a refused attempt still works later for the exact action it names.
- Known gap: no test yet for two cases with the same target, approve racing reject, a locked
  database, or expired hosts and networks.
- The Docker image does not contain `data/`, so `load_inventory` cannot work there. Do we need it?
