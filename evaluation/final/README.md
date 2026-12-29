# Final set

The final set is not in Git, so that nobody opens it by accident. One person who does not tune any
system keeps its two files, `inputs.json` and `answers.json`, until the end.

## Before the end

Do not ask for these files, open them or show them to an AI assistant.

## At the end, once per system

1. The team freezes the system: code, prompts, settings and model.
2. The keeper copies `inputs.json` into this folder. Run `python evaluation/tools/verify.py`: it checks that the file is the official one.
3. Run the system on all layers it covers and save every output:
   `python evaluation/tools/export.py final retrieval artifacts/final/cases.jsonl`
4. Only then, the keeper copies `answers.json` here and scores:
   `python evaluation/tools/score.py final retrieval clean.jsonl --use-final`
5. Report the result as it is. Do not change the system and run again.

Every use is written to `uses.jsonl` in this folder. Git ignores all files here except this one.
