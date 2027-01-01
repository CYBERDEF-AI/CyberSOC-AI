# Result storage conventions

The [recovered history](recovered-history/README.md) contains derived aggregate metrics and
source hashes from existing runs. No new inference was performed. Original historical files
remain at the locations in the [inventory](../inventory.md); raw files were not duplicated or moved.

The [D01 paired dev report](roles-v3-dev-hybrid-20270101-1/README.md) is a new recorded
base/roles-v3 experiment, separate from the recovered historical tables.

For another authorized recorded experiment:

```text
docs/benchmark/results/<experiment-id>/
  README.md       # question, settings, sources, findings and limitations
  settings.json   # sanitized frozen settings, hashes and metric definitions
  results.csv     # one row per configuration/repetition/metric/aggregation
  figures/        # selected figures with source experiment/metric IDs

artifacts/benchmark/<experiment-id>/
  ...             # private raw answers, prompts, evidence, audit and runtime traces
```

Use the [settings template](../templates/settings.json) and
[CSV header](../templates/results.csv) only as starting formats. They contain no measurements.
Do not commit passwords, tokens, local access files, raw prompts, model weights or private
case content. Figure labels and settings must name the actual model/adapter, task/split,
case count, runtime/precision, prompt/retrieval version and measurement units.

The CSV is long-form: one row is one metric for one configuration and aggregation, such
as macro-F1 overall or recall for one class. Repetitions are separate rows; mark any later
mean/median explicitly. Unknown values remain blank/null with `not_measured` status, never
zero. Counts include their denominator. Failed answers stay in task-score denominators.

The main README shows selected findings and figures, linking here for full evidence. New
artifacts require a new ID; never overwrite a historical run. Informal trials requested
without retention are not reconstructed from chat into these tables.
