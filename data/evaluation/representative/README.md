# Shared evaluation questions: 52 development requests

Use these questions to test your RAG on exactly the same requests, reference answers and scoring
as the Vector RAG. The results can then be compared directly.

| Set | Cases | Reference records | Where |
| --- | --- | --- | --- |
| Original (`AVE-*`) | 22: 12 alerts, 10 questions | 138 | Already on `main`, in [`../internal/`](../internal/README.md) |
| Supplemental (`AVX-*`) | 30: 12 alerts, 18 questions | 51 | New, in [`aster-vale-enterprise-1.1.0/`](aster-vale-enterprise-1.1.0/) |
| **Total** | **52** | **189** | |

`run_benchmark` runs only the original 22. Use the script below to run all 52.

## Files

| File | Content | Who may read it |
| --- | --- | --- |
| `inputs.json` | The 30 questions and alerts | The benchmark, which builds the requests |
| `judgments.json` | The correct records for each case, with an excerpt and the reason | The scorer only, after all responses are collected |
| `manifest.json` | Version, counts, scoring settings and file checksums | Everyone |

Corpus: `cybersoc-corpus-2026.12.1`, the active one on `main`. `preparation_sha256` and
`selection_sha256` in the manifest describe the Vector RAG sample. You can ignore them.

## Rules

1. **Never give `judgments.json` to the retriever,** the graph, a prompt or a cache. Do not index
   anything under `data/evaluation/`.
2. **Do not edit the three JSON files.** The script checks their checksums and stops if they changed.
3. **Use `k = 20` and cutoffs 5, 10 and 20.** Recall and MRR are averages over cases, so each case
   has the same weight.
4. **These are development results.** We tune on these questions, so do not report them as final
   test results. The final test needs new questions.
5. **The reference lists are not complete.** A returned record that is not listed is unjudged, not
   wrong. Precision and MRR are therefore lower bounds.

## Run all 52

Work from the repository root with the project installed. Save this as a script and replace the
two marked lines with your retriever and its selection manifest.

```python
import json
from hashlib import sha256
from pathlib import Path

from cybersoc.benchmark.cases import BenchmarkCase, build_cases, build_request
from cybersoc.benchmark.harness import collect
from cybersoc.benchmark.release import verify_release
from cybersoc.benchmark.scoring import CaseTruth, load_truth, score
from cybersoc.data.corpus import load_corpus
from cybersoc.data.evaluation import VERSION
from cybersoc.data.schemas.normalized import NormalizedRef
from cybersoc.data.validators.normalized import reference_key

CUTOFFS = (5, 10, 20)
MANIFEST_SHA256 = "6005e1bbb9f439444191f9ee0862490fb1ce6f42e90eeb86e071bd80958d5d17"
root = Path.cwd()
folder = root / "data/evaluation/representative/aster-vale-enterprise-1.1.0"

# 1. Check that the files are unchanged.
verify_release(root, VERSION)
manifest_bytes = (folder / "manifest.json").read_bytes()
assert sha256(manifest_bytes).hexdigest() == MANIFEST_SHA256, "manifest.json changed"
release = json.loads(manifest_bytes)
for name in ("inputs", "judgments"):
    digest = sha256((folder / f"{name}.json").read_bytes()).hexdigest()
    assert digest == release[f"{name}_sha256"], f"{name}.json changed"

# 2. Build the 52 requests.
inputs = json.loads((folder / "inputs.json").read_text(encoding="utf-8"))
cases = [
    *build_cases(root, CUTOFFS[-1]),
    *(
        BenchmarkCase(
            case["case_id"],
            build_request(case["case_id"], case["payload"], CUTOFFS[-1], release["version"]),
        )
        for case in inputs["cases"]
    ),
]
assert len(cases) == 52

# 3. Collect every response before opening the reference answers.
corpus = load_corpus(root)  # takes 1-2 minutes
retriever = ...  # REPLACE: your retriever
selections = [...]  # REPLACE: its selection manifest
runs = collect(retriever, cases)

# 4. Open the reference answers and score.
truth = load_truth(root)
judgments = json.loads((folder / "judgments.json").read_text(encoding="utf-8"))
for case in judgments["cases"]:
    truth[case["case_id"]] = CaseTruth(
        task="investigation" if case["case_id"].startswith("AVX-AI-") else "question",
        category=case["capability"],
        references=frozenset(
            reference_key(NormalizedRef(**positive["source"])) for positive in case["positives"]
        ),
    )
report = score(
    runs,
    truth,
    corpus,
    cutoffs=CUTOFFS,
    selections=selections,
    benchmark_version=f"{VERSION}+{release['version']}",
    evaluation_manifest_sha256=MANIFEST_SHA256,
)

for group in report.groups:
    if group.group in ("all", "question", "investigation"):
        recall = "  ".join(f"R@{k} {group.recall_at[k]:.2%}" for k in CUTOFFS)
        print(f"{group.group:14} {group.valid_cases}/{group.cases} valid  {recall}  MRR {group.mrr:.3f}")
```

For the graph retriever, create `retriever` and `selections` as `scripts/graph_benchmark.py` does
on the Graph RAG branch: `GraphRetriever(...)` inside `with connect(root) as driver:`, and
`selections = [manifest]` with the manifest from `read_selection`. Call `collect` inside the
`with` block.

If `valid` is below 52/52, look at `error` in `report.cases`. A failed case scores zero.

## Result to compare with

Vector RAG, final retriever, all 48,826 eligible corpus records, 52/52 valid:

| Recall@5 | Recall@10 | Recall@20 | MRR@20 |
| ---: | ---: | ---: | ---: |
| 59.06% | 73.42% | 84.56% | 0.628 |

Compare on all 52. A score on the original 22 alone is not comparable with this table. State how
many corpus records you indexed, because a smaller index changes the difficulty.

## Security reference

The Vector RAG uses this sheet as its security reference:
[OWASP RAG Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/RAG_Security_Cheat_Sheet.html).
It applies to Graph RAG too.
