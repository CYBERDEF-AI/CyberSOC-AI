"""Print a compact summary of a saved graph benchmark report."""

import json
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
run = report["runs"][0]
print(report["label"], run["retriever_version"], run["index_version"], "cutoffs", report["cutoffs"])
header = f"{'case':<11} {'task':<13} {'category':<24} ok  R  f@5 f@10 f@20    RR unj     ms  chars"
print(header)
for case in report["cases"]:
    found = case["found_at"]
    ok = "y" if case["valid"] else "N"
    print(
        f"{case['evaluation_id']:<11} {case['task']:<13} "
        f"{(case['category'] or '-')[:24]:<24} {ok:<2} {case['references']:>2} "
        f"{found['5']:>4} {found['10']:>4} {found['20']:>4} "
        f"{case['reciprocal_rank']:>5.2f} {case['unjudged_records']:>3} "
        f"{case['wall_ms']:>6.0f} {case['context_chars']:>6}"
    )
    if case["error"]:
        print("    error:", case["error"])
rest = {k: v for k, v in report.items() if k not in ("cases", "statement", "runs")}
print(json.dumps(rest, indent=1)[:5000])
