# Historical evaluation figures

All eight figures use the frozen [recovered CSV](../results.csv). Experiment IDs match the
[inventory](../../../inventory.md). Different splits and pipeline versions are presented separately.
Bars show recorded values from single runs; no error bars or statistical significance are implied.
Classification includes failed answers. Accuracy and attack recall labels show their denominators.
The charts do not contain deleted informal roles-v3 trial numbers.

## Gallery

### H01-CLASSIFICATION: Model selection

![Model selection; historical experiment H01](h01-classification.svg)

Qwen was correct on more of these 20 historical alerts and detected 6/6 attacks, versus 4/6 for Phi. This is historical development evidence, with overlap with the later final pool.

[PNG](h01-classification.png) · [SVG](h01-classification.svg)

### H01-PERFORMANCE: Model performance

![Model performance; historical experiment H01](h01-performance.svg)

Phi had lower saved latency and higher throughput. Both were Q4_K_M with partial GPU offload; these are summary timings with unaudited per-request coverage.

[PNG](h01-performance.png) · [SVG](h01-performance.svg)

### H02-CLASSIFICATION: Earlier single-prompt RAG

![Earlier single-prompt RAG; historical experiment H02](h02-classification.svg)

Vector and graph each gained one correct verdict over no RAG. This earlier 20-alert check comparison is separate from the current dev pipeline; model digest and prompt hash are missing from the aggregate.

[PNG](h02-classification.png) · [SVG](h02-classification.svg)

### H03-CLASSIFICATION: Agent architecture

![Agent architecture; historical experiment H03](h03-classification.svg)

The single prompt was correct on 20/30, versus 19/30 for agents without search. Old rag-v1 agents scored 15/30. This is a single historical run with a dirty working tree recorded.

[PNG](h03-classification.png) · [SVG](h03-classification.svg)

### H04-CLASSIFICATION: Base model with vector and hybrid

![Base model with vector and hybrid; historical experiment H04](h04-classification.svg)

After the guidance-filter fix, vector scored 19/30 and hybrid 17/30. Both detected 5/8 attacks. These are the saved rag-v2 base references, not roles-v3 results.

[PNG](h04-classification.png) · [SVG](h04-classification.svg)

### H05-CLASSIFICATION: First adapter versus base

![First adapter versus base; historical experiment H05](h05-classification.svg)

The first adapter improved accuracy but detected only 2/8 attacks, versus 5/8 for base. Code commits and GPU allocation differed. This is the first security adapter, not the final roles-v3 candidate.

[PNG](h05-classification.png) · [SVG](h05-classification.svg)

### H06-RETRIEVAL: Retrieval ranking

![Retrieval ranking; historical experiment H06](h06-retrieval.svg)

Vector had the highest published recall and MRR on these 52 development requests. That historical vector reference is unfiltered, and the requests informed development. The figure is not a current filtered retrieval or Hybrid-RAG score.

[PNG](h06-retrieval.png) · [SVG](h06-retrieval.svg)

### H07-CLAIMS: Claim support

![Claim support; historical experiment H07](h07-claims.svg)

Unsupported claims were about 15% in both historical setups. Only 36/117 claims have final human marks; the mixed, non-blind review did not establish fidelity to original documents. Claims are correlated within 20 answers, not 117 independent incidents.

[PNG](h07-claims.png) · [SVG](h07-claims.svg)

## Reproduce the figures

Use Python 3.11 with the [plotting requirements](../../../../../scripts/benchmark/plot-requirements.txt)
in an isolated plotting environment. The application environment does not need modification.
From the repository root:

```sh
python3 -B scripts/benchmark/plot_history.py \
  --out artifacts/benchmark-figures/reproduced
```

The output directory must be new. The script reads only the recovered aggregate CSV and
produces eight SVGs, eight PNGs and [manifest.json](manifest.json). It does not read raw
alerts, reserved split files or model outputs, and performs no inference. Recorded versions
and source/output hashes support validation; rendering on another platform may differ.
