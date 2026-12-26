# Vector RAG results

**On 52 development questions, the final retriever finds 84.56% of the listed reference records in
its first 20 results. Dense search alone finds 36.21% and BM25 finds 43.61%.**

These are development results. The same questions were used to design the retriever, so results on
new questions will probably be lower.

## Full corpus, 48,826 records

| Method | Recall@5 | Recall@10 | Recall@20 | MRR |
| --- | ---: | ---: | ---: | ---: |
| Dense search | 27.61% | 30.13% | 36.21% | 0.338 |
| BM25 | 22.68% | 34.88% | 43.61% | 0.349 |
| **Final retriever** | **59.06%** | **73.42%** | **84.56%** | **0.628** |

| Final retriever by task | Cases | Recall@5 | Recall@10 | Recall@20 | MRR |
| --- | ---: | ---: | ---: | ---: | ---: |
| Questions | 28 | 64.19% | 79.37% | 84.72% | 0.576 |
| Alert investigations | 24 | 53.09% | 66.47% | 84.36% | 0.689 |

No request failed. The median response time was 3.4 seconds on a laptop CPU, most of it spent on
filtering eligible records. Peak memory was about 2.2 GB, corpus included.

## How to read the scores

- **Recall@20**: the share of the listed reference records found in the first 20 results.
- **MRR**: how high the first correct record appears. 1.0 means always first.
- Scores are averaged over the questions, so each question counts the same. A failed request
  scores zero.
- The benchmark has 52 requests and 189 listed reference records. It combines 22 cases from the
  internal evaluation release and 30 additional cases.
- Results are saved and sealed before the reference answers are opened.

## What each step added

Measured on a sample of 4,852 records, with an earlier version that split long records into
chunks. Removing the chunks left the final Recall@20 unchanged.

| Version | Recall@5 | Recall@20 | MRR |
| --- | ---: | ---: | ---: |
| Dense search | 25.61% | 36.80% | 0.306 |
| + fusion with BM25 | 35.90% | 70.12% | 0.459 |
| + links between records | 55.93% | 78.12% | 0.560 |
| + named entities and host profiles | 58.11% | 83.62% | 0.593 |

## Rejected approaches

All were measured on the same sample. Each score is compared with the version it would have changed.

| Approach | Recall@20 | Compared with | Why it was rejected |
| --- | ---: | ---: | --- |
| Nomic embedding model | 29.13% | 36.64% (BGE) | Lower recall |
| Splitting all long records into chunks | 36.53% | 36.64% (whole records) | No gain in recall, more vectors |
| Adding context labels to the text | 30.59% | 36.80% (no labels) | Lower recall |
| Diversity ranking (MMR) | 50.23% | 59.27% (duplicate limit) | The simpler duplicate limit worked better |
| Reranking 50 candidates with a cross-encoder | 65.70% (best of four models) | 66.37% (no reranking) | No gain, and it adds several seconds per request |

## Limits

- **Not a final test.** An independent test needs new questions that were never used for design.
  Cross-validation of the fusion step gave 62% to 65% Recall@20 on the sample, against 70%
  measured directly.
- **Few questions.** With 52 cases, small differences are not meaningful.
- **Incomplete reference answers.** A useful record that nobody listed counts as a miss.
- **More records make ranking harder.** On the 48 questions whose references were already in the
  sample, Recall@20 fell from 87.63% to 83.62% on the full corpus.
- **Long records are cut.** The vectors of 4,892 records (10%) cover only their first 512 tokens.
  BM25 still reads the full text.
- **No conclusion about AIT.** No reference answer comes from the AIT laboratory alerts.
- **Fictional company.** Aster Vale is simulated, so real SOC data may behave differently.
- **Retrieval only.** These scores do not measure the quality of generated answers.
