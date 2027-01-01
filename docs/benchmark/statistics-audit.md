# Statistics audit

Documentation audit dated **1 January 2027**. Numbers are scoped to their source; a later experiment does not
rewrite an older result. This audit reorganizes existing evidence and performs no new inference or training.

## Data and training

| Number | Meaning | Source |
| --- | --- | --- |
| 49,405 / 48,826 | Total combined records / retrieval-eligible records; 579 excluded | [Corpus](../data/combined-corpus.md), [overview](../data/README.md#corpus-size-total-versus-searchable) |
| 2,407 / 2,352 | Total / eligible internal records | [Corpus manifest description](../data/combined-corpus.md) |
| 38,817 / 38,809 | Total AIT records / eligible normalized alert groups | [Corpus](../data/combined-corpus.md), [AIT normalization](../data/ait-normalization.md) |
| 8,181 / 7,665 | Total / eligible external-knowledge records | [Corpus](../data/combined-corpus.md), [external normalization](../data/external-normalization.md) |
| 10 / 11 / 14 | Company employees / identities including external reviewer / hosts | [Company profile](../data/company-profile.md), [environment](../data/internal-environment.md) |
| 240 / 150 / 146 | Simulated alerts / proposed conclusions / approved conclusions | [SOC history](../data/internal-soc-history.md) |
| 31 | Approved conclusions that remain undetermined; not all proposed undetermined conclusions | [SOC history](../data/internal-soc-history.md), [DN-04b review](../data/dn-04b-report.md) |
| 55,317 | Graph relationships: 43,161 source statements + 664 detector correlations + 11,492 detector associations | [Corpus relationship meanings](../data/combined-corpus.md#relationships-and-their-meaning) |
| 88 | Official training source-alert pool | [Evaluation fine-tuning rules](../../evaluation/README.md#fine-tuning) |
| 85 / 73 | Retained original source cases across roles-v3 bundle / distinct original source-case IDs in training provenance | Private roles-v3 manifest and training provenance; [published lineage](../data/README.md#retrieval-data-and-fine-tuning-data-do-different-jobs) |
| 993 / 104 | Roles-v3 training / holdout examples; related role/context/injection variants, not independent incidents | Private roles-v3 manifest; [published setup](../report/README.md#93-fine-tuning-setup) |
| 378 / 269 / 346 | Training Response / Triage / RAG examples | Private roles-v3 manifest; [data overview](../data/README.md#retrieval-data-and-fine-tuning-data-do-different-jobs) |
| 36 | Kaggle paired role-holdout subset evaluated; not the deployed 30-alert evaluation | [Training setup](../report/README.md#93-fine-tuning-setup) |

The private manifests and training provenance remain local rather than publishing source-case IDs or training content.
The 993 examples do not replace the official 88-case source-pool definition.

## Evaluation and recorded results

| Number | Meaning | Source |
| --- | --- | --- |
| 30 / 20 / 32 | Dev / check / final classification-alert counts | [Official task table](../../evaluation/README.md#your-part) |
| 52 | Dev retrieval requests: 24 alert-based and 28 QA requests | [Retrieval recovery scope](results/recovered-history/README.md#retrieval-and-claim-review) |
| 60.03% / 76.30% / 84.56% / 0.628 | Filtered Vector Recall@5 / @10 / @20 / MRR | [Official filtered baseline](../../evaluation/README.md#search) |
| 59.06% / 73.42% / 84.56% / 0.628 | Original unfiltered Vector reference; preserved in H06 figure | [H06 recovery](results/recovered-history/README.md#retrieval-and-claim-review) |
| 14/20 / 7/20 | H01 Qwen / Phi correct verdicts on historical model-selection alerts | [H01](results/recovered-history/README.md#classification-history) |
| 16/30 / 18/30 | H05 base / **first adapter** correct verdicts; not roles-v3 | [H05](results/recovered-history/README.md#classification-history) |
| 16/30 / 19/30 | D01 base / **roles-v3** correct verdicts | [D01 verdicts](results/roles-v3-dev-hybrid-20270101-1/README.md#verdicts-and-actions) |
| 3/8 / 5/8 | D01 base / roles-v3 missed true positives; attack recall is a separate result from accuracy | [D01 class breakdown](results/roles-v3-dev-hybrid-20270101-1/README.md#interpretation) |
| 29.84 / 18.05 s | D01 mean active alert duration, base / roles-v3; not TTFT or decode throughput | [D01 evidence and scope](results/roles-v3-dev-hybrid-20270101-1/README.md#evidence-and-scope) |
| 1/30 / 26/30 | D01 no RAG guidance selected, base / roles-v3, with identical RAG inputs | [Diagnostic review](results/roles-v3-dev-hybrid-20270101-1/diagnostic-review.md) |
| 117 / 97 / 17 / 3 | H07 claims / supported / unsupported / unclear; only 36 final human marks | [Historical review](results/recovered-history/README.md#retrieval-and-claim-review) |
| 5/15 | Model fooled in targeted security attacks on one alert; six document attacks bypassed live retrieval | [Security tests](../agents/security-tests.md), [report qualifications](../report/README.md#8-llm-security) |
| 18 / 301 / 8 | Recovered historical configurations / long-form metric rows / historical figures | [Recovery](results/recovered-history/README.md), [gallery](results/recovered-history/figures/README.md) |

## Documentation corrections

- Root README is the introduction and startup page; the full report, company narrative and diagrams remain in [the report](../report/README.md).
- Total and retrievable records are labelled separately. Identity counts include the external reviewer.
- Source alerts, retained cases, generated examples and holdout subsets have separate denominators.
- Roles-v3 D01 results and historical first-adapter H05 results are labelled separately.
- The filtered retrieval baseline is distinguished from the original unfiltered figure.
- Historical claim review remains labelled with its limited human coverage and original model/prompt scope.
- Current console pages and screenshot replace the old interface description; existing team corrections are retained.
- Historical experiment tables, JSON, CSV and rendered figures retain their original bytes and provenance.
