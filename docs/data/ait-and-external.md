# Collect and verify public sources

Use the [Python 3.11 setup](../getting-started.md#python-environment) from the repository root.
A clean checkout includes the internal release and public manifests. For each
absent source run its download command once. Existing targets are protected.
The downloads total approximately 158 MB and expand to about 3 GiB.

```sh
python scripts/download_ait.py
python scripts/download_external_knowledge.py
python scripts/check_ait_manifests.py
```

On a populated checkout run only the check. It verifies exact file membership,
SHA-256 and release metadata for 32 AIT and four external files. Investigate
mismatches against the pinned sources. To isolate a retry, both collectors
accept `--output-root` pointing to an empty staging directory. The checker
reads the checkout. For reproducibility, `publish_ait_manifests.py --output-root`
requires a separate destination with no existing manifest files. Compare the
result with the committed originals.

Collection stops at raw files. The [external guide](external-normalization.md) describes the
normalized release, which carries the notices below in its `NOTICE.md`. The [audit](using-the-data.md) explains why prior
processed, training, review and evaluation outputs are outside this release.
On older checkouts move any such ignored files outside `data/` for safekeeping.
Internal mutation tests copy only the internal dependencies declared by their fixtures.

## Attribution

- **Alert archive.** Max Landauer, Florian Skopik and Markus Wurzenberger,
  AIT Austrian Institute of Technology, [AIT Alert Data Set v1](https://doi.org/10.5281/zenodo.8263181)
  (2023), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
  [Zenodo record metadata](https://zenodo.org/api/records/8263181) declares `cc-by-4.0`.
  The collector extracts the original JSON files and flattens archive directories.
- **Annotations and server configurations.** The collector preserves the bytes
  from [ait-aecid/alert-data-set at ce927dd](https://github.com/ait-aecid/alert-data-set/tree/ce927ddaeaa674f6909e1de676fa7dc293e393bd).
  The [repository LICENSE at that commit](https://github.com/ait-aecid/alert-data-set/blob/ce927ddaeaa674f6909e1de676fa7dc293e393bd/LICENSE)
  is GNU GPL v3. The CSV-formatted `alerts_csv/*.txt` and YAML files are
  collected from this repository. See the [normalization audit](using-the-data.md#ait-ads-v1)
  for the distinction between upstream annotations and team-derived fields.

The upstream repository requests citation of Landauer, Skopik and Wurzenberger
(2024), *Introducing a New Alert Data Set for Multi-Step Attack Analysis*,
Proceedings of the 17th Cyber Security Experimentation and Test Workshop.
[Upstream citation](https://github.com/ait-aecid/alert-data-set#ait-alert-data-set-ait-ads)

ElrhAhmed produced the simulated Aster Vale releases. soulaimane-22 contributed
the AIT and public knowledge pipelines. The [collector](../../src/cybersoc/data/collectors/external.py)
pins each external file and checksum. The following notices are retained from
the original contribution.

## External source notices

- MITRE ATT&CK® Enterprise 20.1. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. License: The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research, development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy. Terms: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/
- CWE™ 5.0. © 2006–2026, The MITRE Corporation. CWE, CWSS, CWRAF, and the CWE logo are trademarks of The MITRE Corporation. License: The MITRE Corporation hereby grants you a non-exclusive, royalty-free license to use CWE for research, development, and commercial purposes. Any copy you make for such purposes is authorized on the condition that you reproduce MITRE’s copyright designation and this license in any such copy. Terms: https://cwe.mitre.org/about/termsofuse.html
- CISA Known Exploited Vulnerabilities (KEV) catalog 2026.12.11, distributed under the Creative Commons 0 1.0 License. Use does not imply endorsement by CISA or DHS. Terms: https://www.cisa.gov/sites/default/files/licenses/kev/license.txt
- CVE® List (CVE-2020-24186). Copyright © 1999-2026, The MITRE Corporation. CVE is a trademark and the CVE logo is a registered trademark of The MITRE Corporation. License: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE™). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy. Terms: https://www.cve.org/Legal/TermsOfUse
