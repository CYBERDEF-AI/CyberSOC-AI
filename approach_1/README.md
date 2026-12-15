# CyberSOC data pipeline, approach 1

Turns the AIT alert data into incidents (`data/processed/incidents.jsonl`, the model
input) and their labels (`data/processed/labels.jsonl`, the answer key).

## Rebuild

Run every command from the approach_1/ folder. It has its own virtual environment and
Python version (3.15.2), separate from the repository's Python 3.11 package.

Needs Python 3 only. Python version used: 3.15.2 (tested on Linux; not yet tested on Windows).

Linux :

```bash
python3 src/download.py                   # fills data/raw (about 3 GB); stops if it exists
python3 src/download_knowledge.py         # fills data/raw/knowledge (ATT&CK, KEV, CWE, CVE)
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python src/build.py             # about 40 s; writes incidents.jsonl and labels.jsonl
.venv/bin/python src/build_knowledge.py   # writes knowledge.jsonl
python3 src/build_training.py             # writes data/training/train.jsonl
.venv/bin/python src/verify.py            # every file must report OK
python3 src/quality.py                    # checks and metrics; must end without an error
```

Windows (PowerShell):

```powershell
py src\download.py
py src\download_knowledge.py
py -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python src\build.py
.venv\Scripts\python src\build_knowledge.py
py src\build_training.py
.venv\Scripts\python src\verify.py
py src\quality.py
```

Expected result: 2,349,098 alerts (2,655,821 in the label files, minus 306,723
Suricata fast.log copies), 38,799 incidents, 4,397 attack incidents.

## Quality checks

`src/quality.py` reads the three files in data/processed and checks them: fields,
ids, incident length (under 300 s), sample logs (1 to 5, none empty, repeated or over
2000 characters), labels consistent with their attack steps and technique ids, every
technique and knowledge link pointing to a knowledge record, and identical incidents
having the same label. It then prints the attack share per split, attack incidents per
type and split, and a baseline (alert name only) that a model must beat. It uses only
the standard library and exits with an error if any check fails. Run it from the
approach_1/ folder after the build: `python3 src/quality.py` (Windows: `py src\quality.py`).

## Label corrections

- Dropped: 306,723 Wazuh alerts from /var/log/suricata/fast.log. Each is a copy of a
  Suricata alert, and only the Suricata alert carries the attack label.
- Relabelled: 175 AMiner DNS alerts get the label dnsteal (151 incidents become
  attacks). Their logs hold DNS queries in the exfiltration format (chunks ending in
  "-.", then a file name and a domain) to a domain that the network's
  dnsteal-labelled alerts use. The dataset labels dnsteal mainly on Suricata ".biz"
  alerts, so where the exfiltration domain is not .biz these alerts were left
  unlabelled.

## Known limitations

- 33 incidents labelled normal contain web requests from the attacker's scanners
  (user agent "Nmap Scripting Engine" or "WPScan"), in 28 of them visible in
  sample_logs. They are on hosts other than the attacked intranet server
  (webserver, cloud_share and mail servers) in all 7 networks except shaw. The
  dataset labels them "-", and this pipeline keeps the dataset's labels.

## Data

AIT Alert Data Set, CC BY 4.0.
Alerts: https://zenodo.org/record/8263181.
Labels and host configs: https://github.com/ait-aecid/alert-data-set
(commit ce927ddaeaa674f6909e1de676fa7dc293e393bd).

## Knowledge sources

- MITRE ATT&CK® Enterprise 20.1. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. License: The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research, development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy. Terms: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/
- CWE™ 5.0. © 2006–2026, The MITRE Corporation. CWE, CWSS, CWRAF, and the CWE logo are trademarks of The MITRE Corporation. License: The MITRE Corporation hereby grants you a non-exclusive, royalty-free license to use CWE for research, development, and commercial purposes. Any copy you make for such purposes is authorized on the condition that you reproduce MITRE’s copyright designation and this license in any such copy. Terms: https://cwe.mitre.org/about/termsofuse.html
- CISA Known Exploited Vulnerabilities (KEV) catalog 2026.12.11, distributed under the Creative Commons 0 1.0 License. Use does not imply endorsement by CISA or DHS. Terms: https://www.cisa.gov/sites/default/files/licenses/kev/license.txt
- CVE® List (CVE-2020-24186). Copyright © 1999-2026, The MITRE Corporation. CVE is a trademark and the CVE logo is a registered trademark of The MITRE Corporation. License: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE™). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy. Terms: https://www.cve.org/Legal/TermsOfUse
