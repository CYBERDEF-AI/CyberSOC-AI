# normalizers

What it is: code that turns the raw AIT alerts into incidents.

- `ait_read.py` joins each raw alert to its row in the label file and keeps its native metadata.
- `ait_filter.py` drops the Wazuh fast.log alerts that pair one-to-one with a Suricata alert.
- `ait_relabel.py` labels unlabelled DNS exfiltration as dnsteal and marks it relabelled.
- `ait_group.py` groups alerts into incidents (same host and name, less than 300 s).

How to run: you do not run it directly. `scripts/publish_ait_incidents.py` uses it.
Tests: `tests/data/test_ait_normalizers.py`.
