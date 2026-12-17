# DN-07b: contradicted address of the shaw DNS server

DN-07b resolves finding B1 of the DN-07 review. It publishes `ait-ads-normalized-2026.12.3` and
`cybersoc-corpus-2026.12.1`. Host and address keys are now also withheld for the 128 aggregates of
shaw `inet-dns`. No other claim in the corpus changed.

## B1: evidence

**Confirmed.** The scenario configuration gives `inet-dns` the address 172.27.183.254. The raw files
contradict it:

| Source | Observation | Alerts |
| --- | --- | ---: |
| `inet-firewall`, Suricata | Every DNS flow goes from 10.70.32.4 to 10.70.63.254 | 55 |
| `inet-firewall`, AMiner | Every dnsmasq query forwarded upstream goes to 10.70.63.254 | 3 |
| `inet-dns`, AMiner | Its dnsmasq log records queries from 10.70.32.4, the source of those flows | 19 |
| All flows and log entries of shaw | 172.27.183.254 appears in none. It occurs only as the agent ID. | 0 |

The two logs also agree on single queries. At 00:19:25 on 25 January, `inet-dns` logs a query for
`motd.ubuntu.com` from 10.70.32.4 (line 62 of `shaw_aminer.json`). In the same second the firewall
logs that it forwarded that name to 10.70.63.254 (line 65). A second pair follows at 17:18:42 on
28 January (lines 628 and 635).

The same traffic confirms the configuration everywhere else. In the other seven scenarios, every
DNS flow and every upstream query of the firewall goes to the configured address of `inet-dns`.

## Root cause

DN-07 compared an agent's address only with the agent's own Suricata flows. `inet-dns` raises no
Suricata alerts, so it was never compared. The absence of a conflict was then read as agreement.
The DN-07 report also stated that no log contradicts the address, which was wrong.

## Correction

Each of the 128 aggregates:

- is `uncertain` and has no host or address key
- keeps 172.27.183.254 as its configured address, and keeps its agent key
- holds the observed address in `attributes.identity.resolver`, as evidence only
- states the contradiction in its text

The shaw scenario record holds the same evidence, with a statement in `uncertainty`.

### Validation

| Check | Scope | Effect |
| --- | --- | --- |
| DNS server rule | The firewall and the Internet DNS server that the configuration names | Contests the server if all reported upstream queries go elsewhere and its own log shows the same client. One query to the configured address is enough to leave it uncontested. |
| Address evidence | Every uncontested agent, in `--check-sources` | Fails if no flow or log entry of the scenario shows a configured address of the agent |

Neither check treats an observed address as a host identity. The first ignores other services and
other addresses in the server's log. The second only compares observations with the configuration.

Both checks detect B1 in the superseded release, each without the other. A regression test
repeats the finding from the raw files alone, without the normalizer or the validator.

Shaw `inet-dns` was the only uncontested agent without address evidence in any scenario.

## Verified results

| Measure | DN-07 | DN-07b |
| --- | ---: | ---: |
| AIT records | 38,817 | 38,817 |
| `disputed` aggregates | 5,558 | 5,558 |
| `uncertain` aggregates | 2,137 | 2,265 |
| `uncontested` aggregates | 31,114 | 30,986 |
| **Aggregates without host and address keys** | **7,695** | **7,823** |
| Corpus records | 49,405 | 49,405 |
| Detector-associated technique links | 11,492 | 11,492 |
| Audit-only author links | 4,327 | 4,327 |

- All entity IDs are unchanged. 129 records have a new revision ID: the 128 aggregates and the shaw
  scenario record. The other 38,688 keep theirs.
- In the corpus audit, only the versions and the digest of the links differ. The digest covers exact
  revisions.
- Excluding `ait/shaw/scenario` removes all 3,475 shaw aggregates and every edge to them.
- The superseded releases are unchanged and still match their seals.

## Verification

- All 740 pytest tests passed, including those that need the raw files. Ruff lint and format checks
  passed.
- The AIT source check compared all 2,655,821 alerts and annotation rows with the new release and
  derived every record again.
- The corpus source check compared the links with all 403,026 tagged alerts and 1,817,250 labelled
  rows.
- A second publication of both releases was identical byte for byte.
- Mutation checks detected all 44 AIT faults, seven of them new, and all 20 corpus and 12 shared
  faults. The external and SOC mutation checks were not repeated, as their code did not change.

## Limitations

- **The true address stays unknown.** The evidence is strong that 10.70.63.254 serves the firewall's
  DNS queries, but the dataset does not state whose address it is.
- **The DNS rule covers one role.** It depends on the groups `dnsservers`, `firewall` and `internet`
  in the configuration. The address evidence check covers all other agents, but it needs the raw
  files, which CI does not have.
- **`uncontested` is still not a verification.** One sighting of the address is enough.
- **Storage.** The release adds 222 MiB to a checkout, which now holds about 972 MiB of normalized
  data. The storage policy proposed in the [DN-07 report](dn-07-report.md#storage) was
  still open then. [DN-09](dn-09-report.md) resolved it.
- The other limitations of the [DN-07 report](dn-07-report.md#limitations) still apply.
