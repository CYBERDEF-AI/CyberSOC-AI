# Normalizers

`internal`, `ait` and `external_corpus` build the published domain releases. The collectors never import
these modules.

- `ait` assembles the DN-05 alert aggregates, and `ait_content` writes their text from
  native fields.
- `ait_read` aligns source rows and preserves event and time annotations.
- `ait_filter` pairs duplicate alerts. `ait_group` builds five-minute groups.
- `ait_relabel` proposes an optional inferred label without changing the author fields.
- `ait_incidents` builds the superseded v1 incident candidates.
- `external_corpus` assembles the DN-06 records from `external_attack`, `external_cwe` and
  `external_vulnerabilities`. `external_records` resolves links and seals the envelope.
- `external_text` removes markup. `external_audit` counts what each source holds.
- `external` holds the earlier v1 readers. The release reuses its helpers and compares its
  selection with theirs.

See the [external guide](../../../../docs/data/external-normalization.md) before reuse.
