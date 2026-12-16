# Normalizers

`internal` and `ait` build the published domain releases. The collectors never import
these modules.

- `ait` assembles the DN-05 alert aggregates, and `ait_content` writes their text from
  native fields.
- `ait_read` aligns source rows and preserves event and time annotations.
- `ait_filter` pairs duplicate alerts. `ait_group` builds five-minute groups.
- `ait_relabel` proposes an optional inferred label without changing the author fields.
- `ait_incidents` builds the superseded v1 incident candidates.
- `external` reads pinned formats and returns candidate records and unresolved links.

`external` has no publication entry point yet. See the
[normalization audit](../../../../docs/data/using-the-data.md) before reuse.
