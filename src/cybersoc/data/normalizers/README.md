# Deferred conversion helpers

These modules have no publication entry point. The collectors never import them.

- `ait_read` aligns source rows and preserves event and time annotations.
- `ait_filter` pairs duplicate alerts. `ait_group` builds five-minute groups.
- `ait_relabel` proposes an optional inferred label without changing the author fields.
- `ait_incidents` constructs candidate payloads, separate annotations and row traces.
- `external` reads pinned formats and returns candidate records and unresolved links.

See the [normalization audit](../../../../docs/data/using-the-data.md) before reuse.
