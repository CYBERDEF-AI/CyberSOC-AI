# Contributing

Install the Python 3.11 development environment and run the checks in the
[README](README.md). Keep dependency constraints synchronized with the project
metadata when updating direct dependencies.

Treat contract changes as schema changes. Document the intended compatibility,
add focused contract tests, and update the configuration when introducing a
schema version.

The [published releases](data/README.md) and their [archives](data/archive/README.md) are the tracked data
exception. Keep their bytes, manifests, publication inputs and revision IDs unchanged. Use a disposable output directory for reproduction checks. Keep
credentials, local environments, experimental data and derived outputs out of Git.
