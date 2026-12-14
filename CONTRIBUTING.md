# Contributing

Install the Python 3.11 development environment and run the checks in the
[README](README.md). Keep dependency constraints synchronized with the project
metadata when updating direct dependencies.

Treat contract changes as schema changes. Document the intended compatibility,
add focused contract tests, and update the configuration when introducing a
schema version. Keep dataset payloads, generated manifests, and credentials
in local or approved external storage.
