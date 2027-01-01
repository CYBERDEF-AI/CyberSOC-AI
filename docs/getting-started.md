# Installation and startup

[Project introduction](../README.md) · [Project report](report/README.md) · [Simulation guide](simulation-guide.md)

## Quick start

You need Docker Engine with Docker Compose v2 or later. Run the commands from the root of the repository. Compose starts
the dashboard, the API, Neo4j and Ollama together.

1. Put the vector search files in `artifacts/vector/`, as explained in
   [the vector instructions](vector_rag/reproduce.md#2-get-the-inputs). On Linux, if the owner of these files does not
   have the UID and GID 1000, set `CYBERSOC_UID` and `CYBERSOC_GID` in `.env` before building.
2. Create the Neo4j password once. The command keeps an existing one.

   ```sh
   (
     set -euC
     umask 077
     mkdir -p artifacts/container-secrets
     chmod 700 artifacts/container-secrets
     if [ ! -e artifacts/container-secrets/neo4j_auth ]; then
       neo4j_password=$(openssl rand -hex 24)
       printf 'neo4j/%s\n' "$neo4j_password" > artifacts/container-secrets/neo4j_auth
       chmod 444 artifacts/container-secrets/neo4j_auth
     fi
   )
   ```

3. Create the login of the analyst once. The password needs at least 12 ASCII characters.

   ```sh
   docker compose run --rm --no-deps --build app python -m cybersoc.api add-user analyst
   ```

4. Start the application.

   ```sh
   docker compose up --build --wait
   ```

Then open <http://127.0.0.1:8000>, sign in and start an alert.

The [simulation guide](simulation-guide.md) explains the optional employee portal and closed-network demonstration.
The attacker demonstrates the prepared scenario; it does not create the seeded alert automatically.

The first start takes several minutes: it downloads the model, builds the graph from the corpus and loads it into Neo4j. To
follow it, run `docker compose logs -f app ollama-model neo4j`. Ollama uses the processor by default.
`docker compose down` stops the application and keeps the cases, the users, the graph and the model.

## Python environment

Commands below run from the repository root. Create a Python 3.11 environment before running data or agent scripts.
The model-free example installs API and test dependencies; real retrieval also needs the graph and embedding extras
and existing pinned assets.

### Try the dashboard without a model

This mode uses the real workflow with invented answers. It needs Python 3.11 and Node.js 22.22.2 or later, but no GPU, model or database.

```sh
python3.11 -m venv .venv
.venv/bin/python -m pip install --constraint requirements/dev.txt -e '.[dev,api]'
npm --prefix frontend ci && npm --prefix frontend run build
.venv/bin/python -m cybersoc.api add-user analyst
.venv/bin/python -m cybersoc.api --fake
```

### Run the checks

With the same Python environment:

```sh
.venv/bin/python -m ruff check src scripts tests evaluation
.venv/bin/python -m pytest
npm --prefix frontend test
```
