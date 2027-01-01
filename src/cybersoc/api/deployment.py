"""Initialize the persistent Compose graph before serving the real application."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from cybersoc.agents.investigation import GRAPH
from cybersoc.api.__main__ import CONFIG, DASHBOARD, USERS, model_settings, serve
from cybersoc.api.auth import load_users
from cybersoc.api.model import ModelNotReady, check_model
from cybersoc.data.corpus import load_corpus
from cybersoc.retrieval.graph.load import DATABASE, check_loaded, connect, load
from cybersoc.retrieval.graph.project import project
from cybersoc.retrieval.graph.selection import build_selection, write_selection


def prepare_graph(root: Path) -> None:
    folder = root / GRAPH
    if not folder.exists():
        print("Projecting the published corpus into graph artifacts.", flush=True)
        with TemporaryDirectory(dir=folder.parent) as temporary:
            staged = Path(temporary) / "graph"
            corpus = load_corpus(root)
            selection = build_selection(corpus)
            write_selection(selection, staged / "selection.json")
            project(corpus, selection, staged)
            staged.rename(folder)

    build = json.loads((folder / "build.json").read_text(encoding="utf-8"))
    with connect(root) as driver:
        marks = driver.execute_query("MATCH (b:Build) RETURN count(b)", database_=DATABASE)
        if marks.records[0][0] == 0:
            print("Loading the graph into Neo4j.", flush=True)
            load(driver, folder, reset=False)
        check_loaded(driver, build)


def main() -> None:
    if not (DASHBOARD / "index.html").is_file():
        raise SystemExit("The application image is missing the built dashboard.")
    local_no_login = os.getenv("CYBERSOC_LOCAL_NO_LOGIN") == "1"
    users = {} if local_no_login else load_users(USERS)
    if not local_no_login and not users:
        raise SystemExit(
            "Create a dashboard user first: docker compose run --rm --no-deps --build "
            "app python -m cybersoc.api add-user analyst"
        )
    try:
        check_model(model_settings(CONFIG))
        prepare_graph(Path.cwd())
    except (ModelNotReady, OSError, RuntimeError, ValueError) as problem:
        raise SystemExit(f"Cannot initialize CyberSOC-AI: {problem}") from problem
    serve(users, False, CONFIG, local_no_login=local_no_login)


if __name__ == "__main__":
    main()
