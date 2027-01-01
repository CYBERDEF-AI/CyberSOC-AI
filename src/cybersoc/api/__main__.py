"""Run from the repository root:

python -m cybersoc.api add-user NAME    add a user, or change a password
python -m cybersoc.api                  start the API and the dashboard, on this computer only
python -m cybersoc.api --fake           the same with invented alerts and answers, without a model
"""

import argparse
import os
import socket
import sys
from contextlib import ExitStack, contextmanager, nullcontext
from getpass import getpass
from pathlib import Path
from tempfile import TemporaryDirectory

from cybersoc.agents.sandbox import load_inventory
from cybersoc.api.auth import add_user, load_users

USERS = Path("artifacts/agents/users.json")
CASES = Path("artifacts/agents/api")
CONFIG = Path("configs/agents-dev.yaml")
DASHBOARD = Path("frontend/dist")
HOST, PORT = os.getenv("CYBERSOC_HOST", "127.0.0.1"), 8000


def main(arguments: list[str]) -> None:
    parser = argparse.ArgumentParser(prog="python -m cybersoc.api")
    parser.add_argument("--fake", action="store_true", help="invented alerts, without a model")
    parser.add_argument("--config", type=Path, default=CONFIG, help="the settings of the model")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("add-user").add_argument("name")
    options = parser.parse_args(arguments)
    if options.command == "add-user":
        password = getpass("Password: ")
        if password != getpass("Again: "):
            sys.exit("The two passwords differ.")
        try:
            add_user(USERS, options.name, password)
        except ValueError as error:
            sys.exit(f"Not saved: {error}")
        return
    if not (users := load_users(USERS)):
        sys.exit("No user yet. Run: python -m cybersoc.api add-user NAME")
    serve(users, options.fake, options.config)


def serve(users: dict[str, str], fake: bool, config: Path, *, local_no_login: bool = False) -> None:
    from cybersoc.api.app import create_app
    from cybersoc.api.fake import fake_lookup
    from cybersoc.api.neighbours import neo4j_lookup

    # The port comes first: a second server must stop before it touches the cases of this one.
    try:
        server = socket.create_server((HOST, PORT))
    except OSError:
        sys.exit(f"Cannot use {HOST}:{PORT}. Is the server already running?")

    import uvicorn

    with (
        server,
        fake_cases() if fake else real_cases(config) as workflow,
        nullcontext(fake_lookup()) if fake else neo4j_lookup(Path(".")) as graph,
    ):
        origins = [f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"]
        app = create_app(
            workflow,
            workflow.sandbox,
            users,
            origins,
            DASHBOARD,
            graph,
            local_no_login=local_no_login,
        )
        print(f"Open http://{HOST}:{PORT}", "with FAKE DATA" if fake else "", flush=True)
        try:
            uvicorn.Server(uvicorn.Config(app)).run(sockets=[server])
        except KeyboardInterrupt:
            pass


@contextmanager
def fake_cases():
    """A new folder at each start, so that the demo can be repeated."""
    from cybersoc.api.fake import FAKE_ALERTS, FakeModel, fake_investigator
    from cybersoc.api.graph import open_workflow

    inventory = load_inventory(Path("."))
    with (
        TemporaryDirectory(ignore_cleanup_errors=True) as folder,
        open_workflow(
            Path(folder),
            FAKE_ALERTS,
            FakeModel(2),
            fake_investigator(),
            inventory,
            "fake",
        ) as workflow,
    ):
        yield workflow


@contextmanager
def real_cases(config: Path):
    from cybersoc.agents.llm import OllamaLLM
    from cybersoc.api.alerts import load_alerts
    from cybersoc.api.graph import open_workflow
    from cybersoc.api.investigation import SearchNotReady, open_investigator
    from cybersoc.api.model import ModelNotReady, check_model
    from cybersoc.api.trace import code_version

    code = code_version(Path("."))  # first: the files can change while the search opens
    settings = model_settings(config)
    try:
        check_model(settings)
    except ModelNotReady as problem:
        print(f"WARNING: cases will fail until this is fixed. {problem}", file=sys.stderr)
    llm = OllamaLLM.from_settings(settings)
    with ExitStack() as stack:
        try:  # before the server accepts requests: it takes minutes
            investigator = stack.enter_context(open_investigator(llm))
        except SearchNotReady as problem:
            sys.exit(str(problem))
        workflow = stack.enter_context(
            open_workflow(
                CASES,
                load_alerts(Path(".")),
                llm,
                investigator,
                load_inventory(Path(".")),
                "graph",
                lambda: check_model(settings),
                code,
                Path(file) if (file := os.getenv("CYBERSOC_CONTROLS")) else None,
            )
        )
        yield workflow


def model_settings(config: Path):
    from cybersoc.agents.llm import load_settings

    settings = load_settings(config)
    if url := os.getenv("CYBERSOC_OLLAMA_URL"):
        settings = settings.model_copy(update={"base_url": url})
    return settings


if __name__ == "__main__":
    main(sys.argv[1:])
