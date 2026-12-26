"""Run from the repository root:

python -m cybersoc.api add-user NAME    add a user, or change a password
python -m cybersoc.api                  start the API and the dashboard with fake cases,
                                        on this computer only
"""

import argparse
import sys
from getpass import getpass
from pathlib import Path
from tempfile import TemporaryDirectory

from cybersoc.agents.executor import Executor
from cybersoc.agents.sandbox import Sandbox, load_inventory
from cybersoc.api.auth import add_user, load_users

USERS = Path("artifacts/agents/users.json")
DASHBOARD = Path("frontend/dist")
HOST, PORT = "127.0.0.1", 8000


def main(arguments: list[str]) -> None:
    parser = argparse.ArgumentParser(prog="python -m cybersoc.api")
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
    serve(users)


def serve(users: dict[str, str]) -> None:
    import uvicorn

    from cybersoc.api.app import create_app
    from cybersoc.api.fake import FakeWorkflow

    # A final result is permanent, so the fake cases get a new sandbox at each start.
    with TemporaryDirectory() as folder:
        sandbox = Sandbox(Path(folder) / "sandbox.db")
        workflow = FakeWorkflow(Executor(sandbox, load_inventory(Path("."))))
        origins = [f"http://{HOST}:{PORT}", f"http://localhost:{PORT}"]
        app = create_app(workflow, sandbox, users, origins, DASHBOARD)
        uvicorn.run(app, host=HOST, port=PORT)


if __name__ == "__main__":
    main(sys.argv[1:])
