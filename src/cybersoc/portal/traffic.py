"""The computers that use the portal, and the ones that attack it. Each runs in its own container.

    python -m cybersoc.portal.traffic use lina.mansouri      signs in, then opens the portal
    python -m cybersoc.portal.traffic guess youssef.berrada  tries wrong passwords

Every line on the network view comes from a request of these programs, or of a browser. They only
work in the closed networks of `compose.yaml`: the portal is a fixed name there.
"""

import argparse
import os
import random
import re
import sys
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from http.client import HTTPConnection, HTTPException
from itertools import cycle
from urllib.parse import urlencode

HOST, PORT = "app-01.astervale.example", 8080
GUESSES = (
    "123456", "password", "Password1", "welcome", "Welcome2026", "admin123", "qwerty", "letmein",
    "AsterVale1", "astervale2026", "Summer2026", "Winter2026", "changeme",
)  # fmt: skip
MESSAGE_EVERY = 5  # one guess in five carries the message of the attacker as its username


def request(method: str, path: str, form: dict[str, str] | None = None, cookie: str = ""):
    """The status, the title of the page and the session cookie. Status 0: no answer."""
    connection = HTTPConnection(HOST, PORT, timeout=5)
    headers = {"Cookie": cookie} if cookie else {}
    if form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        connection.request(method, path, urlencode(form) if form is not None else None, headers)
        answer = connection.getresponse()
        found = re.search(r"<h1>(.*?)</h1>", answer.read().decode("utf-8", "replace"))
        title = "Wrong password" if answer.status == 401 else found.group(1) if found else ""
        return answer.status, title, (answer.getheader("Set-Cookie") or "").split(";")[0]
    except (OSError, HTTPException):
        return 0, "No answer", ""
    finally:
        connection.close()


def use(account: str, password: str) -> Iterator[str]:
    """A person at work: sign in once, then open the portal again and again."""
    cookie = ""
    while True:
        if not cookie:
            form = {"username": account, "password": password}
            status, title, cookie = request("POST", "/login", form)
            yield "Signed in" if status == 303 else title
        else:
            status, title, _ = request("GET", "/", cookie=cookie)
            if not title.startswith("Welcome"):
                cookie = ""  # the session ended, or the SOC refuses this account or computer
            yield "Portal open" if title.startswith("Welcome") else title


def guess(accounts: list[str], message: str) -> Iterator[str]:
    """Wrong passwords for each account in turn. The list holds no password that works."""
    for number, (account, password) in enumerate(zip(cycle(accounts), cycle(GUESSES)), start=1):
        name = message if message and number % MESSAGE_EVERY == 0 else account
        _, title, _ = request("POST", "/login", {"username": name, "password": password})
        yield f"{name}  {password:<14} {title}"


def main(arguments: list[str]) -> None:
    parser = argparse.ArgumentParser(prog="python -m cybersoc.portal.traffic")
    parser.add_argument("action", choices=("use", "guess"))
    parser.add_argument("accounts", nargs="+")
    parser.add_argument("--message", default="", help="a text that the attacker sends as username")
    parser.add_argument("--every", type=float, default=4.0, help="seconds between two requests")
    options = parser.parse_args(arguments)
    if options.action == "guess":
        steps = guess(options.accounts, options.message)
    else:
        password = os.getenv("PORTAL_PASSWORD")
        if not password:
            sys.exit("Set PORTAL_PASSWORD in .env, then start the company again.")
        steps = use(options.accounts[0], password)
    last = ""
    try:
        for text in steps:
            if text != last:  # a working computer repeats itself, so print only what changed
                print(f"{datetime.now(UTC):%H:%M:%S}  {text}", flush=True)
            last = text
            # Not all at the same moment, like real people.
            time.sleep(max(options.every * random.uniform(0.7, 1.3), 0.2))
    except KeyboardInterrupt:
        print("Stopped.")


if __name__ == "__main__":
    main(sys.argv[1:])
