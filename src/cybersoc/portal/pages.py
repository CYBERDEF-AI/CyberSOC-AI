"""The pages of the portal. Each page is one answer, with its style inside."""

from base64 import b64encode
from collections.abc import Mapping
from hashlib import sha256
from html import escape
from itertools import groupby
from pathlib import Path

from fastapi.responses import HTMLResponse

from cybersoc.portal.company import SECURITY, Employee

STYLE = (Path(__file__).parent / "portal.css").read_text(encoding="utf-8")
STYLE_HASH = b64encode(sha256(STYLE.encode()).digest()).decode()
HEADERS = {
    "Content-Security-Policy": f"default-src 'none'; style-src 'sha256-{STYLE_HASH}'; "
    "form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    # Not "no-referrer": browsers would then send our own form with the origin "null".
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
}

# The flower of the company name: twelve petals around a yellow center.
FLOWER = (
    '<svg class="flower" viewBox="-50 -50 100 100" aria-hidden="true">'
    + "".join(
        f'<ellipse rx="6.5" ry="19" cy="-28" transform="rotate({angle})"/>'
        for angle in range(0, 360, 30)
    )
    + '<circle r="10"/></svg>'
)


def page(title: str, body: str, status: int = 200, kind: str = "") -> HTMLResponse:
    return HTMLResponse(
        f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{escape(title)}</title><style>{STYLE}</style></head>"
        f'<body class="{kind}">{body}</body></html>',
        status,
    )


# Outside the portal


def sign_in(status: int = 200, problem: str = "", username: str = "") -> HTMLResponse:
    alert = f'<p class="problem" role="alert">{escape(problem)}</p>' if problem else ""
    return page(
        "Sign in, Employee portal",
        f"""<div class="cover">{FLOWER}<p>Aster Vale</p></div>
<main><h1>Employee portal</h1><p class="intro">Sign in with your Aster Vale account.</p>{alert}
<form method="post" action="/login">
<label for="username">Username</label>
<input id="username" name="username" value="{escape(username)}" placeholder="first.last"
 autocomplete="username" autocapitalize="none" spellcheck="false" required maxlength="64">
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required
 maxlength="128">
<button>Sign in</button></form>
<p class="help">Cannot sign in? Contact {SECURITY}.</p></main>""",
        status,
        "login",
    )


def refused(status: int, title: str, reason: str = "", facts: str = "") -> HTMLResponse:
    text = f"<p>{escape(reason)}</p>" if reason else ""
    return page(
        title,
        f"<main>{FLOWER}<h1>{escape(title)}</h1>{text}{facts}</main>",
        status,
        "refused",
    )


def _facts(*rows: tuple[str, str]) -> str:
    items = "".join(
        f"<div><dt>{escape(name)}</dt><dd>{escape(value)}</dd></div>" for name, value in rows
    )
    return f"<dl>{items}</dl>"


def account_disabled(username: str) -> HTMLResponse:
    return refused(
        403,
        "This account is disabled",
        f"The security team disabled it. Contact {SECURITY} to get it back.",
        _facts(("Account", username)) + '<p class="back"><a href="/">Back to the sign-in</a></p>',
    )


def address_blocked(address: str) -> HTMLResponse:
    text = "The security team blocked this address. Nothing on this server is available to it."
    return refused(403, "This address is blocked", text, _facts(("Address", address)))


def server_isolated() -> HTMLResponse:
    text = "The security team disconnected the employee portal from the network."
    return refused(503, "This server is isolated", text)


# Inside the portal


def initials(name: str) -> str:
    words = name.split()
    return (words[0][0] + words[-1][0]).upper()


def home(person: Employee, employees: Mapping[str, Employee]) -> HTMLResponse:
    people = sorted(employees.values(), key=lambda p: (p.department, p.name))
    teams = "".join(
        f"<section><h3>{escape(team)}</h3><ul>"
        + "".join(
            f'<li><span class="initials" aria-hidden="true">{escape(initials(p.name))}</span>'
            f"<span><b>{escape(p.name)}</b><small>{escape(p.username)}</small></span></li>"
            for p in members
        )
        + "</ul></section>"
        for team, members in groupby(people, key=lambda p: p.department)
    )
    account = _facts(
        ("Department", person.department),
        ("Username", person.username),
        ("Computer", person.workstation),
    )
    return page(
        "Aster Vale",
        f"""<header><a class="brand" href="/">{FLOWER}Aster Vale</a>
<div class="account"><span>{escape(person.name)}</span>
<form method="post" action="/logout"><button class="plain">Sign out</button></form></div></header>
<main class="home"><h1>Welcome, {escape(person.name)}</h1><div class="columns">
<section class="card"><h2>Your account</h2>{account}</section>
<section class="card"><h2>Company directory</h2><div class="teams">{teams}</div></section>
</div></main>""",
    )
