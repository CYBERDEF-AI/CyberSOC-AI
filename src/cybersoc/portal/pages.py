"""The pages of the portal. Each page is one answer: its style and its script are inside."""

from base64 import b64encode
from collections.abc import Sequence
from dataclasses import dataclass
from hashlib import sha256
from html import escape
from itertools import groupby
from pathlib import Path

from fastapi.responses import HTMLResponse

from cybersoc.portal.company import SECURITY, Company, Computer, Employee

HERE = Path(__file__).parent
STYLE = (HERE / "portal.css").read_text(encoding="utf-8")
SCRIPT = (HERE / "network.js").read_text(encoding="utf-8")


def _hash(text: str) -> str:
    return f"'sha256-{b64encode(sha256(text.encode()).digest()).decode()}'"


HEADERS = {
    "Content-Security-Policy": f"default-src 'none'; style-src {_hash(STYLE)}; "
    f"script-src {_hash(SCRIPT)}; connect-src 'self'; form-action 'self'; base-uri 'none'; "
    "frame-ancestors 'none'",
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


def _icon(drawing: str) -> str:
    return f'<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">{drawing}</svg>'


COMPUTER = _icon('<rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M8.5 20h7M12 16v4"/>')
SERVER = _icon(
    '<rect x="4" y="3.5" width="16" height="7" rx="1.5"/>'
    '<rect x="4" y="13.5" width="16" height="7" rx="1.5"/><path d="M7.5 7h.01M7.5 17h.01"/>'
)


@dataclass(frozen=True)
class SignIn:
    at: str
    address: str
    place: str


def page(
    title: str, body: str, status: int = 200, kind: str = "", script: str = ""
) -> HTMLResponse:
    code = f"<script>{script}</script>" if script else ""
    return HTMLResponse(
        f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{escape(title)}</title><style>{STYLE}</style></head>"
        f'<body class="{kind}">{body}{code}</body></html>',
        status,
    )


# Outside the portal


def sign_in(
    status: int = 200, problem: str = "", username: str = "", security: bool = False
) -> HTMLResponse:
    alert = f'<p class="problem" role="alert">{escape(problem)}</p>' if problem else ""
    title = "Company network" if security else "Employee portal"
    intro = (
        f"For {SECURITY} only. This sign-in is separate from the employee portal."
        if security
        else "Sign in with your Aster Vale account."
    )
    return page(
        f"Sign in, {title}",
        f"""<div class="cover">{FLOWER}<p>Aster Vale</p></div>
<main><h1>{title}</h1><p class="intro">{intro}</p>{alert}
<form method="post" action="{"/monitor" if security else "/login"}">
<label for="username">Username</label>
<input id="username" name="username" value="{escape(username)}" placeholder="first.last"
 autocomplete="username" autocapitalize="none" spellcheck="false" required maxlength="64">
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required
 maxlength="128">
<button>Sign in</button></form>
<p class="help">Cannot sign in? Contact {SECURITY}.</p></main>""",
        status,
        "login security" if security else "login",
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


def stopped(reason: str, address: str, computer: Computer | None) -> HTMLResponse:
    """The page for an address, a computer or a server that the SOC took off the network."""
    if reason == "blocked":
        text = "The security team blocked this address. Nothing on this server is available to it."
        return refused(403, "This address is blocked", text, _facts(("Address", address)))
    if reason == "computer_isolated":
        text = (
            "The security team disconnected it from the company network. "
            f"Leave it switched on and contact {SECURITY}."
        )
        name = computer.hostname if computer else address
        return refused(
            403, "This computer is isolated", text, _facts(("Computer", name), ("Address", address))
        )
    return refused(
        503,
        "This server is isolated",
        "The security team disconnected the employee portal from the network.",
    )


# Inside the portal


def _header(place: str, person: Employee, sign_out: str, extra: str = "") -> str:
    return f"""<header><a class="brand" href="{place}">{FLOWER}Aster Vale</a>{extra}
<div class="account"><span>{escape(person.name)}</span>
<form method="post" action="{sign_out}"><button class="plain">Sign out</button></form></div>
</header>"""


OUTSIDE = ' class="outside"'


def initials(name: str) -> str:
    words = name.split()
    return (words[0][0] + words[-1][0]).upper()


def home(person: Employee, company: Company, sign_ins: Sequence[SignIn]) -> HTMLResponse:
    link = ""
    if person.department == SECURITY:
        link = '<nav><a href="/monitor">Company network</a></nav>'
    rows = "".join(
        f'<li><time datetime="{escape(s.at)}">{escape(s.at[11:16])} UTC</time>'
        f"<span>{escape(s.address)}</span>"
        f"<b{OUTSIDE if s.place.startswith('Outside') else ''}>{escape(s.place)}</b></li>"
        for s in sign_ins
    )
    people = sorted(company.employees.values(), key=lambda p: (p.department, p.name))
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
    return page(
        "Aster Vale",
        f"""{_header("/", person, "/logout", link)}<main class="home">
<h1>Welcome, {escape(person.name)}</h1>
<div class="columns"><div>
<section class="card"><h2>Your account</h2>
{
            _facts(
                ("Department", person.department),
                ("Username", person.username),
                ("Computer", person.workstation),
            )
        }</section>
<section class="card"><h2>Your last sign-ins</h2><ul class="sign-ins">{rows}</ul>
<p>You do not recognize one of them? Contact {SECURITY}.</p></section></div>
<section class="card"><h2>Company directory</h2><div class="teams">{teams}</div></section>
</div></main>""",
    )


# The company network


def _node(computer: Computer, server: str) -> str:
    main = computer.hostname == server
    icon = COMPUTER if computer.username else SERVER
    return f"""<li class="node{" main" if main else ""}" data-address="{escape(computer.address)}"
 data-host="{escape(computer.hostname)}" data-user="{escape(computer.username)}">{icon}
<span class="who"><b>{escape(computer.label)}</b>
<small>{escape(computer.short)}<i>{escape(computer.address)}</i></small></span>
<span class="state"></span></li>"""


def _zone(company: Company, name: str, server: str) -> str:
    inside = [c for c in company.computers if c.network == name]
    nodes = "".join(
        _node(c, server) for c in sorted(inside, key=lambda c: (c.hostname != server, c.hostname))
    )
    addresses = f"<small>{escape(company.networks[name])}</small>"
    return f"""<section class="zone"><h2>{escape(name)}{addresses}</h2>
<ul>{nodes}</ul></section>"""


def network(company: Company, person: Employee, server: str) -> HTMLResponse:
    filters = "".join(
        f'<label><input type="radio" name="show" value="{value}"{" checked" if not value else ""}>'
        f"<span>{text}</span></label>"
        for value, text in (
            ("", "All"),
            ("signed_in", "Signed in"),
            ("wrong_password", "Wrong password"),
            ("refused", "Refused"),
        )
    )
    feed = '<span id="feed" class="feed">Connecting</span>'
    return page(
        "Company network, Aster Vale",
        f"""{_header("/monitor", person, "/monitor/logout", feed)}<main class="network">
<div class="title"><h1>Company network</h1>
<p id="now" role="status">Waiting for the first request</p></div>
<div id="map"><svg id="lines" aria-hidden="true"></svg>
<div class="outside"><section class="zone"><h2>Outside<small>Internet</small></h2>
<ul id="outside"></ul></section></div>
<div class="servers">{_zone(company, "Servers", server)}</div>
<div class="inside">{_zone(company, "Corporate", server)}{_zone(company, "Management", server)}
<section class="zone" id="others" hidden><h2>Other devices<small>Not in the inventory</small></h2>
<ul></ul></section></div></div>
<ul class="key"><li class="good">Allowed</li><li class="warn">Needs attention</li>
<li class="cut">Cut by the SOC</li><li>No request yet</li>
<li class="note">A line appears only when app-01 receives a real request.</li></ul>
<section class="controls" aria-label="Controls approved in the SOC">
<div><h2>Disabled accounts</h2><p id="disabled_users">None</p></div>
<div><h2>Isolated computers</h2><p id="isolated_hosts">None</p></div>
<div><h2>Blocked addresses</h2><p id="blocked_ips">None</p></div></section>
<section class="log"><div class="title"><h2 id="requests">Access log of app-01</h2>
<fieldset><legend>Show</legend>{filters}</fieldset></div>
<div class="table"><table aria-labelledby="requests">
<thead><tr><th>Time (UTC)</th><th>From</th><th>Account</th><th>Answer</th></tr></thead>
<tbody id="rows"></tbody></table></div></section></main>""",
        kind="monitor",
        script=SCRIPT,
    )
