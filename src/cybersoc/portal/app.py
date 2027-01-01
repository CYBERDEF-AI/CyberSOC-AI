"""The Aster Vale employee portal: the web server app-01.

The SOC publishes its approved controls in one file, and this server applies them to real requests.
A blocked address gets no page, a disabled account cannot sign in, and an isolated server answers
nobody. The portal only reads that file. It knows nothing about the cases or the model.
"""

import json
import logging
from base64 import b64encode
from collections import Counter, deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from hmac import compare_digest
from html import escape
from ipaddress import IPv6Address, ip_address
from pathlib import Path
from secrets import token_urlsafe
from urllib.parse import parse_qsl, urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from cybersoc.data.schemas.environment import Host, User
from cybersoc.data.validators.internal_release import load_internal

logger = logging.getLogger(__name__)

HOSTNAME = "app-01.astervale.example"
COOKIE = "aster_vale"
MAX_FORM = 4096
SHOWN = 200  # the newest requests in the access log

HERE = Path(__file__).parent
STYLE = (HERE / "portal.css").read_text(encoding="utf-8")
SCRIPT = (HERE / "monitor.js").read_text(encoding="utf-8")


def _hash(text: str) -> str:
    return f"'sha256-{b64encode(sha256(text.encode()).digest()).decode()}'"


# Each page is one answer: its style and script are inside, and nothing else may run.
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


@dataclass(frozen=True)
class Employee:
    username: str
    name: str
    department: str
    workstation: str


def load_employees(root: Path) -> dict[str, Employee]:
    """The active employees of the validated company inventory. It takes a few seconds."""
    _, records = load_internal(root)
    values = [getattr(record.attributes, "value", None) for record in records]
    current = [v for v in values if isinstance(v, (Host, User)) and not v.valid_to]
    computers = {
        host.primary_user_id: host.hostname
        for host in current
        if isinstance(host, Host) and host.host_type == "workstation"
    }
    people = [
        Employee(u.username, u.display_name, u.department or "", computers.get(u.entity_id, ""))
        for u in current
        if isinstance(u, User) and u.account_type == "employee" and u.account_status == "active"
    ]
    return {person.username: person for person in sorted(people, key=lambda p: p.name)}


class Controls:
    """What the SOC approved. It is read again for each request, so a change works at once."""

    def __init__(self, path: Path) -> None:
        self.path, self.connected = path, False
        self.lists: dict[str, list[str]] = {}

    def read(self) -> dict[str, list[str]]:
        try:
            self.lists = json.loads(self.path.read_text(encoding="utf-8"))
            self.connected = True
        except (OSError, ValueError):  # keep the last known controls: never unblock by accident
            if self.connected:
                logger.exception("the controls of the SOC cannot be read")
            self.connected = False
        return self.lists

    def has(self, kind: str, target: str) -> bool:
        return target in self.read().get(kind, [])


def create_portal(
    employees: Mapping[str, Employee],
    password: str,
    controls: Path,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> FastAPI:
    """`password` opens every account: the portal shows access control, not password storage."""
    app = FastAPI(title="Aster Vale", docs_url=None, redoc_url=None, openapi_url=None)
    soc = Controls(controls)
    sessions: dict[str, str] = {}
    log: deque[dict[str, str]] = deque(maxlen=SHOWN)
    totals: Counter[str] = Counter()

    def record(request: Request, result: str, account: str = "") -> None:
        at = clock().isoformat(timespec="seconds")
        log.appendleft(
            {"at": at, "source": source(request), "account": account[:64], "result": result}
        )
        totals[result] += 1

    @app.middleware("http")
    async def apply_controls(request: Request, call_next) -> Response:
        # Like the management channel of a real server, the access log stays open when the server
        # is isolated. Only the company network can read it.
        if request.url.path.startswith("/monitor"):
            answer = await call_next(request) if in_company(request) else refused(404, "Not found")
        elif soc.has("isolated_hosts", HOSTNAME):
            record(request, "isolated")
            answer = refused(
                503,
                "This server is isolated",
                "The security team disconnected it from the network.",
            )
        elif soc.has("blocked_ips", source(request)):
            record(request, "blocked")
            answer = refused(
                403,
                "Access blocked",
                f"The security team blocked the address {source(request)}.",
            )
        else:
            answer = await call_next(request)
        answer.headers.update(HEADERS)
        return answer

    @app.get("/")
    def home(request: Request) -> HTMLResponse:
        person = employees.get(sessions.get(request.cookies.get(COOKIE, ""), ""))
        if person is None:
            return login_page()
        if soc.has("disabled_users", person.username):  # it also ends an open session
            return login_page(403, "This account is disabled. Contact IT and Security.")
        return home_page(person, employees)

    @app.post("/login")
    async def login(request: Request) -> Response:
        origin = request.headers.get("origin")
        if origin is not None and urlsplit(origin).netloc != request.headers.get("host"):
            raise HTTPException(403, "Request from another site")
        form = await read_form(request)
        username = form.get("username", "").strip().lower()
        right = compare_digest(form.get("password", "").encode(), password.encode())
        if username not in employees or not right:
            record(request, "wrong_password", username)
            return login_page(401, "Wrong username or password.", username)
        if soc.has("disabled_users", username):
            record(request, "disabled", username)
            return login_page(403, "This account is disabled. Contact IT and Security.", username)
        record(request, "signed_in", username)
        token = token_urlsafe(32)
        sessions[token] = username
        answer = RedirectResponse("/", 303)
        answer.set_cookie(COOKIE, token, httponly=True, samesite="strict")
        return answer

    @app.post("/logout")
    def logout(request: Request) -> Response:
        sessions.pop(request.cookies.get(COOKIE, ""), None)
        answer = RedirectResponse("/", 303)
        answer.delete_cookie(COOKIE)
        return answer

    @app.get("/monitor")
    def monitor() -> HTMLResponse:
        return monitor_page()

    @app.get("/monitor/events")
    def events() -> JSONResponse:
        lists = soc.read()
        return JSONResponse(
            {
                "connected": soc.connected,
                "blocked_ips": lists.get("blocked_ips", []),
                "disabled_users": lists.get("disabled_users", []),
                "isolated": HOSTNAME in lists.get("isolated_hosts", []),
                "totals": totals,
                "events": list(log),
            }
        )

    return app


def source(request: Request) -> str:
    """The address of the connection itself. A header such as X-Forwarded-For can be invented."""
    host = request.client.host if request.client else ""
    try:
        ip = ip_address(host)
    except ValueError:
        return host
    return str(ip.ipv4_mapped or ip) if isinstance(ip, IPv6Address) else str(ip)


def in_company(request: Request) -> bool:
    try:
        return ip_address(source(request)).is_private
    except ValueError:
        return False


async def read_form(request: Request) -> dict[str, str]:
    body = b""
    async for part in request.stream():
        body += part
        if len(body) > MAX_FORM:
            raise HTTPException(413, "Too long")
    return dict(parse_qsl(body.decode("utf-8", "replace")))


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


def refused(status: int, title: str, reason: str = "") -> HTMLResponse:
    body = f"<main>{FLOWER}<h1>{escape(title)}</h1><p>{escape(reason)}</p><p>{HOSTNAME}</p></main>"
    return page(title, body, status, "refused")


def login_page(status: int = 200, problem: str = "", username: str = "") -> HTMLResponse:
    alert = f'<p class="problem" role="alert">{escape(problem)}</p>' if problem else ""
    return page(
        "Sign in, Aster Vale",
        f"""<div class="cover">{FLOWER}<p>Aster Vale</p></div>
<main><h1>Employee portal</h1>{alert}
<form method="post" action="/login">
<label for="username">Username</label>
<input id="username" name="username" value="{escape(username)}" autocomplete="username"
 autocapitalize="none" spellcheck="false" required maxlength="64">
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required
 maxlength="128">
<button>Sign in</button></form></main>""",
        status,
        "login",
    )


def header(extra: str = "") -> str:
    return f'<header><a class="brand" href="/">{FLOWER}Aster Vale</a>{extra}</header>'


def home_page(person: Employee, employees: Mapping[str, Employee]) -> HTMLResponse:
    rows = "".join(
        f"<tr><td>{escape(p.name)}</td><td>{escape(p.department)}</td>"
        f"<td>{escape(p.username)}</td></tr>"
        for p in employees.values()
    )
    sign_out = '<form method="post" action="/logout"><button class="plain">Sign out</button></form>'
    return page(
        "Aster Vale",
        f"""{header(sign_out)}<main><h1>Welcome, {escape(person.name)}</h1>
<dl><div><dt>Department</dt><dd>{escape(person.department)}</dd></div>
<div><dt>Username</dt><dd>{escape(person.username)}</dd></div>
<div><dt>Workstation</dt><dd>{escape(person.workstation)}</dd></div></dl>
<h2 id="people">Company directory</h2><div class="table"><table aria-labelledby="people">
<thead><tr><th>Name</th><th>Department</th><th>Username</th></tr></thead>
<tbody>{rows}</tbody></table></div></main>""",
    )


def monitor_page() -> HTMLResponse:
    return page(
        "app-01 access log",
        f"""{header('<span id="feed" class="feed">Connecting</span>')}<main>
<h1>app-01 access log</h1>
<p>Every sign-in and every refused request, as this server sees them.</p>
<section class="strip" aria-labelledby="now"><h2 id="now">No request yet</h2>
<div id="marks" aria-hidden="true"></div>
<ul class="key"><li class="signed_in">Signed in</li><li class="wrong_password">Wrong password</li>
<li class="blocked">Refused</li></ul></section>
<section><h2>Controls from the SOC</h2><dl>
<div><dt>Blocked addresses</dt><dd id="blocked">None</dd></div>
<div><dt>Disabled accounts</dt><dd id="disabled">None</dd></div>
<div><dt>This server</dt><dd id="server">Online</dd></div></dl></section>
<section><h2 id="requests">Requests</h2><div class="table"><table aria-labelledby="requests">
<thead><tr><th>Time (UTC)</th><th>From</th><th>Account</th><th>Result</th></tr></thead>
<tbody id="rows"></tbody></table></div></section></main>""",
        kind="monitor",
        script=SCRIPT,
    )
