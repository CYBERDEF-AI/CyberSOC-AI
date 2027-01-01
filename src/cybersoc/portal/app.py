"""The Aster Vale employee portal: the web server app-01.

The SOC publishes its approved controls in one file, and this server applies them to real requests.
A blocked address and an isolated computer get no page, a disabled account cannot sign in, and an
isolated server answers nobody. The portal only reads that file. It knows nothing about the cases or
the model.

IT and Security also see the company network: each computer, and what this server answers it.
"""

import json
import logging
from collections import Counter, defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from hmac import compare_digest
from ipaddress import IPv6Address, ip_address
from itertools import count
from pathlib import Path
from secrets import token_urlsafe
from urllib.parse import parse_qsl, urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from cybersoc.portal import pages
from cybersoc.portal.company import Company

logger = logging.getLogger(__name__)

HOSTNAME = "app-01.astervale.example"
COOKIE = "aster_vale"
# The network view has its own sign-in. It stays open while somebody else uses the portal in the
# same browser, and while the portal itself is isolated.
SECURITY_COOKIE = "aster_vale_security"
MAX_FORM = 4096
SHOWN = 60  # the newest requests in the log, for each kind of answer
SOURCES = 200  # the addresses that are remembered
MINUTE = timedelta(minutes=1)
REFUSED = frozenset({"blocked", "computer_isolated", "disabled", "isolated", "not_allowed"})
KINDS = ("blocked_ips", "disabled_users", "isolated_hosts")


class Controls:
    """What the SOC approved. It is read again for each request, so a change works at once."""

    def __init__(self, path: Path, clock: Callable[[], datetime]) -> None:
        self.path, self.clock, self.connected = path, clock, False
        self.lists: dict[str, list[str]] = {}
        self.changes: deque[dict[str, str]] = deque(maxlen=20)  # seen since the start
        self._started = False

    def read(self) -> dict[str, list[str]]:
        try:
            lists = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):  # keep the last known controls: never unblock by accident
            if self.connected:
                logger.exception("the controls of the SOC cannot be read")
            self.connected = False
            return self.lists
        if self._started and lists != self.lists:
            at = self.clock().isoformat(timespec="seconds")
            for kind in KINDS:
                for target in set(lists.get(kind, [])) - set(self.lists.get(kind, [])):
                    self.changes.appendleft({"at": at, "kind": kind, "target": target})
            kept = [c for c in self.changes if c["target"] in lists.get(c["kind"], [])]
            self.changes = deque(kept, maxlen=self.changes.maxlen)  # without the lifted controls
        self.lists, self.connected, self._started = lists, True, True
        return lists


@dataclass
class Source:
    """One address, and the last answer that it got."""

    address: str
    at: datetime
    result: str = ""
    account: str = ""
    requests: int = 0
    refused: int = 0
    failures: deque[datetime] = field(default_factory=lambda: deque(maxlen=100))


class Traffic:
    """The requests that this server received. Nothing else can put a line on the network view."""

    def __init__(self, clock: Callable[[], datetime]) -> None:
        self.clock = clock
        self.sources: dict[str, Source] = {}
        self.totals: Counter[str] = Counter()
        self.sign_ins: dict[str, deque[dict[str, str]]] = defaultdict(lambda: deque(maxlen=5))
        self._log: dict[str, deque[dict]] = defaultdict(lambda: deque(maxlen=SHOWN))
        self._number = count(1)

    def answer(self, address: str, result: str, account: str = "") -> None:
        """`open` is a page for a signed-in employee and `visit` the sign-in page: not logged."""
        now, account = self.clock(), account[:64]
        seen = self.sources.pop(address, None) or Source(address, now)
        self.sources[address] = seen  # the newest is last
        if len(self.sources) > SOURCES:
            del self.sources[next(iter(self.sources))]
        seen.at, seen.result, seen.account = now, result, account
        seen.requests += 1
        seen.refused += result in REFUSED
        if result == "wrong_password":
            seen.failures.append(now)
        if result in ("open", "visit"):
            return
        entry = {"at": now.isoformat(timespec="seconds"), "source": address}
        if result == "signed_in":
            self.sign_ins[account].appendleft(entry)
        self._log[result].append(
            entry | {"number": next(self._number), "account": account, "result": result}
        )
        self.totals[result] += 1

    def events(self) -> list[dict]:
        rows = [row for rows in self._log.values() for row in rows]
        return sorted(rows, key=lambda row: -row["number"])

    def view(self) -> list[dict]:
        now = self.clock()
        return [
            {
                "address": s.address,
                "outside": not is_private(s.address),
                "result": s.result,
                "account": s.account,
                "requests": s.requests,
                "refused": s.refused,
                "failures": sum(now - at < MINUTE for at in s.failures),
                "ago": int((now - s.at).total_seconds()),
            }
            for s in self.sources.values()
        ]


def create_portal(
    company: Company,
    password: str,
    controls: Path,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> FastAPI:
    """`password` opens every account: the portal shows access control, not password storage."""
    app = FastAPI(title="Aster Vale", docs_url=None, redoc_url=None, openapi_url=None)
    soc, traffic = Controls(controls, clock), Traffic(clock)
    sessions: dict[str, str] = {}
    security_sessions: dict[str, str] = {}

    def disabled(username: str) -> bool:
        return username in soc.read().get("disabled_users", [])

    def refusal(address: str, network_view: bool) -> str:
        """Why the SOC keeps this address out, or nothing."""
        lists = soc.read()
        computer = company.by_address.get(address)
        if address in lists.get("blocked_ips", []):
            return "blocked"
        if computer and computer.hostname in lists.get("isolated_hosts", []):
            return "computer_isolated"
        # Like the management channel of a real server, the network view stays open when the
        # server is isolated.
        if HOSTNAME in lists.get("isolated_hosts", []) and not network_view:
            return "isolated"
        return ""

    @app.middleware("http")
    async def apply_controls(request: Request, call_next) -> Response:
        address = source(request)
        network_view = request.url.path.startswith("/monitor")
        if network_view and not is_private(address):
            answer = pages.refused(404, "Not found")
        elif reason := refusal(address, network_view):
            traffic.answer(address, reason)
            answer = pages.stopped(reason, address, company.by_address.get(address))
        else:
            answer = await call_next(request)
        answer.headers.update(pages.HEADERS)
        return answer

    async def check(request: Request) -> tuple[str, str]:
        """The account of a sign-in form, and why it is refused, or nothing."""
        origin = request.headers.get("origin")
        if origin is not None and urlsplit(origin).netloc != request.headers.get("host"):
            raise HTTPException(403, "Request from another site")
        form = await read_form(request)
        username = form.get("username", "").strip().lower()
        right = compare_digest(form.get("password", "").encode(), password.encode())
        if username not in company.employees or not right:
            return username, "wrong_password"
        return username, "disabled" if disabled(username) else ""

    def security(request: Request) -> str:
        """The signed-in member of IT and Security, or nothing."""
        username = security_sessions.get(request.cookies.get(SECURITY_COOKIE, ""), "")
        return username if company.is_security(username) and not disabled(username) else ""

    @app.get("/")
    def home(request: Request) -> HTMLResponse:
        address = source(request)
        person = company.employees.get(sessions.get(request.cookies.get(COOKIE, ""), ""))
        if person is None:
            traffic.answer(address, "visit")
            return pages.sign_in()
        if disabled(person.username):  # it also ends an open session
            sessions.pop(request.cookies[COOKIE])
            traffic.answer(address, "disabled", person.username)
            return pages.account_disabled(person.username)
        traffic.answer(address, "open", person.username)
        sign_ins = [
            pages.SignIn(at=row["at"], address=row["source"], place=place(row["source"]))
            for row in traffic.sign_ins[person.username]
        ]
        return pages.home(person, company, sign_ins)

    def place(address: str) -> str:
        if computer := company.by_address.get(address):
            return computer.short
        return "Inside the company" if is_private(address) else "Outside the company"

    @app.post("/login")
    async def login(request: Request) -> Response:
        username, problem = await check(request)
        traffic.answer(source(request), problem or "signed_in", username)
        if problem == "disabled":
            return pages.account_disabled(username)
        if problem:
            return pages.sign_in(401, "Wrong username or password.", username)
        sessions[token := token_urlsafe(32)] = username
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
    def network(request: Request) -> HTMLResponse:
        if username := security(request):
            return pages.network(company, company.employees[username], HOSTNAME)
        return pages.sign_in(security=True)

    @app.post("/monitor")
    async def security_login(request: Request) -> Response:
        username, problem = await check(request)
        if not problem and not company.is_security(username):
            problem = "not_allowed"
        traffic.answer(source(request), problem or "signed_in", username)
        if problem == "disabled":
            return pages.account_disabled(username)
        if problem == "not_allowed":
            text = "Only IT and Security can open the company network."
            return pages.sign_in(403, text, username, security=True)
        if problem:
            return pages.sign_in(401, "Wrong username or password.", username, security=True)
        security_sessions[token := token_urlsafe(32)] = username
        answer = RedirectResponse("/monitor", 303)
        answer.set_cookie(SECURITY_COOKIE, token, path="/monitor", httponly=True, samesite="strict")
        return answer

    @app.post("/monitor/logout")
    def security_logout(request: Request) -> Response:
        security_sessions.pop(request.cookies.get(SECURITY_COOKIE, ""), None)
        answer = RedirectResponse("/monitor", 303)
        answer.delete_cookie(SECURITY_COOKIE, path="/monitor")
        return answer

    @app.get("/monitor/events")
    def events(request: Request) -> JSONResponse:
        if not security(request):
            raise HTTPException(401, "Sign in again")
        lists = soc.read()
        return JSONResponse(
            {
                "connected": soc.connected,
                "viewer": source(request),
                "isolated": HOSTNAME in lists.get("isolated_hosts", []),
                **{kind: lists.get(kind, []) for kind in KINDS},
                "changes": list(soc.changes),
                "sources": traffic.view(),
                "totals": traffic.totals,
                "events": traffic.events(),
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


def is_private(address: str) -> bool:
    try:
        return ip_address(address).is_private
    except ValueError:
        return False


async def read_form(request: Request) -> dict[str, str]:
    body = b""
    async for part in request.stream():
        body += part
        if len(body) > MAX_FORM:
            raise HTTPException(413, "Too long")
    return dict(parse_qsl(body.decode("utf-8", "replace")))
