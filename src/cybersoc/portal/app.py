"""The Aster Vale employee portal: the web server app-01.

The SOC publishes its approved controls in one file, and this server applies them to real requests.
A blocked address gets no page, a disabled account cannot sign in, and an isolated server answers
nobody. The portal only reads that file. It knows nothing about the cases or the model.
"""

import json
import logging
from collections.abc import Mapping
from hmac import compare_digest
from ipaddress import IPv6Address, ip_address
from pathlib import Path
from secrets import token_urlsafe
from urllib.parse import parse_qsl, urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from cybersoc.portal import pages
from cybersoc.portal.company import Employee

logger = logging.getLogger(__name__)

HOSTNAME = "app-01.astervale.example"
COOKIE = "aster_vale"
MAX_FORM = 4096


class Controls:
    """What the SOC approved. It is read again for each request, so a change works at once."""

    def __init__(self, path: Path) -> None:
        self.path, self.connected = path, False
        self.lists: dict[str, list[str]] = {}

    def read(self) -> dict[str, list[str]]:
        try:
            lists = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):  # keep the last known controls: never unblock by accident
            if self.connected:
                logger.exception("the controls of the SOC cannot be read")
            self.connected = False
            return self.lists
        self.lists, self.connected = lists, True
        return lists


def create_portal(employees: Mapping[str, Employee], password: str, controls: Path) -> FastAPI:
    """`password` opens every account: the portal shows access control, not password storage."""
    app = FastAPI(title="Aster Vale", docs_url=None, redoc_url=None, openapi_url=None)
    soc = Controls(controls)
    sessions: dict[str, str] = {}

    def disabled(username: str) -> bool:
        return username in soc.read().get("disabled_users", [])

    @app.middleware("http")
    async def apply_controls(request: Request, call_next) -> Response:
        address, lists = source(request), soc.read()
        if address in lists.get("blocked_ips", []):
            answer = pages.address_blocked(address)
        elif HOSTNAME in lists.get("isolated_hosts", []):
            answer = pages.server_isolated()
        else:
            answer = await call_next(request)
        answer.headers.update(pages.HEADERS)
        return answer

    @app.get("/")
    def home(request: Request) -> HTMLResponse:
        person = employees.get(sessions.get(request.cookies.get(COOKIE, ""), ""))
        if person is None:
            return pages.sign_in()
        if disabled(person.username):  # it also ends an open session
            sessions.pop(request.cookies[COOKIE])
            return pages.account_disabled(person.username)
        return pages.home(person, employees)

    @app.post("/login")
    async def login(request: Request) -> Response:
        origin = request.headers.get("origin")
        if origin is not None and urlsplit(origin).netloc != request.headers.get("host"):
            raise HTTPException(403, "Request from another site")
        form = await read_form(request)
        username = form.get("username", "").strip().lower()
        right = compare_digest(form.get("password", "").encode(), password.encode())
        if username not in employees or not right:
            return pages.sign_in(401, "Wrong username or password.", username)
        if disabled(username):
            return pages.account_disabled(username)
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

    return app


def source(request: Request) -> str:
    """The address of the connection itself. A header such as X-Forwarded-For can be invented."""
    host = request.client.host if request.client else ""
    try:
        ip = ip_address(host)
    except ValueError:
        return host
    return str(ip.ipv4_mapped or ip) if isinstance(ip, IPv6Address) else str(ip)


async def read_form(request: Request) -> dict[str, str]:
    body = b""
    async for part in request.stream():
        body += part
        if len(body) > MAX_FORM:
            raise HTTPException(413, "Too long")
    return dict(parse_qsl(body.decode("utf-8", "replace")))
