"""The alerts, the cases, the decisions and the sandbox, and the page that shows them.

Every answer with data needs a login. The page itself holds no data, so it can show the sign-in.
For development, one shared local analyst can replace the login.
"""

import logging
from collections.abc import Collection, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, PlainTextResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles

from cybersoc.agents.sandbox import Sandbox
from cybersoc.agents.state import Approval, ExecutionResult
from cybersoc.api.activity import ActivityKind
from cybersoc.api.auth import Sessions, check_password
from cybersoc.api.models import (
    ActivityPage,
    AlertSummary,
    CaseDetail,
    CaseSummary,
    CaseTrace,
    DecisionRequest,
    GraphAnswer,
    Monitoring,
    Session,
    SignInRequest,
    StartRequest,
)
from cybersoc.api.neighbours import GraphBusy, GraphOff, Lookup
from cybersoc.api.workflow import Conflict, Workflow

logger = logging.getLogger(__name__)

NOT_BUILT = """The dashboard is not built yet. The API works without it.

To build it, run these commands from the repository root, then start the server again:

    npm --prefix frontend ci
    npm --prefix frontend run build
"""
# Only our own files may run or load, and no other site may show this page in a frame.
PAGE_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; "
    "connect-src 'self'; font-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-cache",
}


@contextmanager
def _unavailable() -> Iterator[None]:
    """Turn any failure into a 503. The details go to the server log only."""
    try:
        yield
    except Conflict as conflict:
        raise HTTPException(409, str(conflict)) from None
    except Exception:
        logger.exception("the workflow or the sandbox failed")
        raise HTTPException(503, "Not available. Reload the case before trying again.") from None


def bearer(request: Request) -> str:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


def create_app(
    workflow: Workflow,
    sandbox: Sandbox,
    users: Mapping[str, str],
    origins: Collection[str],
    dashboard: Path,
    graph: Lookup,
    *,
    local_no_login: bool = False,
) -> FastAPI:
    """`origins` are the addresses of this site. A request to start or decide a
    case is refused if any other site sent it.

    `dashboard` is the folder of the built page. It may be missing.
    """

    sessions = Sessions()

    def login(
        request: Request,
        basic: Annotated[HTTPBasicCredentials | None, Depends(HTTPBasic(auto_error=False))],
    ) -> str:
        """The page sends the token of its session. Scripts can send HTTP Basic credentials.

        The token is not a cookie: browsers share cookies between the ports of one computer, so
        the employee portal would receive the session of the analyst.
        """
        if username := sessions.user(bearer(request)):
            return username
        if basic and check_password(users, basic.username, basic.password):
            return basic.username
        # "Basic" here would make the browser open its own password window.
        raise HTTPException(401, "Sign in first", headers={"WWW-Authenticate": "Bearer"})

    local_hosts = {urlsplit(origin).netloc for origin in origins}

    def local_analyst(request: Request) -> str:
        # Only the local Compose listener may use the shared identity.
        if request.headers.get("host", "").lower() not in local_hosts:
            raise HTTPException(403, "Open the sandbox on localhost")
        return "local-analyst"

    User = Annotated[str, Depends(local_analyst if local_no_login else login)]

    def own_json(request: Request) -> None:
        """Only this site may write, so that no other site can try to approve an action."""
        if request.headers.get("origin", next(iter(origins))) not in origins:
            raise HTTPException(403, "Request from another site")
        media_type = request.headers.get("content-type", "").partition(";")[0]
        if media_type.strip().lower() != "application/json":
            raise HTTPException(415, "Use application/json")

    def write(user: User, request: Request) -> None:
        own_json(request)

    def find(case_id: str) -> CaseDetail:
        with _unavailable():
            case = workflow.get_case(case_id)
        if case is None:
            raise HTTPException(404, "Unknown case")
        return case

    # The documentation pages would answer without a login.
    app = FastAPI(title="CyberSOC-AI", docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health", status_code=204)
    def health() -> Response:
        return Response(status_code=204)

    @app.post("/session", dependencies=[Depends(own_json)])
    def sign_in(body: SignInRequest) -> Session:
        if not check_password(users, body.username, body.password):
            raise HTTPException(401, "Wrong username or password")
        return Session(username=body.username, token=sessions.open(body.username))

    @app.get("/session")
    def show_session(user: User) -> Session:
        return Session(username=user)

    @app.delete("/session", status_code=204)
    def sign_out(request: Request) -> Response:
        sessions.close(bearer(request))
        return Response(status_code=204)

    @app.get("/alerts")
    def list_alerts(user: User) -> list[AlertSummary]:
        with _unavailable():
            return workflow.list_alerts()

    @app.post("/cases", status_code=202, dependencies=[Depends(write)])
    def start(body: StartRequest, user: User) -> CaseSummary:
        """The case runs in the background: read it again to see its status."""
        with _unavailable():
            case = workflow.start(body.alert_id)
        if case is None:
            raise HTTPException(404, "Unknown alert")
        return case

    @app.get("/cases")
    def list_cases(user: User) -> list[CaseSummary]:
        with _unavailable():
            return workflow.list_cases()

    @app.get("/cases/{case_id}")
    def get_case(case_id: str, user: User) -> CaseDetail:
        return find(case_id)

    @app.get("/cases/{case_id}/trace")
    def show_trace(case_id: str, user: User) -> CaseTrace:
        find(case_id)
        with _unavailable():
            return workflow.trace(case_id)

    @app.post("/cases/{case_id}/decision", dependencies=[Depends(write)])
    def decide(case_id: str, body: DecisionRequest, user: User) -> ExecutionResult:
        find(case_id)
        with _unavailable():
            return workflow.resume(Approval(case_id=case_id, decided_by=user, **body.model_dump()))

    @app.get("/sandbox")
    def sandbox_state(user: User) -> dict[str, list[str]]:
        with _unavailable():
            return sandbox.state()

    @app.get("/monitoring")
    def show_monitoring(user: User) -> Monitoring:
        with _unavailable():
            return workflow.monitoring()

    @app.get("/activity")
    def show_activity(
        user: User,
        kind: ActivityKind | None = None,
        case: Annotated[str | None, Query(max_length=120)] = None,
        before: Annotated[str | None, Query(max_length=100)] = None,
        limit: Annotated[int, Query(ge=1, le=100)] = 50,
    ) -> ActivityPage:
        with _unavailable():
            return workflow.activity(kind, case, before, limit)

    @app.get("/graph")
    def search_graph(
        user: User, name: Annotated[str, Query(min_length=1, max_length=100)]
    ) -> GraphAnswer:
        """Not `async`: a slow search must take a thread, never the whole server."""
        try:
            return graph.search(name)
        except GraphBusy:
            raise HTTPException(429, "Too many searches at once") from None
        except GraphOff:
            logger.exception("Neo4j does not answer")
            raise HTTPException(503, "The knowledge graph is not available") from None
        except Exception:
            logger.exception("the graph search failed")
            raise HTTPException(500, "The search failed") from None

    built = (dashboard / "index.html").is_file()

    @app.get("/")
    def page() -> Response:
        if not built:
            return PlainTextResponse(NOT_BUILT, 503)
        return FileResponse(dashboard / "index.html", headers=PAGE_HEADERS)

    if built:
        app.mount("/assets", StaticFiles(directory=dashboard / "assets"))
    return app
