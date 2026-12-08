"""Local, fixture-only workflow for exact flagged-alert file checks."""

from asyncio import Lock
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from types import MappingProxyType

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from tools.file_triage.dashboard import MAX_BYTES, SECURITY_HEADERS
from tools.file_triage.fixtures import APPROVED_FIXTURES
from tools.file_triage.report import build_report
from tools.file_triage.scanner import CheckResult, inspect_fixture

HOST = "127.0.0.1"
PORT = 5196
AUTHORITY = f"{HOST}:{PORT}"
ORIGIN = f"http://{AUTHORITY}"
WEB = Path(__file__).with_name("web")
TOOL_NAMES = {"capa", "Ghidra"}


@dataclass(frozen=True)
class DemoAlert:
    flagged: bool
    fixture: str | None


def _catalog_digest(fixture: str) -> str:
    (digest,) = (digest for digest, name in APPROVED_FIXTURES.items() if name == fixture)
    return digest


DEMO_DIGESTS = MappingProxyType({name: _catalog_digest(name) for name in ("clock.pe.bin", "process.pe.bin")})


ALERTS = MappingProxyType(
    {
        "fixture-clock-alert": DemoAlert(True, "clock.pe.bin"),
        "fixture-process-alert": DemoAlert(True, "process.pe.bin"),
        "fixture-no-file-alert": DemoAlert(True, None),
        "fixture-unflagged-alert": DemoAlert(False, "clock.pe.bin"),
    }
)


def _authorize(request: Request, alert_id: str) -> tuple[str, str]:
    if request.headers.get("origin") != ORIGIN or request.headers.get("host") != AUTHORITY:
        raise HTTPException(403, "Use this local fixture page to request file checks.")
    if request.headers.get("content-type") != "application/octet-stream":
        raise HTTPException(415, "Choose a supplied local fixture file.")
    alert = ALERTS.get(alert_id)
    if alert is None:
        raise HTTPException(404, "Demo alert not found.")
    if not alert.flagged or alert.fixture is None:
        raise HTTPException(403, "This alert has no authorized fixture for file checks.")
    return alert.fixture, DEMO_DIGESTS[alert.fixture]


async def _read_exact_fixture(request: Request, expected_digest: str) -> bytes:
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > MAX_BYTES:
            raise HTTPException(413, "File exceeds the fixture limit.")
        data.extend(chunk)
    if sha256(data).hexdigest() != expected_digest:
        raise HTTPException(422, "These bytes do not match the fixture authorized for this alert.")
    return bytes(data)


def _complete(checks: list[CheckResult]) -> bool:
    return (
        len(checks) == len(TOOL_NAMES)
        and {check.tool for check in checks} == TOOL_NAMES
        and all(check.status == "complete" for check in checks)
    )


def create_app(scanner: Callable[[bytes], list[CheckResult]] = inspect_fixture) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[HOST])
    lock = Lock()
    reports: dict[str, dict] = {}

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(WEB / "index.html", headers=SECURITY_HEADERS)

    @app.get("/flagged.js")
    async def javascript() -> FileResponse:
        return FileResponse(WEB / "flagged.js", headers=SECURITY_HEADERS)

    @app.get("/triage.css")
    async def stylesheet() -> FileResponse:
        styles = WEB.parent.parent / "file_triage" / "web" / "triage.css"
        return FileResponse(styles, headers=SECURITY_HEADERS)

    @app.post("/checks/{alert_id}", status_code=201)
    async def check(alert_id: str, request: Request, response: Response) -> dict:
        expected, expected_digest = _authorize(request, alert_id)
        if lock.locked():
            raise HTTPException(409, "A file check is already in progress.")
        async with lock:
            data = await _read_exact_fixture(request, expected_digest)
            response.headers["Cache-Control"] = "no-store"
            if (cached := reports.get(alert_id)) is not None:
                response.status_code = 200
                return {"replayed": True, "complete": True, "report": cached}
            try:
                checks = await run_in_threadpool(scanner, data)
                report = build_report(expected, checks)
            except Exception:
                raise HTTPException(
                    503, "The local checks could not finish. Run them again to retry."
                ) from None
            complete = _complete(checks)
            if complete:
                reports[alert_id] = report
            return {"replayed": False, "complete": complete, "report": report}

    return app


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(create_app(), host=HOST, port=PORT, access_log=False)
