"""Opt-in localhost dashboard; never mounted on SentinelAI's main app."""

from asyncio import Lock
from collections.abc import Callable
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from tools.file_triage.fixtures import UNKNOWN_FIXTURE, approved_fixture
from tools.file_triage.rea import FixtureReporter
from tools.file_triage.report import build_report
from tools.file_triage.scanner import CheckResult, inspect_fixture

ORIGIN = "http://127.0.0.1:5188"
MAX_BYTES = 256 * 1024
WEB = Path(__file__).with_name("web")
SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
}


def create_app(
    scanner: Callable[[bytes], list[CheckResult]] = inspect_fixture,
    *,
    reporter: FixtureReporter | None = None,
) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1"])
    lock = Lock()

    @app.get("/")
    async def page() -> FileResponse:
        return FileResponse(WEB / "index.html", headers=SECURITY_HEADERS)

    @app.get("/triage.js")
    async def javascript() -> FileResponse:
        return FileResponse(WEB / "triage.js", headers=SECURITY_HEADERS)

    @app.get("/triage.css")
    async def stylesheet() -> FileResponse:
        return FileResponse(WEB / "triage.css", headers=SECURITY_HEADERS)

    @app.post("/scan")
    async def scan(request: Request) -> dict:
        if request.headers.get("origin") != ORIGIN or request.headers.get("host") != "127.0.0.1:5188":
            raise HTTPException(403, "Use this dashboard from its localhost page.")
        if request.headers.get("content-type") != "application/octet-stream":
            raise HTTPException(415, "Select a known fixture file.")
        if lock.locked():
            raise HTTPException(409, "File checks are already running.")
        async with lock:
            data = bytearray()
            async for chunk in request.stream():
                if len(data) + len(chunk) > MAX_BYTES:
                    raise HTTPException(413, "File exceeds the 256 KiB fixture limit.")
                data.extend(chunk)
            fixture = approved_fixture(data)
            if fixture is None:
                raise HTTPException(422, UNKNOWN_FIXTURE)
            checks = await run_in_threadpool(scanner, bytes(data))
            return await run_in_threadpool(build_report, fixture, checks, reporter)

    return app


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(create_app(), host="127.0.0.1", port=5188, access_log=False)
