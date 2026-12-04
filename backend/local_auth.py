"""Optional single-analyst access for the loopback dashboard."""

import hashlib
import os
import re
import secrets
import threading
import time
from getpass import getpass
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from starlette.datastructures import MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from backend.request_limits import JSONRequestRoute

ORIGIN = "http://127.0.0.1:5173"
COOKIE = "sentinelai_local_session"
SESSION_SECONDS = 30 * 60
ATTEMPT_WINDOW = 60
MAX_ATTEMPTS = 5
MAX_PASSWORD = 256
PUBLIC_ROUTES = {
    ("GET", "/health"),
    ("GET", "/auth/session"),
    ("POST", "/auth/login"),
    ("POST", "/auth/logout"),
}
router = APIRouter(prefix="/auth", route_class=JSONRequestRoute)


def password_digest(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=32768, r=8, p=3, maxmem=64 * 1024**2, dklen=32)


class LocalAuth:
    """Store one revocable session and a bounded attempt counter in memory."""

    def __init__(self, verifier: str, origin: str = ORIGIN):
        match = re.fullmatch(r"scrypt-v1:([0-9a-f]{32}):([0-9a-f]{64})", verifier)
        if match is None:
            raise ValueError("A valid local analyst password verifier is required.")
        self.salt = bytes.fromhex(match[1])
        self.digest = bytes.fromhex(match[2])
        if origin != ORIGIN:
            parsed = urlsplit(origin)
            if (
                parsed.scheme != "https"
                or not parsed.hostname
                or parsed.username is not None
                or origin != f"https://{parsed.netloc}"
            ):
                raise ValueError("The hosted analyst origin must be an HTTPS origin.")
        self.origin = origin
        self.secure_cookie = origin != ORIGIN
        self.login_lock = threading.Lock()
        self.session_lock = threading.Lock()
        self.session: tuple[str, float] | None = None
        self.attempts = 0
        self.window_end = 0.0

    def login(self, password: str) -> str:
        with self.login_lock:
            now = time.monotonic()
            if now >= self.window_end:
                self.attempts = 0
                self.window_end = now + ATTEMPT_WINDOW
            if self.attempts >= MAX_ATTEMPTS:
                raise HTTPException(status_code=429, detail="Try signing in again later.")
            self.attempts += 1
            if not secrets.compare_digest(password_digest(password, self.salt), self.digest):
                raise HTTPException(status_code=401, detail="Sign-in failed.")
            self.attempts = 0
            token = secrets.token_urlsafe(32)
            with self.session_lock:
                self.session = token, time.monotonic() + SESSION_SECONDS
            return token

    def _matches_session(self, token: str) -> bool:
        return (
            self.session is not None
            and time.monotonic() < self.session[1]
            and len(token) == 43
            and token.isascii()
            and secrets.compare_digest(token, self.session[0])
        )

    def authenticated(self, token: str) -> bool:
        with self.session_lock:
            return self._matches_session(token)

    def logout(self, token: str) -> None:
        with self.session_lock:
            if self._matches_session(token):
                self.session = None


def configured_auth() -> LocalAuth | None:
    mode = os.environ.get("SENTINELAI_LOCAL_AUTH", "disabled")
    verifier = os.environ.get("SENTINELAI_LOCAL_PASSWORD_HASH", "")
    origin = os.environ.get("SENTINELAI_ANALYST_ORIGIN")
    if mode == "required":
        return LocalAuth(verifier, ORIGIN if origin is None else origin)
    if mode != "disabled" or verifier or origin is not None:
        raise ValueError("Invalid local analyst authentication configuration.")
    return None


class LocalAuthMiddleware:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            request = Request(scope)
            auth = request.app.state.local_auth
            if auth is not None:
                method = request.method
                headers = {"Cache-Control": "no-store"}
                if request.client is None or request.client.host not in {"127.0.0.1", "::1"}:
                    response = JSONResponse(
                        {"detail": "Local connection required."}, status_code=403, headers=headers
                    )
                    await response(scope, receive, send)
                    return
                if method not in {"GET", "HEAD", "OPTIONS"} and request.headers.getlist("origin") != [auth.origin]:
                    response = JSONResponse(
                        {"detail": "Origin is not allowed."}, status_code=403, headers=headers
                    )
                    await response(scope, receive, send)
                    return
                if (method, request.url.path) not in PUBLIC_ROUTES and not auth.authenticated(
                    request.cookies.get(COOKIE, "")
                ):
                    response = JSONResponse({"detail": "Sign-in required."}, status_code=401, headers=headers)
                    await response(scope, receive, send)
                    return
                if (method, request.url.path) != ("GET", "/health"):

                    async def send_private(message):
                        if message["type"] == "http.response.start":
                            MutableHeaders(scope=message)["Cache-Control"] = "no-store"
                        await send(message)

                    await self.app(scope, receive, send_private)
                    return
        await self.app(scope, receive, send)


class LoginBody(BaseModel):
    password: str = Field(min_length=1, max_length=MAX_PASSWORD)


@router.get("/session")
def session(request: Request):
    auth = request.app.state.local_auth
    return JSONResponse(
        {
            "required": auth is not None,
            "authenticated": auth is not None and auth.authenticated(request.cookies.get(COOKIE, "")),
        },
        headers={"Cache-Control": "no-store"},
    )


@router.post("/login")
def login(body: LoginBody, request: Request):
    auth = request.app.state.local_auth
    if auth is None:
        raise HTTPException(status_code=404, detail="Local sign-in is disabled.")
    response = JSONResponse({"required": True, "authenticated": True})
    response.set_cookie(
        COOKIE, auth.login(body.password), max_age=SESSION_SECONDS, httponly=True,
        samesite="strict", secure=auth.secure_cookie,
    )
    return response


@router.post("/logout")
def logout(request: Request):
    auth = request.app.state.local_auth
    if auth is None:
        raise HTTPException(status_code=404, detail="Local sign-in is disabled.")
    auth.logout(request.cookies.get(COOKIE, ""))
    response = JSONResponse({"required": True, "authenticated": False})
    response.delete_cookie(COOKIE, httponly=True, samesite="strict", secure=auth.secure_cookie)
    return response


if __name__ == "__main__":
    password = getpass("Local analyst password: ")
    if not 12 <= len(password) <= MAX_PASSWORD or password != getpass("Confirm password: "):
        raise SystemExit("Use a matching password of 12 to 256 characters.")
    salt = secrets.token_bytes(16)
    print(f"scrypt-v1:{salt.hex()}:{password_digest(password, salt).hex()}")
