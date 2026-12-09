"""Exercise the local analyst access boundary through HTTP."""

import hashlib
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.main import create_app

ORIGIN = "http://127.0.0.1:5173"
PASSWORD = "local test password"
SALT = bytes(range(16))


def password_verifier():
    digest = hashlib.scrypt(PASSWORD.encode(), salt=SALT, n=32768, r=8, p=3, maxmem=64 * 1024**2, dklen=32)
    return f"scrypt-v1:{SALT.hex()}:{digest.hex()}"


def client(peer="127.0.0.1"):
    model = SimpleNamespace(model_version="test-model", decision_threshold=0.5)
    return TestClient(create_app(lambda: model), base_url="http://127.0.0.1:8001", client=(peer, 49152))


class LocalAuthTests(unittest.TestCase):
    def test_hosted_sign_in_requires_configured_https_origin_and_sets_secure_cookie(self):
        origin = "https://dashboard.example"
        config = {
            "SENTINELAI_LOCAL_AUTH": "required",
            "SENTINELAI_LOCAL_PASSWORD_HASH": password_verifier(),
            "SENTINELAI_ANALYST_ORIGIN": origin,
        }
        with patch.dict(os.environ, config), client() as http:
            body = {"password": PASSWORD}
            self.assertEqual(http.post("/auth/login", json=body, headers={"Origin": ORIGIN}).status_code, 403)
            login = http.post("/auth/login", json=body, headers={"Origin": origin})
            self.assertEqual(login.status_code, 200)
            self.assertIn("Secure", login.headers["set-cookie"])

        config["SENTINELAI_ANALYST_ORIGIN"] = "http://dashboard.example"
        with patch.dict(os.environ, config), self.assertRaisesRegex(ValueError, "HTTPS origin"):
            client()

    def test_hosted_origin_rejects_disabled_auth_at_startup(self):
        config = {
            "SENTINELAI_LOCAL_AUTH": "disabled",
            "SENTINELAI_LOCAL_PASSWORD_HASH": "",
            "SENTINELAI_ANALYST_ORIGIN": "https://dashboard.example",
        }
        with patch.dict(os.environ, config), self.assertRaisesRegex(ValueError, "authentication configuration"):
            client()

    def test_required_mode_rejects_missing_verifier_at_startup(self):
        with patch.dict(
            os.environ, {"SENTINELAI_LOCAL_AUTH": "required", "SENTINELAI_LOCAL_PASSWORD_HASH": ""}
        ):
            with self.assertRaisesRegex(ValueError, "password verifier"):
                with client():
                    self.fail("Application started without a verifier")

    def test_session_guards_data_and_logout_revokes_copied_cookie(self):
        config = {"SENTINELAI_LOCAL_AUTH": "required", "SENTINELAI_LOCAL_PASSWORD_HASH": password_verifier()}
        with patch.dict(os.environ, config), client() as http:
            self.assertEqual(http.get("/health").json(), {"status": "ok"})
            self.assertEqual(http.get("/model/info").status_code, 401)
            self.assertEqual(http.get("/incidents").status_code, 401)
            self.assertEqual(http.get("/overview").status_code, 401)
            self.assertEqual(http.get("/auth/session").json(), {"required": True, "authenticated": False})
            login = http.post("/auth/login", json={"password": PASSWORD}, headers={"Origin": ORIGIN})
            self.assertEqual(login.json(), {"required": True, "authenticated": True})
            self.assertIn("HttpOnly", login.headers["set-cookie"])
            self.assertIn("SameSite=strict", login.headers["set-cookie"])
            self.assertEqual(login.headers["cache-control"], "no-store")
            old_cookie = login.headers["set-cookie"].split(";", maxsplit=1)[0]
            self.assertEqual(http.get("/model/info").json()["model_version"], "test-model")
            logout = http.post("/auth/logout", headers={"Origin": ORIGIN})
            self.assertEqual(logout.json(), {"required": True, "authenticated": False})
            self.assertEqual(http.get("/model/info", headers={"Cookie": old_cookie}).status_code, 401)

    def test_rejects_wrong_origin_and_limits_failed_attempts(self):
        config = {"SENTINELAI_LOCAL_AUTH": "required", "SENTINELAI_LOCAL_PASSWORD_HASH": password_verifier()}
        with patch.dict(os.environ, config), client() as http:
            self.assertEqual(http.post("/auth/login", json={"password": PASSWORD}).status_code, 403)
            wrong_host = http.post(
                "/auth/login",
                json={"password": PASSWORD},
                headers={"Host": "other.example", "Origin": ORIGIN},
            )
            self.assertEqual(wrong_host.status_code, 400)
            for _ in range(5):
                response = http.post("/auth/login", json={"password": "wrong"}, headers={"Origin": ORIGIN})
                self.assertEqual(response.status_code, 401)
            self.assertEqual(
                http.post("/auth/login", json={"password": PASSWORD}, headers={"Origin": ORIGIN}).status_code,
                429,
            )

    def test_required_mode_rejects_non_loopback_peers(self):
        config = {"SENTINELAI_LOCAL_AUTH": "required", "SENTINELAI_LOCAL_PASSWORD_HASH": password_verifier()}
        with patch.dict(os.environ, config), client("192.0.2.10") as http:
            self.assertEqual(http.get("/auth/session").status_code, 403)

    def test_already_expired_session_is_rejected_even_if_the_cookie_is_replayed(self):
        config = {"SENTINELAI_LOCAL_AUTH": "required", "SENTINELAI_LOCAL_PASSWORD_HASH": password_verifier()}
        with patch.dict(os.environ, config), patch("backend.local_auth.SESSION_SECONDS", 0), client() as http:
            login = http.post("/auth/login", json={"password": PASSWORD}, headers={"Origin": ORIGIN})
            cookie = login.headers["set-cookie"].split(";", maxsplit=1)[0]
            self.assertEqual(http.get("/model/info", headers={"Cookie": cookie}).status_code, 401)
