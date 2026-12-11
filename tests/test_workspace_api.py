"""Verify the company API through test session identities and PostgreSQL."""

from uuid import UUID

from fastapi import HTTPException, Request
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.database import get_session
from backend.local_auth import ORIGIN
from backend.main import create_app
from backend.models import CompanyWorkspace, WorkspaceMember
from backend.workspace_permissions import Role
from test_investigations import PostgreSQLSchemaTestCase

FIRST = UUID(int=11)
SECOND = UUID(int=12)
ADMIN = UUID(int=13)
TRAINEE = UUID(int=14)
FOREIGN = UUID(int=15)
BASE = f"/workspaces/{FIRST}"


def resolve_test_account(request: Request) -> UUID:
    # Test-only server-side session mapping. No production code recognizes these cookies.
    account = {"fixture-admin": ADMIN, "fixture-trainee": TRAINEE,
               "fixture-foreign": FOREIGN}.get(request.cookies.get("fixture_session"))
    if account is None:
        raise HTTPException(status_code=401, detail="Sign-in required.")
    return account


class WorkspaceApiFixture(PostgreSQLSchemaTestCase):
    def make_app(self):
        return create_app(lambda: None, workspace_identity=resolve_test_account)

    def setUp(self):
        super().setUp()
        with Session(self.engine) as db, db.begin():
            db.add_all([CompanyWorkspace(id=FIRST, name="First"), CompanyWorkspace(id=SECOND, name="Second")])
            db.flush()
            db.add_all([
                WorkspaceMember(workspace_id=FIRST, user_id=ADMIN, role=Role.ADMIN),
                WorkspaceMember(workspace_id=FIRST, user_id=TRAINEE, role=Role.TRAINEE),
                WorkspaceMember(workspace_id=SECOND, user_id=FOREIGN, role=Role.ADMIN),
            ])
        self.app = self.make_app()

        def database():
            with Session(self.engine, expire_on_commit=False) as db:
                yield db

        self.app.dependency_overrides[get_session] = database

    def client(self, fixture=None):
        client = TestClient(self.app, base_url="http://127.0.0.1")
        self.addCleanup(client.close)
        if fixture is not None:
            client.cookies.set("fixture_session", fixture)
        return client



class WorkspaceApiTests(WorkspaceApiFixture):
    def test_default_application_does_not_expose_company_routes(self):
        with TestClient(create_app(lambda: None), base_url="http://127.0.0.1") as client:
            self.assertEqual(client.get(BASE).status_code, 404)

    def test_company_profile_does_not_expose_unscoped_legacy_data(self):
        client = self.client("fixture-trainee")
        for route in ("/alerts", "/incidents", "/traffic/flows"):
            with self.subTest(route=route):
                self.assertEqual(client.get(route).status_code, 404)

    def test_members_can_see_own_workspace_but_not_another(self):
        response = self.client("fixture-trainee").get(BASE)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["role"], "trainee")
        self.assertEqual(self.client("fixture-foreign").get(BASE).status_code, 404)
        self.assertEqual(self.client().get(BASE, headers={"X-User-Id": str(ADMIN)}).status_code, 401)

    def test_admin_only_member_listing(self):
        allowed = self.client("fixture-admin").get(f"{BASE}/members?limit=1")
        self.assertEqual(allowed.status_code, 200)
        self.assertEqual(len(allowed.json()["members"]), 1)
        cursor = allowed.json()["next_after"]
        following = self.client("fixture-admin").get(f"{BASE}/members?limit=1&after={cursor}")
        self.assertEqual([row["user_id"] for row in following.json()["members"]], [str(TRAINEE)])
        self.assertIsNone(following.json()["next_after"])
        self.assertEqual(self.client("fixture-trainee").get(f"{BASE}/members").status_code, 403)
        self.assertEqual(self.client("fixture-foreign").get(f"{BASE}/members").status_code, 404)

    def test_role_updates_enforce_origin_scope_and_permissions(self):
        path = f"{BASE}/members/{TRAINEE}"
        change = {"role": "analyst", "high_alert_reviewer": True}
        admin, trainee = self.client("fixture-admin"), self.client("fixture-trainee")
        self.assertEqual(admin.patch(path, json=change).status_code, 403)
        self.assertEqual(trainee.patch(path, headers={"Origin": ORIGIN}, json=change).status_code, 403)
        self.assertEqual(
            self.client("fixture-foreign").patch(path, headers={"Origin": ORIGIN}, json=change).status_code, 404
        )
        self.assertEqual(
            admin.patch(path, headers={"Origin": ORIGIN}, json={**change, "actor_id": str(FOREIGN)}).status_code, 422
        )
        self.assertEqual(admin.patch(path, headers={"Origin": ORIGIN}, json=change).status_code, 200)
        self.assertTrue(trainee.get(BASE).json()["high_alert_reviewer"])
        revoke = {"role": "trainee", "high_alert_reviewer": False}
        self.assertEqual(admin.patch(path, headers={"Origin": ORIGIN}, json=revoke).status_code, 200)
        self.assertFalse(trainee.get(BASE).json()["high_alert_reviewer"])
