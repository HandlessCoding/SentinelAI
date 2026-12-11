"""Verify scoped role changes against a fresh PostgreSQL schema."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.models import CompanyWorkspace, WorkspaceMember, WorkspaceRoleChange
from backend.workspace_memberships import change_role, load_membership
from backend.workspace_permissions import Role
from test_investigations import PostgreSQLSchemaTestCase

FIRST = UUID(int=1)
SECOND = UUID(int=2)
ADMIN = UUID(int=3)
TRAINEE = UUID(int=4)
FOREIGN = UUID(int=5)


class WorkspaceMembershipTests(PostgreSQLSchemaTestCase):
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

    def test_role_change_and_audit_persist_once(self):
        with Session(self.engine) as db, db.begin():
            change_role(db, FIRST, ADMIN, TRAINEE, Role.ANALYST, high_alert_reviewer=True)
            change_role(db, FIRST, ADMIN, TRAINEE, Role.ANALYST, high_alert_reviewer=True)
        with Session(self.engine) as db:
            member = load_membership(db, FIRST, TRAINEE)
            self.assertTrue(member.high_alert_reviewer)
            changes = db.scalars(select(WorkspaceRoleChange)).all()
            self.assertEqual([(row.actor_id, row.target_id, row.after_role) for row in changes],
                             [(ADMIN, TRAINEE, Role.ANALYST)])

    def test_role_change_rejects_foreign_admin_foreign_target_and_last_admin(self):
        with Session(self.engine) as db, db.begin():
            self.assertIsNone(load_membership(db, FIRST, FOREIGN))
            with self.assertRaises(PermissionError):
                change_role(db, FIRST, FOREIGN, TRAINEE, Role.ADMIN)
            with self.assertRaises(PermissionError):
                change_role(db, FIRST, TRAINEE, TRAINEE, Role.ADMIN)
            with self.assertRaises(LookupError):
                change_role(db, FIRST, ADMIN, FOREIGN, Role.ANALYST)
            with self.assertRaises(ValueError):
                change_role(db, FIRST, ADMIN, ADMIN, Role.ANALYST)
            self.assertEqual(load_membership(db, FIRST, TRAINEE).role, Role.TRAINEE)
        self.assertEqual(self.count(WorkspaceRoleChange), 0)

    def test_concurrent_admin_demotions_leave_one_admin(self):
        with Session(self.engine) as db, db.begin():
            change_role(db, FIRST, ADMIN, TRAINEE, Role.ADMIN)
        start = Barrier(2, timeout=5)

        def demote(actor, target):
            start.wait()
            with Session(self.engine) as db, db.begin():
                db.connection().exec_driver_sql("SET LOCAL lock_timeout = '5s'")
                try:
                    change_role(db, FIRST, actor, target, Role.ANALYST)
                except PermissionError:
                    return False
            return True

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = [pool.submit(demote, ADMIN, TRAINEE), pool.submit(demote, TRAINEE, ADMIN)]
            self.assertEqual(sorted(result.result(timeout=8) for result in results), [False, True])
        with Session(self.engine) as db:
            roles = [load_membership(db, FIRST, actor).role for actor in (ADMIN, TRAINEE)]
            self.assertEqual(sorted(roles), [Role.ADMIN, Role.ANALYST])

    def test_role_revocation_takes_effect_from_a_new_transaction(self):
        with Session(self.engine) as db, db.begin():
            change_role(db, FIRST, ADMIN, TRAINEE, Role.ADMIN, high_alert_reviewer=True)
        with Session(self.engine) as db, db.begin():
            change_role(db, FIRST, ADMIN, TRAINEE, Role.TRAINEE)
        with Session(self.engine) as db, db.begin():
            self.assertFalse(load_membership(db, FIRST, TRAINEE).high_alert_reviewer)
            with self.assertRaises(PermissionError):
                change_role(db, FIRST, TRAINEE, TRAINEE, Role.ADMIN)
