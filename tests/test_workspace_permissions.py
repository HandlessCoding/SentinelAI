"""Exercise the workspace role policies independently of session and storage."""

import unittest
from uuid import UUID

from backend.workspace_permissions import (
    Membership,
    Role,
    can_approve_high_alert,
    can_manage_members,
    can_view_workspace,
    updated_membership,
)

COMPANY = UUID(int=1)
OTHER_COMPANY = UUID(int=2)
ADMIN = Membership(COMPANY, UUID(int=3), Role.ADMIN)
ANALYST = Membership(COMPANY, UUID(int=4), Role.ANALYST)
TRAINEE = Membership(COMPANY, UUID(int=5), Role.TRAINEE)
FOREIGN = Membership(OTHER_COMPANY, UUID(int=6), Role.ADMIN)


class WorkspacePermissionsTest(unittest.TestCase):
    def test_membership_only_grants_access_within_its_workspace(self):
        self.assertTrue(can_view_workspace(TRAINEE, COMPANY))
        self.assertFalse(can_view_workspace(FOREIGN, COMPANY))
        self.assertFalse(can_view_workspace(None, COMPANY))

    def test_only_local_admin_can_manage_members(self):
        self.assertTrue(can_manage_members(ADMIN, COMPANY))
        for actor in (ANALYST, TRAINEE, FOREIGN, None):
            with self.subTest(actor=actor):
                self.assertFalse(can_manage_members(actor, COMPANY))

    def test_high_alert_permission_is_explicit_and_scoped(self):
        self.assertFalse(can_approve_high_alert(ADMIN, COMPANY))
        self.assertFalse(can_approve_high_alert(ANALYST, COMPANY))
        reviewer = updated_membership(ADMIN, ANALYST, Role.ANALYST, high_alert_reviewer=True)
        self.assertTrue(can_approve_high_alert(reviewer, COMPANY))
        self.assertFalse(can_approve_high_alert(reviewer, OTHER_COMPANY))

    def test_ordinary_member_cannot_promote_self_or_another_member(self):
        for target in (TRAINEE, ANALYST):
            with self.subTest(target=target), self.assertRaises(PermissionError):
                updated_membership(TRAINEE, target, Role.ADMIN)

    def test_admin_cannot_modify_another_company_membership(self):
        with self.assertRaises(PermissionError):
            updated_membership(ADMIN, FOREIGN, Role.ANALYST)

    def test_demotion_removes_reviewer_permission(self):
        reviewer = updated_membership(ADMIN, ANALYST, Role.ANALYST, high_alert_reviewer=True)
        demoted = updated_membership(ADMIN, reviewer, Role.TRAINEE)
        self.assertFalse(can_approve_high_alert(demoted, COMPANY))
        with self.assertRaises(ValueError):
            updated_membership(ADMIN, ANALYST, Role.TRAINEE, high_alert_reviewer=True)
