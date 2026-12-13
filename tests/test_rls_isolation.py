"""Verify RBAC & project/author isolation matrix across roles and tenants."""

from __future__ import annotations

from nexus_db.rls import ActorContext, AuthorizationPolicy


def test_role_action_matrix():
    admin = ActorContext(user_id="u1", username="admin1", email="admin@org.io", role="admin", org_id="org_a")
    secops = ActorContext(user_id="u2", username="sec1", email="sec@org.io", role="secops", org_id="org_a")
    auditor = ActorContext(user_id="u3", username="aud1", email="aud@org.io", role="auditor", org_id="org_a")
    dev = ActorContext(
        user_id="u4",
        username="dev1",
        email="dev1@org.io",
        role="developer",
        org_id="org_a",
        assigned_projects=("proj_1",),
    )

    assert AuthorizationPolicy.can_perform(admin, "users:admin") is True
    assert AuthorizationPolicy.can_perform(secops, "findings:override_safety") is True
    assert AuthorizationPolicy.can_perform(auditor, "audit:read") is True
    assert AuthorizationPolicy.can_perform(auditor, "findings:triage") is False
    assert AuthorizationPolicy.can_perform(auditor, "projects:write") is False
    assert AuthorizationPolicy.can_perform(dev, "findings:triage") is True
    assert AuthorizationPolicy.can_perform(dev, "findings:override_safety") is False
    assert AuthorizationPolicy.can_perform(dev, "users:admin") is False


def test_cross_project_cross_org_and_author_finding_isolation():
    dev = ActorContext(
        user_id="u4",
        username="alice",
        email="alice@org.io",
        role="developer",
        org_id="org_a",
        assigned_projects=("proj_1",),
    )
    other_org_admin = ActorContext(
        user_id="u9",
        username="other_admin",
        email="admin@orgb.io",
        role="admin",
        org_id="org_b",
    )

    f_assigned_proj = {"id": "f1", "project_id": "proj_1", "author_email": "bob@org.io", "org_id": "org_a"}
    f_unassigned_proj_other_author = {"id": "f2", "project_id": "proj_2", "author_email": "bob@org.io", "org_id": "org_a"}
    f_unassigned_proj_authored_by_dev = {"id": "f3", "project_id": "proj_2", "author_email": "alice@org.io", "org_id": "org_a"}

    assert AuthorizationPolicy.can_access_finding(dev, f_assigned_proj) is True
    assert AuthorizationPolicy.can_access_finding(dev, f_unassigned_proj_other_author) is False
    assert AuthorizationPolicy.can_access_finding(dev, f_unassigned_proj_authored_by_dev) is True
    assert AuthorizationPolicy.can_access_finding(other_org_admin, f_assigned_proj) is False
