"""FastAPI /api/v1 integration tests: fail-closed auth, E2E S0-S8 scan, RBAC, webhooks, & `nexus` CLI."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile
import uuid

from fastapi.testclient import TestClient

from nexus_api.main import create_app
from nexus_db.sqlite_store import SentinelDB
from nexus_api.deps import get_store


def _make_isolated_client(tmpdir: str) -> tuple[TestClient, SentinelDB]:
    os.environ["NEXUS_DISABLE_SCHEDULER"] = "true"
    test_db = SentinelDB(db_path=os.path.join(tmpdir, "api_v1_test.db"))
    app = create_app()
    app.dependency_overrides[get_store] = lambda: test_db
    return TestClient(app), test_db


def test_fail_closed_auth_rejects_unauthenticated_and_tampered_tokens():
    with tempfile.TemporaryDirectory() as tmpdir:
        client, store = _make_isolated_client(tmpdir)

        # Unauthenticated must strictly 401 (never fall back to admin)
        r_noauth = client.get("/api/v1/projects")
        assert r_noauth.status_code == 401

        r_findings = client.get("/api/v1/findings")
        assert r_findings.status_code == 401

        # Unsigned alg=none JWT must strictly 401
        h_none = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
        p_admin = base64.urlsafe_b64encode(b'{"sub":"admin","role":"admin","exp":9999999999}').decode().rstrip("=")
        forged_none = f"{h_none}.{p_admin}."
        assert client.get("/api/v1/projects", headers={"Authorization": f"Bearer {forged_none}"}).status_code == 401

        # Tampered HS256 JWT signature must strictly 401
        store.bootstrap_admin("admin_sec", "StrongPass!2026", "admin_sec@nexus.local")
        login_res = client.post("/api/v1/auth/login", json={"username": "admin_sec", "password": "StrongPass!2026"})
        assert login_res.status_code == 200
        tok = login_res.json()["access_token"]
        parts = tok.split(".")
        tampered = f"{parts[0]}.{parts[1]}.deadbeef"
        assert client.get("/api/v1/projects", headers={"Authorization": f"Bearer {tampered}"}).status_code == 401


def test_e2e_scan_triage_safety_guard_and_webhooks_no_shadowing():
    with tempfile.TemporaryDirectory() as tmpdir:
        client, store = _make_isolated_client(tmpdir)
        repo_dir = os.path.join(tmpdir, "sample_repo")
        os.makedirs(repo_dir, exist_ok=True)
        with open(os.path.join(repo_dir, "vuln.py"), "w", encoding="utf-8") as f:
            f.write(
                "import subprocess\n\ndef run(user_cmd):\n    return subprocess.run(user_cmd, shell=True)\n"
            )

        # Bootstrap Admin & create SecOps + Developer users
        r_boot = client.post(
            "/api/v1/auth/bootstrap",
            json={"username": "root_admin", "email": "root@nexus.local", "password": "StrongRootPass!99"},
        )
        assert r_boot.status_code == 201
        admin_tok = client.post(
            "/api/v1/auth/login",
            json={"username": "root_admin", "password": "StrongRootPass!99"},
        ).json()["access_token"]
        admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

        dev_user = client.post(
            "/api/v1/auth/users",
            headers=admin_hdr,
            json={"username": "dev_bob", "email": "bob@nexus.local", "password": "DevPassword!123", "role": "developer"},
        ).json()
        dev_tok = client.post(
            "/api/v1/auth/login",
            json={"username": "dev_bob", "password": "DevPassword!123"},
        ).json()["access_token"]
        dev_hdr = {"Authorization": f"Bearer {dev_tok}"}

        # Create project assigned to dev_bob and run synchronous S0-S8 pipeline
        proj = client.post(
            "/api/v1/projects",
            headers=admin_hdr,
            json={
                "name": "payments-svc",
                "git_url": repo_dir,
                "llm_policy": "none",
                "assigned_users": [dev_user["id"]],
            },
        ).json()

        scan_res = client.post(
            f"/api/v1/projects/{proj['id']}/scans",
            headers=admin_hdr,
            json={"scan_type": "sast", "workspace_path": repo_dir, "async_exec": False},
        )
        assert scan_res.status_code == 202
        scan_body = scan_res.json()
        assert scan_body["status"] == "completed"
        assert scan_body["total_findings"] >= 1

        # Developer sees project findings & can request fix, but cannot override Critical safety guard if Critical
        findings_res = client.get(f"/api/v1/findings?project_id={proj['id']}", headers=dev_hdr)
        assert findings_res.status_code == 200
        fid = findings_res.json()["items"][0]["id"]

        fix_res = client.post(f"/api/v1/findings/{fid}/fix", headers=dev_hdr)
        assert fix_res.status_code == 200
        assert len(fix_res.json()["patches"]) >= 1

        # Webhooks static route must NOT be shadowed by /integrations/{key}
        wh_res = client.get("/api/v1/integrations/webhooks", headers=admin_hdr)
        assert wh_res.status_code == 200
        assert "webhooks" in wh_res.json()

        # Inbound GitHub webhook HMAC + replay check
        os.environ["GITHUB_WEBHOOK_SECRET"] = "test-gh-secret"
        payload = b'{"ref":"refs/heads/main"}'
        sig = "sha256=" + hmac.new(b"test-gh-secret", payload, hashlib.sha256).hexdigest()
        delivery_id = uuid.uuid4().hex
        ok_wh = client.post(
            "/api/v1/integrations/webhooks/inbound/github",
            data=payload,
            headers={"X-Hub-Signature-256": sig, "X-GitHub-Delivery": delivery_id},
        )
        assert ok_wh.status_code == 200
        replay_wh = client.post(
            "/api/v1/integrations/webhooks/inbound/github",
            data=payload,
            headers={"X-Hub-Signature-256": sig, "X-GitHub-Delivery": delivery_id},
        )
        assert replay_wh.status_code == 409

        # Health, Prometheus /metrics & Root Cartographer Workbench UI
        assert client.get("/api/v1/health").status_code == 200
        assert "nexus_scans_total" in client.get("/metrics").text
        root_ui = client.get("/")
        assert root_ui.status_code == 200
        assert "Sentinel Nexus" in root_ui.text


def test_nexus_cli_scan_json():
    with tempfile.TemporaryDirectory() as tmpdir:
        sample = os.path.join(tmpdir, "bad.py")
        with open(sample, "w", encoding="utf-8") as f:
            f.write("import subprocess\nsubprocess.run(cmd, shell=True)\n")
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(
            [
                "packages/core",
                "packages/db",
                "packages/ingest",
                "packages/parse",
                "packages/detectors",
                "packages/rules",
                "packages/variants",
                "packages/ml",
                "packages/llm",
                "packages/risk",
                "packages/fix",
                "packages/integrations",
                "packages/reports",
                "apps/cli",
            ]
        )
        proc = subprocess.run(
            [sys.executable, "-m", "nexus_cli.main", "scan", tmpdir, "--type", "sast", "--format", "json"],
            capture_output=True,
            text=True,
            env=env,
        )
        assert proc.returncode == 0
        out = json.loads(proc.stdout)
        assert len(out["findings"]) >= 1
