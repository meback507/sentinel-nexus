"""Integration tests for Wave 4 roadmap features:
1. Scoped API tokens (`nxp_`), TOTP MFA, SAML 2.0 assertion SSO (XXE/HMAC/NotOnOrAfter)
2. Static AST SCA call-graph reachability, JS/TS & Go cross-file CPG, Git history secrets, AI-BOM/RAG risks
3. OpenAPI-driven DAST, CSPM AttackPathEngine bridge, live GitLab MR, live Linear GraphQL, SSE Copilot stream, /projects UI.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from nexus_api.deps import get_store
from nexus_api.main import create_app
from nexus_api.routers.auth import compute_totp_code
from nexus_core.models import Patch, ScanContext, VerificationResult
from nexus_db.sqlite_store import SentinelDB
from nexus_detectors.llm_guard import LLMGuardDetector
from nexus_detectors.runtime_plugins import AttackPathEngine, DASTEngine
from nexus_detectors.sca import SCAEngine
from nexus_detectors.secrets import SecretDetector, SecretScanner
from nexus_fix.pr_service import PRService
from nexus_integrations.issue_trackers import IssueTrackerManager
from nexus_parse.joern_client import CrossFileCPGAnalyzer


def _client_and_headers(tmpdir: str) -> tuple[TestClient, SentinelDB, dict[str, str]]:
    os.environ["NEXUS_DISABLE_SCHEDULER"] = "true"
    store = SentinelDB(db_path=os.path.join(tmpdir, "wave4_test.db"))
    store.bootstrap_admin("sec_admin", "StrongPass!2026", "sec@nexus.local")
    app = create_app()
    app.dependency_overrides[get_store] = lambda: store
    client = TestClient(app)
    tok = client.post(
        "/api/v1/auth/login",
        json={"username": "sec_admin", "password": "StrongPass!2026"},
    ).json()["access_token"]
    return client, store, {"Authorization": f"Bearer {tok}"}


def test_scoped_api_tokens_totp_mfa_and_saml_sso():
    with tempfile.TemporaryDirectory() as tmpdir:
        client, store, hdrs = _client_and_headers(tmpdir)
        p1 = client.post("/api/v1/projects", headers=hdrs, json={"name": "svc-alpha"}).json()["id"]
        p2 = client.post("/api/v1/projects", headers=hdrs, json={"name": "svc-beta"}).json()["id"]

        # Create developer user assigned to p1 and p2, then mint token scoped ONLY to p1
        dev = client.post(
            "/api/v1/auth/users",
            headers=hdrs,
            json={
                "username": "dev1",
                "email": "dev1@acme.local",
                "password": "DevPassword!2026",
                "role": "developer",
                "assigned_projects": [p1, p2],
            },
        )
        assert dev.status_code == 201
        dev_jwt = client.post(
            "/api/v1/auth/login",
            json={"username": "dev1", "password": "DevPassword!2026"},
        ).json()["access_token"]
        dev_hdrs = {"Authorization": f"Bearer {dev_jwt}"}

        # Cannot privilege-escalate token role
        esc = client.post("/api/v1/auth/tokens", headers=dev_hdrs, json={"name": "esc", "role": "admin"})
        assert esc.status_code == 403

        tok_resp = client.post(
            "/api/v1/auth/tokens",
            headers=dev_hdrs,
            json={"name": "ci-p1", "scoped_projects": [p1], "expires_days": 30},
        )
        assert tok_resp.status_code == 201
        raw_api_tok = tok_resp.json()["token"]
        assert raw_api_tok.startswith("nxp_")
        tok_id = tok_resp.json()["id"]

        assert client.get(f"/api/v1/projects/{p1}", headers={"X-API-Key": raw_api_tok}).status_code == 200
        assert client.get(f"/api/v1/projects/{p2}", headers={"X-API-Key": raw_api_tok}).status_code == 403
        assert client.delete(f"/api/v1/auth/tokens/{tok_id}", headers=dev_hdrs).status_code == 200
        assert client.get(f"/api/v1/projects/{p1}", headers={"Authorization": f"Bearer {raw_api_tok}"}).status_code == 401

        # TOTP MFA enrollment, enforcement on login, and verification
        enroll = client.post("/api/v1/auth/mfa/enroll", headers=dev_hdrs).json()
        secret = enroll["secret"]
        assert client.post("/api/v1/auth/mfa/verify", headers=dev_hdrs, json={"code": "000000"}).status_code == 400
        valid_code = compute_totp_code(secret)
        assert client.post("/api/v1/auth/mfa/verify", headers=dev_hdrs, json={"code": valid_code}).json()["mfa_enabled"] is True

        no_mfa_login = client.post("/api/v1/auth/login", json={"username": "dev1", "password": "DevPassword!2026"})
        assert no_mfa_login.status_code == 401
        with_mfa_login = client.post(
            "/api/v1/auth/login",
            json={"username": "dev1", "password": "DevPassword!2026", "totp_code": compute_totp_code(secret)},
        )
        assert with_mfa_login.status_code == 200 and with_mfa_login.json()["access_token"]

        # SAML 2.0 callback (XXE guard + fail-closed signature + HMAC-verified assertion)
        xxe_xml = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Response><Issuer>idp</Issuer></Response>'
        assert client.post(
            "/api/v1/auth/saml/callback",
            json={"saml_response": base64.b64encode(xxe_xml.encode()).decode()},
        ).status_code == 400

        future = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=5)).isoformat()
        saml_xml = (
            '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
            'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">'
            '<saml:Issuer>https://idp.example.com/saml</saml:Issuer>'
            '<saml:Assertion><saml:Subject><saml:NameID>saml_user@acme.local</saml:NameID></saml:Subject>'
            f'<saml:Conditions NotOnOrAfter="{future}"/></saml:Assertion></samlp:Response>'
        )
        saml_b64 = base64.b64encode(saml_xml.encode("utf-8")).decode("ascii")
        assert client.post("/api/v1/auth/saml/callback", json={"saml_response": saml_b64}).status_code == 401

        prev_secret = os.environ.get("SAML_IDP_SHARED_SECRET")
        prev_iss = os.environ.get("SAML_IDP_ISSUER")
        os.environ["SAML_IDP_SHARED_SECRET"] = "saml_shared_hmac_secret_2026"
        os.environ["SAML_IDP_ISSUER"] = "https://idp.example.com/saml"
        try:
            sig = hmac.new(b"saml_shared_hmac_secret_2026", saml_xml.encode("utf-8"), hashlib.sha256).hexdigest()
            saml_ok = client.post(
                "/api/v1/auth/saml/callback",
                json={"saml_response": saml_b64, "signature_hmac_hex": sig},
            )
            assert saml_ok.status_code == 200
            assert saml_ok.json()["saml_verified"] is True
            assert saml_ok.json()["user"]["username"] == "saml_user"
        finally:
            if prev_secret is None:
                os.environ.pop("SAML_IDP_SHARED_SECRET", None)
            else:
                os.environ["SAML_IDP_SHARED_SECRET"] = prev_secret
            if prev_iss is None:
                os.environ.pop("SAML_IDP_ISSUER", None)
            else:
                os.environ["SAML_IDP_ISSUER"] = prev_iss


def test_static_sca_reachability_multilang_cpg_git_history_secrets_and_aibom():
    with tempfile.TemporaryDirectory() as tmpdir:
        ws = Path(tmpdir) / "deep_repo"
        ws.mkdir()
        (ws / "requirements.txt").write_text("requests==2.19.0\nurllib3==1.26.5\n", encoding="utf-8")
        (ws / "cfg.py").write_text(
            "from requests import get\ndef fetch_cfg(url):\n    return get(url)\n",
            encoding="utf-8",
        )
        sca_res = SCAEngine().scan_directory(str(ws))
        req_finding = next(f for f in sca_res["findings"] if f.get("package_name") == "requests")
        url_finding = next(f for f in sca_res["findings"] if f.get("package_name") == "urllib3")
        assert req_finding["reachability_status"] == "REACHABLE"
        assert url_finding["reachability_status"] == "DORMANT"

        # JS/TS + Go multi-file CPG
        (ws / "shellUtil.ts").write_text(
            "import { exec } from 'child_process';\n"
            "export const runShellCmd = (cmd: string) => {\n"
            "  return exec(cmd);\n"
            "};\n",
            encoding="utf-8",
        )
        (ws / "handler.ts").write_text(
            "import { runShellCmd } from './shellUtil';\n"
            "export function handle(req: any) {\n"
            "  const cmd = req.query.cmd;\n"
            "  return runShellCmd(cmd);\n"
            "}\n",
            encoding="utf-8",
        )
        cpg_flows, cpg_edges = CrossFileCPGAnalyzer.analyze_workspace(str(ws))
        assert cpg_edges >= 1
        assert any(
            fl.get("caller_file") == "handler.ts" and fl.get("callee_file") == "shellUtil.ts"
            for fl in cpg_flows
        ), f"Expected TS cross-file flow, got {cpg_flows}"

        # AI-BOM + unsafe torch.load + RAG ingestion
        (ws / "weights.pt").write_bytes(b"PK\x03\x04dummy")
        (ws / "ai_pipeline.py").write_text(
            "import torch\n"
            "def load_m(p):\n    return torch.load(p)\n"
            "def ingest(req, vectorstore):\n    vectorstore.add_documents([req.json['doc']])\n",
            encoding="utf-8",
        )
        ai_raw = list(LLMGuardDetector().detect(ScanContext(scan_id="s1", project_id="p1", workspace_path=str(ws))))
        ai_rules = {r.rule_id for r in ai_raw}
        assert "AI-BOM-UNSAFE-WEIGHT-FORMAT" in ai_rules
        assert "AI-BOM-TORCH-PICKLE" in ai_rules
        assert "LLM08-RAG-INGESTION" in ai_rules

        # Git commit history secret scan (credential removed in HEAD, still detected in history)
        git_ws = Path(tmpdir) / "hist_repo"
        git_ws.mkdir()
        subprocess.run(["git", "init"], cwd=str(git_ws), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "dev@acme.local"], cwd=str(git_ws), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Dev"], cwd=str(git_ws), check=True, capture_output=True)
        secret_file = git_ws / "creds.py"
        dummy_tok = "".join(["sk_", "live_", "51AbcDefGhiJklMnoPqrStuVwxYz1234"])
        secret_file.write_text(f'STRIPE_KEY = "{dummy_tok}"\n', encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(git_ws), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "leak key"], cwd=str(git_ws), check=True, capture_output=True)
        secret_file.write_text('STRIPE_KEY = os.getenv("STRIPE_KEY", "")\n', encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(git_ws), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "remove key"], cwd=str(git_ws), check=True, capture_output=True)

        assert SecretScanner().scan_directory(str(git_ws)) == []
        hist_hits = SecretScanner.scan_git_history(str(git_ws))
        assert len(hist_hits) >= 1 and hist_hits[0]["rule_id"].endswith("-HISTORY")
        det_hits = list(SecretDetector().detect(ScanContext(scan_id="s2", project_id="p2", workspace_path=str(git_ws))))
        assert any("History" in h.title for h in det_hits)


def test_openapi_dast_cspm_gitlab_mr_linear_sse_stream_and_projects_ui():
    mock_http_resp = MagicMock()
    mock_http_resp.status_code = 200
    mock_http_resp.headers = {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true",
    }
    openapi_spec = {
        "openapi": "3.0.0",
        "paths": {
            "/admin/export-users": {"get": {"summary": "Export users without security declaration"}},
            "/health": {"get": {"security": [{"bearerAuth": []}]}},
        },
    }
    with patch("nexus_detectors.runtime_plugins.requests.get", return_value=mock_http_resp):
        dast = DASTEngine.scan_target("http://api.example.local", openapi_spec=openapi_spec)
    dast_ids = {f["id"] for f in dast["findings"]}
    assert "DAST-CORS-001" in dast_ids
    assert any(fid.startswith("DAST-AUTH-") for fid in dast_ids)
    assert dast["openapi_paths_checked"] == 2

    # Live GitLab MR dispatch
    gl_resp = MagicMock()
    gl_resp.status_code = 201
    gl_resp.json.return_value = {"iid": 77, "web_url": "https://gitlab.com/acme/payments/-/merge_requests/77"}
    with patch("nexus_fix.pr_service.requests.post", return_value=gl_resp):
        pr = PRService.create_pr(
            finding={"id": "f1", "title": "SQLi", "cwe_id": "CWE-89"},
            patch=Patch(
                id="p1",
                finding_id="f1",
                file_path="db.py",
                unified_diff="--- a\n+++ b\n",
                explanation="Parameterize SQL query",
            ),
            verification=VerificationResult(patch_id="p1", passed=True, finding_eliminated=True),
            project={"name": "payments", "git_url": "https://gitlab.com/acme/payments.git", "git_branch": "main"},
            execute_remote=True,
            vcs_token="glpat-test-token",
        )
    assert pr["remote_delivery"]["mode"] == "live_gitlab"
    assert pr["remote_delivery"]["mr_iid"] == 77

    # Live Linear GraphQL ticket creation
    lin_resp = MagicMock()
    lin_resp.status_code = 200
    lin_resp.json.return_value = {
        "data": {"issueCreate": {"success": True, "issue": {"identifier": "SEC-901", "url": "https://linear.app/acme/issue/SEC-901"}}}
    }
    with patch("nexus_integrations.issue_trackers.requests.post", return_value=lin_resp):
        mgr = IssueTrackerManager()
        mgr.config["linear"]["api_key"] = "lin_api_test"
        tkt = mgr.create_ticket({"id": "f9", "title": "SSRF", "severity": "HIGH", "file_path": "fetch.py"}, provider="linear")
    assert tkt["simulated"] is False and tkt["ticket_id"] == "SEC-901"

    # API routes: CSPM, SSE stream, OpenAPI DAST, Webhook Deliveries, plus /projects UI file
    with tempfile.TemporaryDirectory() as tmpdir:
        AttackPathEngine.CSPM_SNAPSHOTS.clear()
        client, _store, hdrs = _client_and_headers(tmpdir)
        proj = client.post("/api/v1/projects", headers=hdrs, json={"name": "cnapp-svc"}).json()
        pid = proj["id"]

        cspm = client.post(
            "/api/v1/runtime/cspm",
            headers=hdrs,
            json={
                "project_id": pid,
                "snapshot": {
                    "provider": "aws",
                    "resources": [
                        {"id": "s3://prod-backups", "type": "aws_s3_bucket", "public_access": True, "unencrypted": True},
                        {"id": "arn:aws:iam::123:role/Admin", "type": "aws_iam_role", "wildcard_iam": True},
                    ],
                },
            },
        )
        assert cspm.status_code == 200 and cspm.json()["cloud_risks_ingested"] == 3
        ap = client.get(f"/api/v1/runtime/attack-path?project_id={pid}", headers=hdrs).json()
        assert ap["attack_paths_count"] >= 1
        assert len(ap["cloud_manifest_risks"]) >= 3

        sse = client.post(
            "/api/v1/copilot/chat/stream",
            headers=hdrs,
            json={"query": "Summarize posture", "project_id": pid},
        )
        assert sse.status_code == 200
        assert "data:" in sse.text and '"done": true' in sse.text

        deliv = client.get("/api/v1/integrations/webhooks/deliveries", headers=hdrs)
        assert deliv.status_code == 200 and "items" in deliv.json()

    web_root = Path(__file__).resolve().parents[1] / "apps" / "web" / "src"
    assert (web_root / "app" / "projects" / "page.tsx").is_file()
    assert '"/projects"' in (web_root / "components" / "AppShell.tsx").read_text(encoding="utf-8")
