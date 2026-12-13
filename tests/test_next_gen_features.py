"""Integration tests covering the 6 newly implemented defensive Sentinel Nexus features."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import subprocess
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

from nexus_api.deps import get_store
from nexus_api.main import create_app
from nexus_db.sqlite_store import SentinelDB
from nexus_integrations.webhooks import WebhookNotifier


def _client_and_headers(tmpdir: str) -> tuple[TestClient, SentinelDB, dict[str, str]]:
    os.environ["NEXUS_DISABLE_SCHEDULER"] = "true"
    store = SentinelDB(db_path=os.path.join(tmpdir, "nextgen_test.db"))
    store.bootstrap_admin("sec_admin", "StrongPass!2026", "sec@nexus.local")
    app = create_app()
    app.dependency_overrides[get_store] = lambda: store
    client = TestClient(app)
    tok = client.post(
        "/api/v1/auth/login",
        json={"username": "sec_admin", "password": "StrongPass!2026"},
    ).json()["access_token"]
    return client, store, {"Authorization": f"Bearer {tok}"}


def test_ide_vscode_syntax_and_inline_taint_hover_fix_hooks():
    ext_path = Path(__file__).resolve().parents[1] / "apps" / "ide-vscode" / "src" / "extension.js"
    pkg_path = Path(__file__).resolve().parents[1] / "apps" / "ide-vscode" / "package.json"
    res = subprocess.run(["node", "--check", str(ext_path)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    js = ext_path.read_text(encoding="utf-8")
    assert "renderInlineTaintDecorations" in js
    assert "applyVerifiedServerPatch" in js
    assert "taintSourceDeco" in js
    assert "P(False Positive)" in js
    pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
    cmds = {c["command"] for c in pkg["contributes"]["commands"]}
    assert "sentinel.applyVerifiedServerFix" in cmds


def test_otel_runtime_telemetry_recalibration_and_waf_virtual_patch():
    with tempfile.TemporaryDirectory() as tmpdir:
        client, _store, hdrs = _client_and_headers(tmpdir)
        repo = Path(tmpdir) / "svc"
        repo.mkdir()
        (repo / "app.py").write_text(
            "import subprocess\ndef run_cmd(q):\n    return subprocess.run(q, shell=True)\n",
            encoding="utf-8",
        )
        (repo / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")

        proj = client.post(
            "/api/v1/projects",
            headers=hdrs,
            json={"name": "telemetry-svc", "git_url": str(repo), "exposure": "internet"},
        ).json()
        pid = proj["id"]
        assert client.post(
            f"/api/v1/projects/{pid}/scans",
            headers=hdrs,
            json={"workspace_path": str(repo), "scan_type": "full"},
        ).status_code == 202

        findings = client.get(f"/api/v1/findings?project_id={pid}", headers=hdrs).json()["items"]
        assert len(findings) >= 2
        sast_fid = next(f["id"] for f in findings if f["type"] == "sast")
        sca_fid = next(f["id"] for f in findings if f["type"] == "sca")

        # Mark requests absent in live loaded_packages -> recalibrates SCA finding to DORMANT
        rt_res = client.post(
            "/api/v1/runtime/telemetry",
            headers=hdrs,
            json={
                "project_id": pid,
                "invoked_endpoints": ["/orders"],
                "loaded_packages": ["fastapi", "uvicorn"],
                "source": "ebpf",
            },
        )
        assert rt_res.status_code == 200 and rt_res.json()["recalibrated_findings"] >= 1
        sca_after = client.get(f"/api/v1/findings/{sca_fid}", headers=hdrs).json()
        assert sca_after["reachability_status"] == "DORMANT"

        # Export defensive virtual WAF patches
        for fmt in ("modsecurity", "nginx", "envoy"):
            vp = client.get(f"/api/v1/findings/{sast_fid}/virtual-patch?format={fmt}", headers=hdrs)
            assert vp.status_code == 200
            assert vp.json()["format"] == fmt
            assert len(vp.json()["rule_content"]) > 20


def test_org_blast_radius_sweeper_and_cnapp_code_to_cloud_paths():
    with tempfile.TemporaryDirectory() as tmpdir:
        client, store, hdrs = _client_and_headers(tmpdir)
        repo = Path(tmpdir) / "cnapp_app"
        repo.mkdir()
        (repo / "api.py").write_text(
            "import subprocess\n@app.get('/deploy')\ndef deploy(ref):\n    return subprocess.run(ref, shell=True)\n",
            encoding="utf-8",
        )
        (repo / "Dockerfile").write_text("FROM python:3.12\nUSER root\n", encoding="utf-8")
        (repo / "k8s.yaml").write_text(
            "spec:\n  containers:\n  - name: app\n    securityContext:\n      privileged: true\n",
            encoding="utf-8",
        )

        proj = client.post(
            "/api/v1/projects",
            headers=hdrs,
            json={"name": "cnapp-svc", "git_url": str(repo), "exposure": "internet"},
        ).json()
        pid = proj["id"]
        client.post(
            f"/api/v1/projects/{pid}/scans",
            headers=hdrs,
            json={"workspace_path": str(repo), "scan_type": "full"},
        )
        # Seed a Log4Shell finding & code vector to test org-wide blast sweep
        store.save_promoted_finding(
            {
                "id": "FND-LOG4J-1",
                "scan_id": store.list_scans(pid)[0]["id"],
                "project_id": pid,
                "type": "sca",
                "title": "Apache Log4j2 RCE",
                "severity": "CRITICAL",
                "cve_id": "CVE-2021-44228",
                "package_name": "log4j-core",
                "file_path": "pom.xml",
                "fingerprint": "log4j-fp-1",
                "status": "open",
            }
        )

        blast = client.get("/api/v1/intel/blast-radius?cve_id=CVE-2021-44228", headers=hdrs)
        assert blast.status_code == 200
        bdata = blast.json()
        assert bdata["cisa_kev"] is True
        assert bdata["impacted_projects_count"] >= 1
        assert bdata["total_finding_hits"] >= 1

        ap = client.get(f"/api/v1/runtime/attack-path?project_id={pid}", headers=hdrs)
        assert ap.status_code == 200
        adata = ap.json()
        assert adata["simulated"] is False
        assert len(adata["cloud_manifest_risks"]) >= 1
        assert len(adata["attack_paths"][0]["steps"]) >= 2


def test_pr_check_threatgate_signoff_sla_escalations_and_chatops():
    with tempfile.TemporaryDirectory() as tmpdir:
        client, store, hdrs = _client_and_headers(tmpdir)
        repo = Path(tmpdir) / "gate_repo"
        repo.mkdir()
        (repo / "handler.py").write_text("import os\ndef h(cmd):\n    os.system(cmd)\n", encoding="utf-8")

        proj = client.post(
            "/api/v1/projects",
            headers=hdrs,
            json={"name": "gate-svc", "git_url": str(repo), "exposure": "internal"},
        ).json()
        pid = proj["id"]
        client.post(
            f"/api/v1/projects/{pid}/scans",
            headers=hdrs,
            json={"workspace_path": str(repo), "scan_type": "sast"},
        )
        findings = client.get(f"/api/v1/findings?project_id={pid}", headers=hdrs).json()["items"]
        fid = findings[0]["id"]

        # PR Security Gate & ThreatGate Sign-Off payload
        pr_res = client.post(
            "/api/v1/ci/pr-check",
            headers=hdrs,
            json={"project_id": pid, "commit_sha": "abc1234", "pr_number": 42},
        )
        assert pr_res.status_code == 200
        pdata = pr_res.json()
        assert "threatgate_signoff" in pdata
        assert pdata["threatgate_signoff"]["algorithm"] == "Ed25519"
        assert "ThreatGate Commit Sign-Off Certificate" in pdata["check_markdown"]

        # Backdate finding first_seen by 10 days -> verify SLA Escalation catches it
        old_ts = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=10)).isoformat()
        with store._get_conn() as conn:
            conn.execute("UPDATE findings SET first_seen = ?, sla_days = 1 WHERE id = ?", (old_ts, fid))
        sla_res = client.post("/api/v1/policies/sla-escalate", headers=hdrs)
        assert sla_res.status_code == 200 and sla_res.json()["escalated_count"] >= 1

        # Signed Slack/Teams ChatOps card + HMAC callback verification
        card_res = client.post(
            "/api/v1/integrations/webhooks/chatops/card",
            headers=hdrs,
            json={"finding_id": fid, "provider": "slack"},
        )
        assert card_res.status_code == 200 and "signatures" in card_res.json()

        payload_bytes = json.dumps({"finding_id": fid, "action": "confirm"}, sort_keys=True).encode("utf-8")
        assert client.post(
            "/api/v1/integrations/webhooks/chatops/action",
            content=payload_bytes,
            headers={"X-Nexus-Signature-256": "sha256=bad"},
        ).status_code == 401

        good_sig = WebhookNotifier.sign_chatops_payload(payload_bytes.decode("utf-8"))
        act_res = client.post(
            "/api/v1/integrations/webhooks/chatops/action",
            content=payload_bytes,
            headers={"X-Nexus-Signature-256": good_sig},
        )
        assert act_res.status_code == 200 and act_res.json()["status"] == "confirmed"
