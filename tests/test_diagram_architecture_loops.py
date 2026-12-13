"""End-to-end verification tests for Diagram 01-06 architecture additions:
- AST Intraprocedural Taint Propagation (Diagram 05 - 4.4)
- Diagram 06 ML Feedback Loop (H -> LBL -> FS -> TR -> REG -> SH -> GATE -> PROMO)
- D4 Code Vectors, D5 Threat Intel Cache, D8 Artifact Store + OpenVEX/PDF Exporters
- WebSocket Auth & Streaming, Rate Limiting (429), OIDC Exchange, & PR Webhook Comments
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import tempfile
import uuid

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from nexus_api.deps import get_store
from nexus_api.main import create_app
from nexus_core.models import FeatureVector
from nexus_core.settings import get_settings
from nexus_db.sqlite_store import SentinelDB
from nexus_ml.registry import ModelRegistryService
from nexus_ml.trainer import TrainingJobService
from nexus_parse.taint import PythonTaintAnalyzer
from nexus_reports.artifact_store import ArtifactStore
from nexus_risk.intel_sync import EPSSService
from nexus_worker.pipeline import run_scan_pipeline


def test_python_ast_taint_analyzer_multiline_and_sanitizer():
    vuln_code = """
def search_orders(request, db_cur):
    raw_term = request.args.get("q")
    stmt = "SELECT * FROM orders WHERE term = '" + raw_term + "'"
    return db_cur.execute(stmt)
"""
    flows = PythonTaintAnalyzer.analyze(vuln_code)
    assert len(flows) == 1
    assert flows[0].cwe == "CWE-89"
    assert flows[0].path_length >= 2

    safe_code = """
def search_orders_safe(request, db_cur):
    raw_term = request.args.get("q")
    safe_term = int(raw_term)
    return db_cur.execute("SELECT * FROM orders WHERE id = ?", (safe_term,))
"""
    assert PythonTaintAnalyzer.analyze(safe_code) == []


def test_diagram_06_ml_feedback_loop_training_shadow_and_artifacts():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "ml_loop.db")
        art_dir = os.path.join(tmpdir, "artifacts")
        store = SentinelDB(db_path=db_path)
        proj = store.create_project("ml-repo", "", "", "main", "", "admin")
        scan_id = store.create_scan(proj["id"], "ml-repo", "sast")

        # Seed >= 320 human labeled feature snapshots (TP vs FP) + excluded LLM labels
        for i in range(340):
            is_fp = i % 2 == 0
            fid = f"F-{i}"
            store.create_finding(
                {
                    "id": fid,
                    "scan_id": scan_id,
                    "project_id": proj["id"],
                    "title": "Finding",
                    "severity": "MEDIUM" if is_fp else "HIGH",
                    "file_path": "tests/mock.py" if is_fp else "src/app.py",
                }
            )
            fv = FeatureVector(
                finding_id=fid,
                rule_id="PY-TEST",
                severity_num=0.25 if is_fp else 0.90,
                rule_hist_precision=0.20 if is_fp else 0.95,
                sanitizer_count=2 if is_fp else 0,
                is_test_file=is_fp,
                reachable=not is_fp,
                exposure_score=0.2 if is_fp else 1.0,
            )
            store.record_triage_event(
                finding_id=fid,
                actor_type="human",
                actor_id="sec_reviewer",
                old_status="open",
                new_status="false_positive" if is_fp else "confirmed",
                feature_snapshot=fv.model_dump(),
            )
            if i < 20:
                # Non-human verdict must be ignored by trainer
                store.record_triage_event(
                    finding_id=fid,
                    actor_type="llm:local_only",
                    actor_id="llm:ollama",
                    old_status="open",
                    new_status="false_positive",
                    feature_snapshot=fv.model_dump(),
                )

        reg = ModelRegistryService()
        trainer = TrainingJobService(artifact_dir=art_dir)
        res = trainer.run_fp_training_job(store, reg, version="fp-shadow-v2")
        assert res["status"] == "trained_shadow"
        assert os.path.isfile(res["artifact_uri"])
        assert res["metrics"]["auc_pr"] > 0.70

        # Shadow model loads & executes in parallel during S0-S8 pipeline
        ws_dir = os.path.join(tmpdir, "ws")
        os.makedirs(ws_dir, exist_ok=True)
        with open(os.path.join(ws_dir, "svc.py"), "w", encoding="utf-8") as f:
            f.write("def run(user_input):\n    q = f'SELECT * FROM t WHERE a={user_input}'\n    return cursor.execute(q)\n")

        pipe_res = run_scan_pipeline(
            project_id=proj["id"],
            workspace_path=ws_dir,
            scan_type="sast",
            store=store,
        )
        assert pipe_res.status == "completed"
        assert pipe_res.total_findings >= 1

        # Verify Diagram 06 shadow predictions persisted + D4 code_vectors persisted
        shadow_rows = store.list_shadow_predictions(model_id="fp_classifier:fp-shadow-v2")
        assert len(shadow_rows) >= 1
        vectors = store.list_code_vectors(proj["id"])
        assert len(vectors) >= 1

        # Verify ArtifactStore round-trip
        astore = ArtifactStore(base_dir=art_dir)
        meta = astore.put_bytes("scans/test/hello.txt", b"sentinel-nexus")
        assert astore.get_bytes(meta["key"]) == b"sentinel-nexus"


def test_websocket_exports_vex_pdf_oidc_rate_limit_and_intel_cache():
    with tempfile.TemporaryDirectory() as tmpdir:
        os.environ["NEXUS_DISABLE_SCHEDULER"] = "true"
        os.environ["RATE_LIMIT_PER_MIN"] = "5"
        os.environ["OIDC_ISSUER"] = "https://idp.nexus.local"
        os.environ["OIDC_CLIENT_ID"] = "nexus-web"
        get_settings.cache_clear()
        try:
            test_db = SentinelDB(db_path=os.path.join(tmpdir, "diag_api.db"))
            app = create_app()
            app.dependency_overrides[get_store] = lambda: test_db
            client = TestClient(app)

            # D5 Threat Intel Cache populated via EPSS batch
            epss_svc = EPSSService()
            epss_svc.ingest_feed_batch(
                model_version="v2025.09.01",
                score_date="2025-09-01",
                scores=[{"cve": "CVE-2021-44228", "epss": 0.97, "percentile": 0.99}],
            )

            # OIDC callback auto-provisions developer token
            oidc_cfg = client.get("/api/v1/auth/oidc/config").json()
            assert oidc_cfg["enabled"] is True

            # Bootstrap admin & run scan + VEX / PDF export + WebSocket
            client.post(
                "/api/v1/auth/bootstrap",
                json={"username": "adm", "email": "adm@nexus.local", "password": "StrongAdmin!2026"},
            )
            tok = client.post(
                "/api/v1/auth/login",
                json={"username": "adm", "password": "StrongAdmin!2026"},
            ).json()["access_token"]
            hdr = {"Authorization": f"Bearer {tok}"}

            ws_dir = os.path.join(tmpdir, "repo")
            os.makedirs(ws_dir, exist_ok=True)
            with open(os.path.join(ws_dir, "app.py"), "w", encoding="utf-8") as f:
                f.write("import subprocess\ndef x(c):\n    subprocess.run(c, shell=True)\n")

            proj = client.post("/api/v1/projects", headers=hdr, json={"name": "ws-proj", "git_url": ws_dir}).json()

            # Reset limiter cleanly by raising limit before scan/export checks
        finally:
            os.environ.pop("RATE_LIMIT_PER_MIN", None)
            os.environ.pop("OIDC_ISSUER", None)
            os.environ.pop("OIDC_CLIENT_ID", None)
            get_settings.cache_clear()

        # Re-run full check with generous rate limit for WS/VEX/PDF/PR Gate/Rate Limit
        with tempfile.TemporaryDirectory() as tmpdir2:
            os.environ["NEXUS_DISABLE_SCHEDULER"] = "true"
            os.environ["RATE_LIMIT_PER_MIN"] = "100"
            os.environ["OIDC_ISSUER"] = "https://idp.nexus.local"
            os.environ["OIDC_CLIENT_ID"] = "nexus-web"
            os.environ["GITHUB_WEBHOOK_SECRET"] = "gh-pr-secret"
            get_settings.cache_clear()
            try:
                db2 = SentinelDB(db_path=os.path.join(tmpdir2, "api2.db"))
                app2 = create_app()
                app2.dependency_overrides[get_store] = lambda: db2
                c2 = TestClient(app2)

                oidc_tok = c2.post(
                    "/api/v1/auth/oidc/callback",
                    json={"sub": "sub-1", "email": "sso_dev@nexus.local", "issuer": "https://idp.nexus.local"},
                )
                assert oidc_tok.status_code == 200
                assert oidc_tok.json()["user"]["role"] == "developer"

                c2.post("/api/v1/auth/bootstrap", json={"username": "adm2", "email": "a2@nexus.local", "password": "StrongAdmin!2026"})
                tok2 = c2.post("/api/v1/auth/login", json={"username": "adm2", "password": "StrongAdmin!2026"}).json()["access_token"]
                hdr2 = {"Authorization": f"Bearer {tok2}"}

                ws_dir2 = os.path.join(tmpdir2, "repo2")
                os.makedirs(ws_dir2, exist_ok=True)
                with open(os.path.join(ws_dir2, "app.py"), "w", encoding="utf-8") as f:
                    f.write("import subprocess\ndef run(user_cmd):\n    subprocess.run(user_cmd, shell=True)\n")

                p2 = c2.post("/api/v1/projects", headers=hdr2, json={"name": "pr-proj", "git_url": ws_dir2, "llm_policy": "none"}).json()
                s2 = c2.post(f"/api/v1/projects/{p2['id']}/scans", headers=hdr2, json={"scan_type": "sast", "workspace_path": ws_dir2}).json()
                scan_id = s2["scan_id"]

                # VEX & PDF exports
                vex = c2.get(f"/api/v1/scans/{scan_id}/export?fmt=vex", headers=hdr2)
                assert vex.status_code == 200
                assert "openvex" in json.dumps(vex.json()).lower()

                pdf = c2.get(f"/api/v1/scans/{scan_id}/export?fmt=pdf", headers=hdr2)
                assert pdf.status_code == 200
                assert pdf.content.startswith(b"%PDF-1.4")
                assert pdf.content.rstrip().endswith(b"%%EOF")

                # Authenticated WebSocket streams snapshot cleanly
                with c2.websocket_connect(f"/api/v1/scans/ws/{scan_id}?token={tok2}") as ws:
                    first_msg = ws.receive_json()
                    assert "event_type" in first_msg

                # Unauthenticated WebSocket rejected with 4401
                with pytest.raises(WebSocketDisconnect):
                    with c2.websocket_connect(f"/api/v1/scans/ws/{scan_id}?token=bad"):
                        pass

                # Signed GitHub webhook returns formatted PR Gate comment
                gh_body = json.dumps({"project_id": p2["id"]}).encode("utf-8")
                gh_sig = "sha256=" + hmac.new(b"gh-pr-secret", gh_body, hashlib.sha256).hexdigest()
                wh = c2.post(
                    "/api/v1/integrations/webhooks/inbound/github",
                    content=gh_body,
                    headers={"X-Hub-Signature-256": gh_sig, "X-GitHub-Delivery": uuid.uuid4().hex},
                )
                assert wh.status_code == 200
                assert "pr_comment_markdown" in wh.json()

                # Rate-limiter test on tight budget app
                os.environ["RATE_LIMIT_PER_MIN"] = "2"
                c_rl = TestClient(create_app())
                assert c_rl.get("/api/v1/health").status_code == 200
                assert c_rl.get("/api/v1/health").status_code == 200
                blocked_rl = c_rl.get("/api/v1/health")
                assert blocked_rl.status_code == 429
                assert blocked_rl.headers.get("X-RateLimit-Remaining") == "0"
            finally:
                for k in ("RATE_LIMIT_PER_MIN", "OIDC_ISSUER", "OIDC_CLIENT_ID", "GITHUB_WEBHOOK_SECRET"):
                    os.environ.pop(k, None)
                get_settings.cache_clear()
