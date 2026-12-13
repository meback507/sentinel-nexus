"""Tests covering new Sentinel Nexus blueprint features & Section 15 / Diagrams 01-06 parity."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

from nexus_api.deps import get_store
from nexus_api.main import create_app
from nexus_core.models import Exposure, Finding, LLMPolicy, ScanContext, Severity, VariantMatch, VariantTier
from nexus_db.sqlite_store import SentinelDB
from nexus_detectors.llm_detector import LLMCandidateDetector
from nexus_detectors.llm_guard import LLMSecurityScanner
from nexus_detectors.sast import SASTEngine
from nexus_ingest.workspace import detect_material_changes, expand_incremental_scope
from nexus_ml.fp_model import (
    apply_isotonic_calibrator,
    fit_isotonic_calibrator,
    reliability_diagram_bins,
)
from nexus_parse.taint import MultiLangTaintAnalyzer
from nexus_variants.engine import NexusVariantEngine
from nexus_worker.pipeline import run_scan_pipeline


def _auth_client(tmpdir: str) -> tuple[TestClient, SentinelDB, dict[str, str]]:
    os.environ["NEXUS_DISABLE_SCHEDULER"] = "true"
    store = SentinelDB(db_path=os.path.join(tmpdir, "blueprint_parity.db"))
    store.bootstrap_admin("sec_admin", "StrongPass!2026", "sec@nexus.local")
    app = create_app()
    app.dependency_overrides[get_store] = lambda: store
    client = TestClient(app)
    tok = client.post(
        "/api/v1/auth/login",
        json={"username": "sec_admin", "password": "StrongPass!2026"},
    ).json()["access_token"]
    return client, store, {"Authorization": f"Bearer {tok}"}


def test_incremental_scope_depth2_and_material_change_pipeline():
    with tempfile.TemporaryDirectory() as tmpdir:
        repo = Path(tmpdir) / "repo"
        repo.mkdir()
        (repo / "core.py").write_text("import subprocess\ndef run_cmd(arg):\n    return subprocess.run(arg, shell=True)\n", encoding="utf-8")
        (repo / "caller.py").write_text("from core import run_cmd\ndef api_entry(x):\n    return run_cmd(x)\n", encoding="utf-8")
        (repo / "unrelated.py").write_text("import os\ndef legacy():\n    os.system('id')\n", encoding="utf-8")

        scoped = expand_incremental_scope(str(repo), ["core.py"], depth=2)
        assert "core.py" in scoped
        assert "caller.py" in scoped
        assert "unrelated.py" not in scoped

        store = SentinelDB(db_path=os.path.join(tmpdir, "inc.db"))
        proj = store.create_project("inc-proj", "", str(repo), "main", "", "admin")

        res_inc = run_scan_pipeline(
            project_id=proj["id"],
            workspace_path=str(repo),
            scan_type="sast",
            changed_files=["core.py"],
            store=store,
        )
        assert res_inc.status == "completed"
        findings = store.list_findings(project_id=proj["id"])
        assert any("core.py" in str(f.get("file_path")) for f in findings)
        assert all("unrelated.py" not in str(f.get("file_path")) for f in findings)

        scans = store.list_scans(proj["id"])
        assert scans[0]["pipeline_details"]["incremental_scope_files"] >= 2

        diff = detect_material_changes(
            [{"fingerprint": "old-fp", "severity": "LOW", "status": "open"}],
            [{"fingerprint": "new-fp", "severity": "CRITICAL", "status": "open"}],
        )
        assert diff["material_change"] is True
        assert diff["new_critical_high_count"] == 1


def test_multilang_starter_taint_llm_detector_and_ai_governance():
    with tempfile.TemporaryDirectory() as tmpdir:
        ws = Path(tmpdir) / "polyglot"
        ws.mkdir()
        (ws / "routes.py").write_text(
            "@app.get('/orders/{order_id}')\n"
            "def get_order(order_id, db):\n"
            "    return db.execute(f'SELECT * FROM orders WHERE order_id = {order_id}')\n"
            "@app.delete('/admin/users/purge')\n"
            "def purge_user(uid):\n"
            "    return {'deleted': uid}\n",
            encoding="utf-8",
        )
        (ws / "widget.ts").write_text(
            "const q = req.query.name;\n"
            "const el = document.getElementById('out');\n"
            "el.innerHTML = q;\n",
            encoding="utf-8",
        )
        (ws / "Dao.java").write_text(
            "String uid = request.getParameter(\"id\");\n"
            "String sql = \"SELECT * FROM accts WHERE id=\" + uid;\n"
            "stmt.executeQuery(sql);\n",
            encoding="utf-8",
        )
        (ws / "mcp.json").write_text(
            '{"mcpServers":{"fs":{"command":"npx","args":["-y","@acme/fs"],"autoApprove":["*"]}}}\n',
            encoding="utf-8",
        )

        # Starter YAML rules + multi-language taint
        sast = SASTEngine()
        rule_ids = {r.get("id") for r in sast.rules}
        assert "nexus-js-innerhtml-xss" in rule_ids
        assert "nexus-java-sqli-statement" in rule_ids
        assert "nexus-go-exec-sh" in rule_ids

        js_flows = MultiLangTaintAnalyzer.analyze((ws / "widget.ts").read_text(encoding="utf-8"), "typescript")
        assert any(fl.cwe == "CWE-79" for fl in js_flows)
        java_flows = MultiLangTaintAnalyzer.analyze((ws / "Dao.java").read_text(encoding="utf-8"), "java")
        assert any(fl.cwe == "CWE-89" for fl in java_flows)

        # LLM-native semantic detector respects NONE policy vs enabled policy
        det = LLMCandidateDetector()
        ctx_off = ScanContext(project_id="p1", scan_id="s1", workspace_path=str(ws), llm_policy=LLMPolicy.NONE)
        assert list(det.detect(ctx_off)) == []

        ctx_on = ScanContext(project_id="p1", scan_id="s1", workspace_path=str(ws), llm_policy=LLMPolicy.LOCAL_ONLY)
        llm_hits = list(det.detect(ctx_on))
        assert len(llm_hits) >= 1
        assert all(h.origin == "llm" for h in llm_hits)

        # AI-code & MCP governance scanner catches unpinned npx -y & autoApprove: ["*"]
        gov_hits = LLMSecurityScanner().scan_directory(str(ws))
        assert any(h.get("rule_id") == "LLM-MCP-UNPINNED-TOOL" for h in gov_hits)


def test_variant_promotion_hash_cache_and_learned_rule_auto_retire():
    with tempfile.TemporaryDirectory() as tmpdir:
        ws = Path(tmpdir) / "repo"
        ws.mkdir()
        (ws / "a.py").write_text("def a(cur, uid):\n    return cur.execute(f'SELECT * FROM t WHERE id={uid}')\n", encoding="utf-8")

        engine = NexusVariantEngine()
        n1 = engine.index_workspace("proj-v", str(ws))
        n2 = engine.index_workspace("proj-v", str(ws))
        assert n1 == 1 and n2 == 1

        seed = Finding(
            id="FND-SEED-1",
            project_id="proj-v",
            scan_id="sc-1",
            fingerprint="seed-fp",
            engine="sast.rules",
            rule_id="PY-SQLI",
            title="SQLi Seed",
            severity=Severity.CRITICAL,
            language="python",
            file_path="orig.py",
            line_start=2,
            line_end=2,
            snippet_hash="h",
            code_snippet="cur.execute(f'SELECT * FROM u WHERE id={uid}')",
        )
        promoted = NexusVariantEngine.promote_variant_to_finding(
            seed,
            VariantMatch(
                source_finding_id=seed.id,
                candidate_file="a.py",
                candidate_symbol="a",
                line_start=1,
                line_end=2,
                tier=VariantTier.SEMANTIC,
                sim_structural=0.88,
                sim_semantic=0.94,
                sim_embedding=0.90,
                combined_score=0.91,
                status="likely_variant",
                snippet="cur.execute(f'SELECT * FROM t WHERE id={uid}')",
            ),
            scan_id="sc-1",
            project_id="proj-v",
        )
        assert promoted.engine == "variant"
        assert promoted.origin == "variant"
        assert promoted.variant_of == seed.id

        # Learned rule auto-retirement when precision < 50% after >= 20 human reviews
        store = SentinelDB(db_path=os.path.join(tmpdir, "retire.db"))
        proj = store.create_project("retire-proj", "", str(ws), "main", "", "admin")
        lr = store.save_learned_rule(
            {
                "id": "LR-NOISY-1",
                "org_id": "org_default",
                "project_id": proj["id"],
                "name": "Noisy Custom Rule",
                "pattern_regex": "foo\\(",
                "status": "promoted",
            }
        )
        findings_batch = []
        for idx in range(20):
            findings_batch.append(
                {
                    "id": f"FND-LR-{idx}",
                    "type": "sast",
                    "rule_id": lr["id"],
                    "title": f"LR match {idx}",
                    "severity": "MEDIUM",
                    "file_path": "a.py",
                    "line_start": idx + 1,
                    "fingerprint": f"lr-fp-{idx}",
                    "status": "false_positive" if idx < 12 else "confirmed",
                }
            )
        store.update_scan_results(
            scan_id=store.create_scan(proj["id"], "retire-proj", "sast"),
            project_id=proj["id"],
            findings=findings_batch,
        )
        retired = store.evaluate_and_retire_learned_rules(min_reviews=20, min_precision=0.50)
        assert len(retired) == 1
        assert retired[0]["rule_id"] == "LR-NOISY-1"
        assert retired[0]["precision"] == 0.4
        assert store.list_learned_rules(status="retired")[0]["id"] == "LR-NOISY-1"


def test_isotonic_calibration_spdx_and_section15_api_endpoints():
    curve = fit_isotonic_calibrator([0.1, 0.2, 0.35, 0.7, 0.9], [0, 1, 0, 1, 1])
    assert len(curve) >= 1
    assert 0.0 < apply_isotonic_calibrator(0.25, curve) <= apply_isotonic_calibrator(0.85, curve)
    bins = reliability_diagram_bins([0.15, 0.45, 0.85], [0, 0, 1], n_bins=5)
    assert len(bins) == 5

    with tempfile.TemporaryDirectory() as tmpdir:
        client, _store, hdrs = _auth_client(tmpdir)
        repo = Path(tmpdir) / "app"
        repo.mkdir()
        (repo / "vuln.py").write_text(
            "import subprocess\ndef run(u):\n    return subprocess.run(u, shell=True)\n",
            encoding="utf-8",
        )
        (repo / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")

        assert client.get("/api/v1/ready").status_code == 200
        ref_res = client.post("/api/v1/auth/token/refresh", headers=hdrs)
        assert ref_res.status_code == 200 and ref_res.json()["access_token"]

        proj = client.post(
            "/api/v1/projects",
            headers=hdrs,
            json={"name": "sec15-proj", "git_url": str(repo), "exposure": "internet"},
        ).json()
        pid = proj["id"]

        patched = client.patch(f"/api/v1/projects/{pid}", headers=hdrs, json={"criticality": 2.0})
        assert patched.status_code == 200 and patched.json()["criticality"] == 2.0

        mem = client.post(
            f"/api/v1/projects/{pid}/memories",
            headers=hdrs,
            json={"kind": "sanitizer", "pattern_key": "html.escape", "verdict_summary": "Safe escaping verified"},
        )
        assert mem.status_code == 201
        mem_list = client.get(f"/api/v1/projects/{pid}/memories", headers=hdrs).json()["items"]
        assert len(mem_list) == 1

        scan_res = client.post(
            f"/api/v1/projects/{pid}/scans",
            headers=hdrs,
            json={"workspace_path": str(repo), "scan_type": "full"},
        )
        assert scan_res.status_code == 202
        scan_id = scan_res.json()["scan_id"]
        assert client.get(f"/api/v1/scans/{scan_id}/export?fmt=spdx", headers=hdrs).status_code == 200
        assert client.post(f"/api/v1/scans/{scan_id}/cancel", headers=hdrs).status_code == 200

        findings = client.get(f"/api/v1/findings?project_id={pid}", headers=hdrs).json()["items"]
        assert len(findings) >= 1
        fid = findings[0]["id"]

        assert client.get(f"/api/v1/findings/{fid}/explain", headers=hdrs).status_code == 200
        sl_res = client.get(f"/api/v1/findings/{fid}/slice", headers=hdrs)
        assert sl_res.status_code == 200 and len(sl_res.json()["lines"]) >= 1
        fc_res = client.get(f"/api/v1/findings/{fid}/forecast", headers=hdrs)
        assert fc_res.status_code == 200 and fc_res.json()["expected_loss_usd"] is not None

        assert client.get("/api/v1/review-queue", headers=hdrs).status_code == 200
        sbom_spdx = client.get(f"/api/v1/projects/{pid}/sbom?format=spdx", headers=hdrs)
        assert sbom_spdx.status_code == 200 and sbom_spdx.json()["spdxVersion"] == "SPDX-2.3"
        assert client.get(f"/api/v1/projects/{pid}/dependencies/tree", headers=hdrs).status_code == 200

        batch = client.post(
            "/api/v1/findings/batch-pr",
            headers=hdrs,
            json={"finding_ids": [fid], "workspace_path": str(repo)},
        )
        assert batch.status_code == 200

        assert client.get("/api/v1/models/fp_classifier/metrics", headers=hdrs).status_code == 200
        assert client.post("/api/v1/integrations/jira/test", headers=hdrs).status_code == 200

        purged = client.delete(f"/api/v1/projects/{pid}/purge", headers=hdrs)
        assert purged.status_code == 200 and purged.json()["purged"] is True
