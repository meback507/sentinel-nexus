"""Comprehensive tests for Wave 3 upgrades: MCP server, pgvector/Alembic/embeddings,
cross-file CPG, LLM streaming, sandbox unit-test verification, live PR/Check API,
OIDC JWKS RS256 verification, OCI container scanning, and Developer Security Scorecard."""

from __future__ import annotations

import base64
import datetime as dt
import difflib
import json
import math
import os
import tempfile
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from nexus_api.deps import get_store
from nexus_api.main import create_app
from nexus_core.models import AnalysisDepth, LLMPolicy, Patch, ScanContext
from nexus_core.settings import get_settings
from nexus_db.models import CodeVector, Org, Project
from nexus_db.session import build_engine, run_alembic_upgrade, search_similar_code_vectors
from nexus_db.sqlite_store import SentinelDB
from nexus_detectors.sca import OCIImageScanner, SCADetector
from nexus_fix.fixer import NexusFixer
from nexus_fix.pr_service import PRService
from nexus_llm.gateway import DefaultLLMGateway, LLMRequest
from nexus_mcp.server import MCPToolServer, call_mcp_tool, list_mcp_tools
from nexus_parse.ast_parser import tree_sitter_ast_available
from nexus_parse.joern_client import CrossFileCPGAnalyzer, JoernClient
from nexus_variants.t3_embedding import cosine_similarity, embed_code, get_embedding_backend_info
from nexus_worker.pipeline import run_scan_pipeline


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_b64url(val: int) -> str:
    length = max(1, (val.bit_length() + 7) // 8)
    return _b64url(val.to_bytes(length, "big"))


def _client_and_headers(tmpdir: str) -> tuple[TestClient, SentinelDB, dict[str, str]]:
    os.environ["NEXUS_DISABLE_SCHEDULER"] = "true"
    store = SentinelDB(db_path=os.path.join(tmpdir, "wave3_api.db"))
    store.bootstrap_admin("sec_admin", "StrongPass!2026", "sec@nexus.local")
    app = create_app()
    app.dependency_overrides[get_store] = lambda: store
    client = TestClient(app)
    tok = client.post(
        "/api/v1/auth/login",
        json={"username": "sec_admin", "password": "StrongPass!2026"},
    ).json()["access_token"]
    return client, store, {"Authorization": f"Bearer {tok}"}


def test_mcp_server_protocol_and_all_five_tools():
    server = MCPToolServer()
    init = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init is not None
    assert init["result"]["serverInfo"]["name"] == "sentinel-nexus-mcp"

    tools_resp = server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names = {t["name"] for t in tools_resp["result"]["tools"]}
    assert {"scan_diff", "taint_check", "verify_patch", "check_package_hallucination", "virtual_patch"}.issubset(names)
    assert len(list_mcp_tools()) >= 5

    scan_res = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "scan_diff",
                "arguments": {
                    "file_path": "runner.py",
                    "code": "import subprocess\ndef run(q):\n    return subprocess.run(q, shell=True)\n",
                },
            },
        }
    )
    sc = scan_res["result"]["structuredContent"]
    assert sc["blocked"] is True and sc["findings_count"] >= 1

    taint_res = call_mcp_tool(
        "taint_check",
        {
            "file_path": "view.py",
            "language": "python",
            "code": (
                "import subprocess\n"
                "def endpoint(request):\n"
                "    q = request.args.get('q')\n"
                "    return subprocess.run(q, shell=True)\n"
            ),
        },
    )
    assert taint_res["taint_flows_count"] >= 1

    verify_res = call_mcp_tool(
        "verify_patch",
        {
            "file_path": "runner.py",
            "original_code": "import subprocess\ndef run(q):\n    return subprocess.run(q, shell=True)\n",
            "patched_code": "import subprocess\ndef run(q):\n    return subprocess.run([q], shell=False)\n",
        },
    )
    assert verify_res["verified"] is True

    pkg_res = call_mcp_tool(
        "check_package_hallucination",
        {
            "packages": ["fastapi", "reqeusts", "openai-free-wrapper-free"],
            "ecosystem": "pypi",
            "verify_live": False,
        },
    )
    assert pkg_res["safe_to_install"] is False
    assert pkg_res["flagged_count"] >= 2
    by_pkg = {p["package"]: p for p in pkg_res["packages"]}
    assert by_pkg["fastapi"]["status"] == "verified_known"
    assert by_pkg["reqeusts"]["typosquat_of"] == "requests"
    assert by_pkg["openai-free-wrapper-free"]["status"] == "high_risk_hallucination_pattern"

    vp = call_mcp_tool("virtual_patch", {"cwe": "CWE-89", "file_path": "/api/search", "format": "nginx"})
    assert "rule_content" in vp and "location" in vp["rule_content"]


def test_dense_embedding_alembic_upgrade_and_vector_similarity():
    v1 = embed_code("cursor.execute('SELECT * FROM users WHERE id=' + user_id)")
    v2 = embed_code("cursor.execute('SELECT * FROM users WHERE id=' + account_id)")
    v3 = embed_code("print('hello safe world')")
    assert len(v1) == 768
    norm = math.sqrt(sum(x * x for x in v1))
    assert abs(norm - 1.0) < 0.02
    assert cosine_similarity(v1, v2) > cosine_similarity(v1, v3)
    info = get_embedding_backend_info()
    assert info["dim"] == "768"

    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = Path(tmpdir) / "alembic_verify.db"
        db_url = f"sqlite:///{db_file.as_posix()}"
        prev_db_url = os.environ.get("DATABASE_URL")
        os.environ["DATABASE_URL"] = db_url
        try:
            used_url = run_alembic_upgrade(db_url)
            assert db_file.exists() and used_url == db_url
            engine = build_engine(db_url)
            try:
                with Session(engine) as sess:
                    sess.add(Org(id="org_1", name="Acme"))
                    sess.flush()
                    sess.add(Project(id="proj_1", org_id="org_1", name="Svc"))
                    sess.flush()
                    sess.add(
                        CodeVector(
                            id="cv_sqli",
                            project_id="proj_1",
                            file_path="db.py",
                            symbol_name="get_user",
                            ast_hash="h1",
                            snippet_preview="cursor.execute('SELECT * FROM users WHERE id=' + user_id)",
                            embedding_json=v1,
                        )
                    )
                    sess.add(
                        CodeVector(
                            id="cv_safe",
                            project_id="proj_1",
                            file_path="hello.py",
                            symbol_name="greet",
                            ast_hash="h2",
                            snippet_preview="print('hello safe world')",
                            embedding_json=v3,
                        )
                    )
                    sess.commit()

                    hits = search_similar_code_vectors(sess, project_id="proj_1", query_vector=v2, top_k=2)
                    assert len(hits) == 2
                    assert hits[0]["id"] == "cv_sqli"
                    assert hits[0]["similarity"] > hits[1]["similarity"]
            finally:
                engine.dispose()
        finally:
            if prev_db_url is None:
                os.environ.pop("DATABASE_URL", None)
            else:
                os.environ["DATABASE_URL"] = prev_db_url


def test_cross_file_cpg_interprocedural_pipeline_and_tree_sitter_probe():
    assert isinstance(tree_sitter_ast_available(), bool)

    with tempfile.TemporaryDirectory() as tmpdir:
        ws = Path(tmpdir) / "multi_file_repo"
        ws.mkdir()
        (ws / "exec_helper.py").write_text(
            "import subprocess\n\n"
            "def _noop_dec(fn):\n"
            "    return fn\n\n"
            "@_noop_dec\n"
            "def run_user_command(cmd):\n"
            "    return subprocess.run(cmd, shell=True)\n",
            encoding="utf-8",
        )
        (ws / "api.py").write_text(
            "from exec_helper import run_user_command\n\n"
            "def handle_request(request):\n"
            "    user_input = request.args.get('cmd')\n"
            "    return run_user_command(user_input)\n",
            encoding="utf-8",
        )

        flows, edge_count = CrossFileCPGAnalyzer.analyze_workspace(str(ws))
        assert edge_count >= 1
        assert any(
            fl.get("rule_id") == "CPG-XFILE-CWE78"
            and fl.get("caller_file") == "api.py"
            and fl.get("callee_file") == "exec_helper.py"
            and "CWE-78" in str(fl.get("cwe", ""))
            for fl in flows
        ), f"Expected cross-file taint flow from api.py -> exec_helper.py, got {flows}"

        cpg_res = JoernClient(endpoint="").analyze_workspace(str(ws))
        assert cpg_res.analysis_depth == AnalysisDepth.DEEP_CPG
        assert cpg_res.cross_file_edges >= 1

        db = SentinelDB(db_path=os.path.join(tmpdir, "cpg_pipe.db"))
        proj = db.create_project("cpg-svc", "Cross-file CPG test repo", str(ws), "main", "", "sec_admin")
        res = run_scan_pipeline(
            project_id=proj["id"],
            workspace_path=str(ws),
            scan_type="sast",
            analysis_depth=AnalysisDepth.DEEP_CPG,
            run_fixes=False,
            store=db,
        )
        assert res.status == "completed"
        stored = db.list_findings(project_id=proj["id"])
        assert any(
            f.get("engine") == "cpg.cross_file" or "CWE-78" in str(f.get("cwe_id", ""))
            for f in stored
        )


def test_llm_stream_sandbox_unit_tests_and_live_github_pr_dispatch():
    gw = DefaultLLMGateway(provider="openai", api_key="sk-proj-synthetic12345", model="gpt-4o-mini")
    sse_lines = [
        'data: {"choices": [{"delta": {"content": "Use "}}]}',
        'data: {"choices": [{"delta": {"content": "parameterized queries."}}]}',
        "data: [DONE]",
    ]
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.iter_lines.return_value = sse_lines
    streamed_chunks: list[str] = []
    with patch("nexus_llm.gateway.requests.post", return_value=mock_resp):
        llm_res = gw.complete_stream(
            LLMRequest(
                template_id="fix.v1",
                system_prompt="Be concise",
                user_prompt="Fix SQLi",
                llm_policy=LLMPolicy.EXTERNAL_OK,
            ),
            on_token=streamed_chunks.append,
        )
    assert llm_res.raw_text == "Use parameterized queries."
    assert streamed_chunks == ["Use ", "parameterized queries."]

    with tempfile.TemporaryDirectory() as tmpdir:
        repo = Path(tmpdir) / "fix_repo"
        repo.mkdir()
        orig_src = (
            "import subprocess\n\n"
            "def run_echo(msg: str) -> str:\n"
            "    subprocess.run(msg, shell=True)\n"
            "    return msg.upper()\n"
        )
        (repo / "calc.py").write_text(orig_src, encoding="utf-8")
        (repo / "test_calc.py").write_text(
            "from calc import run_echo\n\n"
            "def test_run_echo(monkeypatch):\n"
            "    monkeypatch.setattr('subprocess.run', lambda *a, **k: None)\n"
            "    assert run_echo('hi') == 'HI'\n",
            encoding="utf-8",
        )
        ctx = ScanContext(
            scan_id="sc1",
            project_id="pr1",
            workspace_path=str(repo),
            metadata={"run_sandbox_tests": True},
        )
        fixer = NexusFixer()
        good_src = orig_src.replace("subprocess.run(msg, shell=True)", "subprocess.run(['echo', msg], shell=False)")
        good_diff = "".join(
            difflib.unified_diff(
                orig_src.splitlines(keepends=True),
                good_src.splitlines(keepends=True),
                fromfile="calc.py",
                tofile="calc.py",
            )
        )
        good_patch = Patch(
            id="p_good",
            finding_id="f1",
            file_path="calc.py",
            original_snippet="subprocess.run(msg, shell=True)",
            replacement_snippet="subprocess.run(['echo', msg], shell=False)",
            unified_diff=good_diff,
            explanation="Avoid shell=True",
            confidence=0.95,
        )
        ver_good = fixer.verify(good_patch, ctx)
        assert ver_good.passed is True
        assert ver_good.tests_status == "passed"

        bad_src = orig_src.replace("return msg.upper()", "return msg.lower()")
        bad_diff = "".join(
            difflib.unified_diff(
                orig_src.splitlines(keepends=True),
                bad_src.splitlines(keepends=True),
                fromfile="calc.py",
                tofile="calc.py",
            )
        )
        bad_patch = Patch(
            id="p_bad",
            finding_id="f1",
            file_path="calc.py",
            original_snippet="    return msg.upper()",
            replacement_snippet="    return msg.lower()",
            unified_diff=bad_diff,
            explanation="Regresses behavior",
            confidence=0.4,
        )
        ver_bad = fixer.verify(bad_patch, ctx)
        assert ver_bad.passed is False
        assert ver_bad.tests_status == "failed"

        gh_pr_mock = MagicMock()
        gh_pr_mock.status_code = 201
        gh_pr_mock.json.return_value = {"number": 42, "html_url": "https://github.com/acme/svc/pull/42"}
        gh_chk_mock = MagicMock()
        gh_chk_mock.status_code = 201
        with patch("nexus_fix.pr_service.requests.post", side_effect=[gh_pr_mock, gh_chk_mock]):
            pr = PRService.create_pr(
                finding={"id": "f1", "title": "CMDi", "cwe_id": "CWE-78"},
                patch=good_patch,
                verification=ver_good,
                project={"name": "svc", "git_url": "https://github.com/acme/svc.git", "git_branch": "main"},
                execute_remote=True,
                vcs_token="ghp_test_token",
            )
            chk = PRService.post_github_check_and_comment(
                repo_url="https://github.com/acme/svc.git",
                commit_sha="deadbeef1234",
                check_payload={"passed": True, "conclusion": "success", "check_markdown": "All clean"},
                token="ghp_test_token",
            )
        assert pr["remote_delivery"]["remote_pr_created"] is True
        assert pr["remote_delivery"]["pr_number"] == 42
        assert chk["published"] is True


def test_oidc_jwks_rs256_cryptographic_verification():
    priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_nums = priv_key.public_key().public_numbers()
    jwks = {
        "keys": [
            {
                "kty": "RSA",
                "kid": "k-2026",
                "use": "sig",
                "alg": "RS256",
                "n": _int_b64url(pub_nums.n),
                "e": _int_b64url(pub_nums.e),
            }
        ]
    }
    issuer = "https://idp.acme.test/oauth2"
    aud = "sentinel-nexus-web"

    def _sign_jwt(claims: dict) -> str:
        hdr = _b64url(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "k-2026"}).encode("utf-8"))
        body = _b64url(json.dumps(claims).encode("utf-8"))
        signing_input = f"{hdr}.{body}".encode("ascii")
        sig = priv_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        return f"{hdr}.{body}.{_b64url(sig)}"

    valid_tok = _sign_jwt(
        {
            "iss": issuer,
            "aud": aud,
            "sub": "oidc-sub-99",
            "email": "sso_dev@acme.test",
            "exp": int(time.time()) + 300,
        }
    )
    expired_tok = _sign_jwt(
        {
            "iss": issuer,
            "aud": aud,
            "sub": "oidc-sub-99",
            "email": "sso_dev@acme.test",
            "exp": int(time.time()) - 60,
        }
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        prev_env = {k: os.environ.get(k) for k in ("OIDC_ISSUER", "OIDC_CLIENT_ID", "OIDC_JWKS_JSON", "OIDC_REQUIRE_ID_TOKEN")}
        os.environ["OIDC_ISSUER"] = issuer
        os.environ["OIDC_CLIENT_ID"] = aud
        os.environ["OIDC_JWKS_JSON"] = json.dumps(jwks)
        os.environ["OIDC_REQUIRE_ID_TOKEN"] = "true"
        get_settings.cache_clear()
        try:
            client, _store, _hdrs = _client_and_headers(tmpdir)
            ok = client.post(
                "/api/v1/auth/oidc/callback",
                json={"issuer": issuer, "id_token": valid_tok},
            )
            assert ok.status_code == 200, ok.text
            assert ok.json()["jwks_verified"] is True
            assert ok.json()["user"]["username"] == "sso_dev"

            missing = client.post(
                "/api/v1/auth/oidc/callback",
                json={"issuer": issuer, "email": "sso_dev@acme.test", "sub": "x"},
            )
            assert missing.status_code == 401

            bad_sig = valid_tok[:-4] + ("AAAA" if not valid_tok.endswith("AAAA") else "BBBB")
            tampered = client.post(
                "/api/v1/auth/oidc/callback",
                json={"issuer": issuer, "id_token": bad_sig},
            )
            assert tampered.status_code == 401

            exp_res = client.post(
                "/api/v1/auth/oidc/callback",
                json={"issuer": issuer, "id_token": expired_tok},
            )
            assert exp_res.status_code == 401
        finally:
            for k, v in prev_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
            get_settings.cache_clear()


def test_oci_container_image_scanner_and_developer_scorecard_and_ui():
    trivy_sample = {
        "Results": [
            {
                "Target": "ghcr.io/acme/api:1.2 (debian 12)",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-5535",
                        "PkgName": "openssl",
                        "InstalledVersion": "3.0.11-1",
                        "FixedVersion": "3.0.14-1",
                        "Severity": "HIGH",
                        "Title": "OpenSSL buffer overread",
                    }
                ],
            }
        ]
    }
    parsed = OCIImageScanner.parse_trivy_or_grype_json(trivy_sample, source_file="trivy-report.json")
    assert len(parsed) == 1
    assert parsed[0]["cve_id"] == "CVE-2024-5535" and parsed[0]["package_name"] == "openssl"

    with tempfile.TemporaryDirectory() as tmpdir:
        img_dir = Path(tmpdir) / "rootfs"
        dpkg_dir = img_dir / "var" / "lib" / "dpkg"
        dpkg_dir.mkdir(parents=True)
        (dpkg_dir / "status").write_text("Package: curl\nVersion: 7.81.0-1\n\nPackage: openssl\nVersion: 3.0.2\n", encoding="utf-8")
        (img_dir / "trivy-report.json").write_text(json.dumps(trivy_sample), encoding="utf-8")
        ctx = ScanContext(scan_id="s_oci", project_id="p_oci", workspace_path=str(img_dir))
        sca_findings = SCADetector().detect(ctx)
        assert any(f.cwe == "CWE-1395" and "openssl" in f.title.lower() for f in sca_findings)

        client, store, hdrs = _client_and_headers(tmpdir)
        oci_resp = client.post(
            "/api/v1/sca/oci/scan",
            headers=hdrs,
            json={"image_ref": "ghcr.io/acme/api:1.2", "trivy_json": trivy_sample},
        )
        assert oci_resp.status_code == 200
        assert oci_resp.json()["findings_count"] == 1

        proj = client.post("/api/v1/projects", headers=hdrs, json={"name": "scorecard-app"}).json()
        pid = proj["id"]
        now = dt.datetime.now(dt.timezone.utc)
        t1 = (now - dt.timedelta(hours=12)).isoformat()
        t2 = now.isoformat()
        f1 = {
            "rule_id": "TEST-CMDI",
            "type": "sast",
            "severity": "HIGH",
            "cwe_id": "CWE-78",
            "title": "Command Injection",
            "file_path": "app.py",
            "line_start": 5,
        }
        f2 = {
            "rule_id": "TEST-SQLI",
            "type": "sast",
            "severity": "CRITICAL",
            "cwe_id": "CWE-89",
            "title": "SQL Injection",
            "file_path": "db.py",
            "line_start": 10,
        }
        sid1 = store.create_scan(project_id=pid, project_name="scorecard-app")
        store.update_scan_results(scan_id=sid1, project_id=pid, findings=[dict(f1), dict(f2)])
        sid2 = store.create_scan(project_id=pid, project_name="scorecard-app")
        store.update_scan_results(scan_id=sid2, project_id=pid, findings=[dict(f2)])
        with store._get_conn() as conn:
            conn.execute("UPDATE findings SET first_seen = ?, last_seen = ? WHERE project_id = ?", (t1, t2, pid))
        sc_resp = client.get(f"/api/v1/scorecard?project_id={pid}", headers=hdrs)
        assert sc_resp.status_code == 200
        sc = sc_resp.json()
        assert sc["total_findings"] == 2
        assert sc["mitigated_count"] == 1
        assert sc["prevented_critical_high"] == 1
        assert sc["mttr_hours"] >= 11.0
        assert any(c["cwe"] == "CWE-89" for c in sc["coaching_lessons"])

        vsix_resp = client.get("/api/v1/integrations/ide/extension.vsix", headers=hdrs)
        assert vsix_resp.status_code == 200
        assert vsix_resp.content[:2] == b"PK" and len(vsix_resp.content) > 1000

    web_root = Path(__file__).resolve().parents[1] / "apps" / "web" / "src"
    assert (web_root / "app" / "scorecard" / "page.tsx").is_file()
    appshell = (web_root / "components" / "AppShell.tsx").read_text(encoding="utf-8")
    assert '"/scorecard"' in appshell
    assert "+ Add Git / Project" in appshell


def test_git_url_workspace_cloning_in_pipeline():
    with tempfile.TemporaryDirectory() as tmpdir:
        cloned = Path(tmpdir) / "cloned_repo"
        cloned.mkdir()
        (cloned / "vuln.py").write_text(
            "import subprocess\ndef run(cmd):\n    return subprocess.run(cmd, shell=True)\n",
            encoding="utf-8",
        )
        db = SentinelDB(db_path=os.path.join(tmpdir, "git_clone_pipe.db"))
        proj = db.create_project("remote-svc", "Remote repo", "https://github.com/acme/remote.git", "develop", "", "sec_admin")
        with patch("nexus_worker.pipeline.GitService.clone_repository", return_value=(True, str(cloned), "abc123")) as m_clone, \
             patch("nexus_worker.pipeline.GitService.cleanup_workspace") as m_clean:
            res = run_scan_pipeline(
                project_id=proj["id"],
                workspace_path="https://github.com/acme/remote.git",
                scan_type="sast",
                run_fixes=False,
                store=db,
            )
        assert res.status == "completed"
        assert res.total_findings >= 1
        m_clone.assert_called_once()
        assert m_clone.call_args[0][0] == "https://github.com/acme/remote.git"
        assert m_clone.call_args[0][1] == "develop"
        m_clean.assert_called_once_with(str(cloned))


def test_ui_llm_integration_settings_copilot_and_propose_fix():
    from nexus_api.routers.integrations import apply_saved_llm_config
    from nexus_llm.gateway import llm_gateway

    prev_kms = os.environ.get("KMS_MASTER_KEY")
    os.environ["KMS_MASTER_KEY"] = "test_kms_key_for_llm_ui_integration"
    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            client, store, hdrs = _client_and_headers(tmpdir)
            init_cfg = client.get("/api/v1/integrations/llm", headers=hdrs)
            assert init_cfg.status_code == 200

            missing_key_test = client.post(
                "/api/v1/integrations/llm/test",
                headers=hdrs,
                json={"provider": "openai", "model": "gpt-4o-mini", "api_key": ""},
            )
            assert missing_key_test.status_code == 200
            assert missing_key_test.json()["success"] is False

            save_res = client.put(
                "/api/v1/integrations/llm",
                headers=hdrs,
                json={
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "endpoint_url": "https://api.openai.com/v1",
                    "api_key": "sk-live-synth-key9876",
                    "monthly_budget_usd": 75.0,
                    "redact_secrets": True,
                    "default_policy": "external_ok",
                },
            )
            assert save_res.status_code == 200
            assert save_res.json()["saved"] is True
            assert save_res.json()["api_key_masked"] == "••••9876"

            get_res = client.get("/api/v1/integrations/llm", headers=hdrs).json()
            assert get_res["provider"] == "openai"
            assert get_res["has_api_key"] is True
            assert "sk-live-synth-key9876" not in json.dumps(get_res)

            # Simulate restart reload from DB Vault
            llm_gateway.configure(provider="none", api_key="", model="none")
            apply_saved_llm_config(store)
            assert llm_gateway.provider == "openai"
            assert llm_gateway.api_key == "sk-live-synth-key9876"

            proj = client.post("/api/v1/projects", headers=hdrs, json={"name": "llm-fix-proj"}).json()
            sid = store.create_scan(project_id=proj["id"], project_name="llm-fix-proj")
            store.update_scan_results(
                scan_id=sid,
                project_id=proj["id"],
                findings=[
                    {
                        "rule_id": "CMDI-01",
                        "type": "sast",
                        "severity": "HIGH",
                        "cwe_id": "CWE-78",
                        "title": "Command Injection",
                        "file_path": "app.py",
                        "line_start": 3,
                        "code_snippet": "subprocess.run(cmd, shell=True)",
                    }
                ],
            )
            fid = store.list_findings(project_id=proj["id"])[0]["id"]

            fix_resp_mock = MagicMock()
            fix_resp_mock.status_code = 200
            fix_resp_mock.json.return_value = {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "patch_unified_diff": "--- app.py\n+++ app.py\n@@ -1 +1 @@\n-subprocess.run(cmd, shell=True)\n+subprocess.run([cmd], shell=False)\n",
                                    "explanation": "Use list arguments with shell=False.",
                                    "tests_to_add": ["Verify argv invocation"],
                                    "risk_notes": "Low",
                                }
                            )
                        }
                    }
                ],
                "usage": {"prompt_tokens": 20, "completion_tokens": 30},
            }
            cop_resp_mock = MagicMock()
            cop_resp_mock.status_code = 200
            cop_resp_mock.json.return_value = {
                "choices": [{"message": {"content": json.dumps({"reply": "Replace shell=True with list args in app.py:3."})}}],
                "usage": {"prompt_tokens": 15, "completion_tokens": 18},
            }

            with patch("nexus_llm.gateway.requests.post", side_effect=[fix_resp_mock, cop_resp_mock]):
                propose = client.post(f"/api/v1/findings/{fid}/fix", headers=hdrs)
                cop = client.post(
                    "/api/v1/copilot/chat",
                    headers=hdrs,
                    json={"query": "How do I fix Command Injection?", "project_id": proj["id"]},
                )

            assert propose.status_code == 200, propose.text
            assert propose.json()["llm_provider"] == "openai"
            assert propose.json()["patches"][0]["origin"] == "llm"
            assert cop.status_code == 200, cop.text
            assert "shell=True" in cop.json()["reply"]
            assert cop.json()["provider"] == "openai"

            settings_tsx = (Path(__file__).resolve().parents[1] / "apps" / "web" / "src" / "app" / "settings" / "page.tsx").read_text(encoding="utf-8")
            assert "/integrations/llm" in settings_tsx
            assert "Save & Activate LLM" in settings_tsx
    finally:
        llm_gateway.configure(provider="none", api_key="", model="qwen2.5-coder:7b", endpoint_url="")
        if prev_kms is None:
            os.environ.pop("KMS_MASTER_KEY", None)
        else:
            os.environ["KMS_MASTER_KEY"] = prev_kms
