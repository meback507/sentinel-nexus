"""Wave 5 integration tests: MLflow/MinIO sync, Embedding fine-tune, Auto-Retrain, Policy-as-Code, Waivers, SLA Digest, Webhook auto-scan, CLI --diff, K8s Admission, and SAML Metadata."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from typer.testing import CliRunner


def _make_isolated_client(tmp_path: Path, name: str = "wave5.db"):
    from nexus_api.deps import get_store
    from nexus_api.main import create_app
    from nexus_db.sqlite_store import SentinelDB

    store = SentinelDB(str(tmp_path / name))
    store.bootstrap_admin("wave5admin", "StrongPassword!123", "wave5admin@nexus.local")
    app = create_app()
    app.dependency_overrides[get_store] = lambda: store
    client = TestClient(app)
    tok = client.post(
        "/api/v1/auth/login",
        json={"username": "wave5admin", "password": "StrongPassword!123"},
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {tok}"}
    return client, store, headers


def test_mlflow_minio_sync_embedding_finetune_and_auto_retrain(tmp_path, monkeypatch):
    monkeypatch.setenv("NEXUS_DISABLE_SCHEDULER", "true")
    monkeypatch.setenv("MLFLOW_TRACKING_URI", "http://mlflow.local:5000")
    monkeypatch.setenv("S3_ENDPOINT", "http://minio.local:9000")
    monkeypatch.setenv("S3_ACCESS_KEY", "nexusminio")
    monkeypatch.setenv("S3_SECRET_KEY", "nexussecret")
    monkeypatch.setenv("S3_BUCKET", "nexus-models")
    monkeypatch.setenv("NEXUS_ARTIFACT_DIR", str(tmp_path / "artifacts"))

    from nexus_ml.registry import ModelRegistryService
    from nexus_ml.trainer import TrainingJobService
    from nexus_worker.scheduler import scan_scheduler

    client, store, headers = _make_isolated_client(tmp_path, "wave5_ml.db")
    monkeypatch.setattr("nexus_worker.scheduler.db", store)

    proj = store.create_project(name="payments-ml")
    scan_id = store.create_scan(proj["id"], proj["name"], "full")
    root_f = store.create_finding(
        {
            "id": "F-ROOT-EMB-1",
            "project_id": proj["id"],
            "scan_id": scan_id,
            "type": "sast",
            "title": "SQL Injection",
            "severity": "HIGH",
            "file_path": "db.py",
            "line_start": 10,
            "line_end": 12,
            "cwe_id": "CWE-89",
        }
    )
    for idx in range(12):
        confirmed = idx % 2 == 0
        vrec = store.save_variant(
            root_finding_id=root_f["id"],
            project_id=proj["id"],
            file_path=f"svc_{idx}.py",
            start_line=5,
            end_line=8,
            match_tier="embedding",
            similarity=0.88 if confirmed else 0.42,
        )
        store.confirm_variant(vrec["id"], confirmed=confirmed, reviewer_id="wave5admin")

    def _mock_post(url, *args, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        if "experiments/create" in url:
            resp.json.return_value = {"experiment_id": "exp-99"}
        elif "runs/create" in url:
            resp.json.return_value = {"run": {"info": {"run_id": "run-wave5-123"}}}
        else:
            resp.json.return_value = {}
        return resp

    def _mock_get(url, *args, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"experiment": {"experiment_id": "exp-99"}}
        return resp

    def _mock_put(url, *args, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        return resp

    with patch("nexus_ml.artifact_sync.requests.get", side_effect=_mock_get), patch(
        "nexus_ml.artifact_sync.requests.post", side_effect=_mock_post
    ), patch("nexus_ml.artifact_sync.requests.put", side_effect=_mock_put):
        trainer = TrainingJobService(artifact_dir=str(tmp_path / "artifacts"))
        reg = ModelRegistryService()
        emb_res = trainer.run_embedding_finetune_job(store, reg)
        assert emb_res["status"] == "trained_shadow"
        assert emb_res["model_name"] == "code_embedding_adapter"
        assert emb_res["artifact_uri"].startswith("s3://nexus-models/models/code_embedding_adapter/")
        assert emb_res["sync"]["s3"]["s3_synced"] is True
        assert emb_res["sync"]["mlflow"]["mlflow_synced"] is True
        assert emb_res["metrics"]["separation_margin"] > 0.3

    sched_res = client.put(
        "/api/v1/models/retrain/schedule", json={"enabled": True, "interval_hours": 12}, headers=headers
    )
    assert sched_res.status_code == 200
    assert sched_res.json()["enabled"] is True
    assert sched_res.json()["interval_hours"] == 12

    scan_scheduler.retrain_config["next_run"] = (
        dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5)
    ).isoformat()
    with patch("nexus_ml.artifact_sync.requests.get", side_effect=_mock_get), patch(
        "nexus_ml.artifact_sync.requests.post", side_effect=_mock_post
    ), patch("nexus_ml.artifact_sync.requests.put", side_effect=_mock_put):
        retrain_resp = client.post("/api/v1/models/retrain", headers=headers)
        assert retrain_resp.status_code == 200
        assert "embedding_job" in retrain_resp.json()
        assert scan_scheduler.tick_once() >= 1

    ml_stat = client.get("/api/v1/models/mlflow-status", headers=headers)
    assert ml_stat.status_code == 200
    assert ml_stat.json()["mlflow_tracking_uri"] == "http://mlflow.local:5000"


def test_policy_as_code_time_bound_waivers_and_sla_digest(tmp_path, monkeypatch):
    monkeypatch.setenv("NEXUS_DISABLE_SCHEDULER", "true")
    client, store, headers = _make_isolated_client(tmp_path, "wave5_policy.db")

    proj_resp = client.post("/api/v1/projects", json={"name": "billing-core", "exposure": "internet"}, headers=headers)
    pid = proj_resp.json()["id"]
    sid = store.create_scan(pid, "billing-core", "full")
    old_seen = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=10)).isoformat()

    store.create_finding(
        {
            "id": "F-POL-1",
            "project_id": pid,
            "scan_id": sid,
            "type": "sast",
            "rule_id": "SAST-CWE89",
            "title": "Reachable SQL Injection",
            "severity": "HIGH",
            "cwe_id": "CWE-89",
            "file_path": "orders.py",
            "line_start": 42,
            "sla_days": 5,
            "first_seen": old_seen,
        }
    )
    store.update_finding_reachability("F-POL-1", "REACHABLE", 82.0, "CRITICAL_PATCH")

    store.create_finding(
        {
            "id": "F-RES-1",
            "project_id": pid,
            "scan_id": sid,
            "type": "sast",
            "rule_id": "SAST-CWE79",
            "title": "Resolved XSS",
            "severity": "MEDIUM",
            "status": "resolved",
            "file_path": "view.py",
            "line_start": 8,
            "first_seen": old_seen,
        }
    )

    yaml_policy = """
version: "1.0"
policy:
  fail_on_cisa_kev: true
  fail_on_secrets: true
  max_critical: 0
  max_high: 5
  max_act_now: 0
  block_reachable_cwes: ["CWE-89", "CWE-78"]
  blocked_licenses: ["GPL-3.0"]
  require_threatgate_seal: false
"""
    put_pol = client.put("/api/v1/policy", json={"project_id": pid, "yaml_text": yaml_policy}, headers=headers)
    assert put_pol.status_code == 200

    # Without waiver -> blocked on REACHABLE CWE-89
    eval_fail = client.post("/api/v1/policy/evaluate", json={"project_id": pid}, headers=headers)
    assert eval_fail.status_code == 200
    assert eval_fail.json()["passed"] is False
    assert any("CWE-89" in r for r in eval_fail.json()["reasons"])

    # Create expired waiver -> still blocked
    past_iso = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)).isoformat()
    client.post(
        "/api/v1/waivers",
        json={"project_id": pid, "finding_id": "F-POL-1", "reason": "Expired test", "expires_at": past_iso},
        headers=headers,
    )
    eval_still_fail = client.post("/api/v1/policy/evaluate", json={"project_id": pid}, headers=headers)
    assert eval_still_fail.json()["passed"] is False

    # Issue valid 14d waiver -> gate passes with waived_count == 1
    w_resp = client.post(
        "/api/v1/waivers",
        json={"project_id": pid, "finding_id": "F-POL-1", "reason": "Sprint remediation", "expires_days": 14},
        headers=headers,
    )
    assert w_resp.status_code == 201
    wid = w_resp.json()["id"]
    eval_pass = client.post("/api/v1/policy/evaluate", json={"project_id": pid}, headers=headers)
    assert eval_pass.json()["passed"] is True
    assert eval_pass.json()["waived_count"] == 1

    # Revoke waiver -> blocked again
    assert client.delete(f"/api/v1/waivers/{wid}", headers=headers).status_code == 200
    assert client.post("/api/v1/policy/evaluate", json={"project_id": pid}, headers=headers).json()["passed"] is False

    # SLA & MTTR Digest
    dig = client.get(f"/api/v1/reports/sla-digest?project_id={pid}", headers=headers)
    assert dig.status_code == 200
    djson = dig.json()
    assert djson["overdue_sla_count"] == 1
    assert djson["avg_mttr_hours"] > 0.0
    disp = client.post(f"/api/v1/reports/sla-digest/dispatch?project_id={pid}", headers=headers)
    assert disp.status_code == 200
    assert "digest" in disp.json()


def test_webhook_auto_scan_cli_diff_k8s_admission_and_saml_metadata(tmp_path, monkeypatch):
    monkeypatch.setenv("NEXUS_DISABLE_SCHEDULER", "true")
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "gh-wave5-secret")
    monkeypatch.setenv("K8S_ADMISSION_TOKEN", "k8s-adm-secret")

    from nexus_cli.main import app as cli_app

    client, _store, headers = _make_isolated_client(tmp_path, "wave5_ops.db")

    # 1. GitHub Webhook auto-discovery + auto-scan trigger
    repo_ws = tmp_path / "auto_repo"
    repo_ws.mkdir()
    (repo_ws / "app.py").write_text("print('clean')\n", encoding="utf-8")
    wh_payload = json.dumps(
        {
            "ref": "refs/heads/main",
            "after": "deadbeef123",
            "repository": {"name": "auto-service", "clone_url": str(repo_ws), "default_branch": "main"},
            "commits": [{"modified": ["app.py"]}],
        }
    ).encode("utf-8")
    wh_sig = "sha256=" + hmac.new(b"gh-wave5-secret", wh_payload, hashlib.sha256).hexdigest()
    wh_resp = client.post(
        "/api/v1/integrations/webhooks/inbound/github",
        content=wh_payload,
        headers={
            "Content-Type": "application/json",
            "X-Hub-Signature-256": wh_sig,
            "X-GitHub-Delivery": "deliv-wave5-1",
            "X-Nexus-Timestamp": str(dt.datetime.now(dt.timezone.utc).timestamp()),
        },
    )
    assert wh_resp.status_code == 200
    wh_data = wh_resp.json()
    assert wh_data["auto_registered"] is True
    assert wh_data["scan_triggered"] is True
    assert wh_data["scan_id"]

    # 2. CLI --diff baseline gating on real temp git repo
    git_repo = tmp_path / "cli_diff_repo"
    git_repo.mkdir()
    subprocess.run(["git", "init"], cwd=git_repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "dev@nexus.local"], cwd=git_repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Dev"], cwd=git_repo, check=True, capture_output=True)
    (git_repo / "legacy.py").write_text("import sqlite3\ncursor.execute('SELECT * FROM u WHERE id=' + uid)\n", encoding="utf-8")
    subprocess.run(["git", "add", "legacy.py"], cwd=git_repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "base"], cwd=git_repo, check=True, capture_output=True)
    (git_repo / "new_feature.py").write_text(
        "import subprocess\ndef run(user_cmd):\n    return subprocess.check_output(user_cmd, shell=True)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "new_feature.py"], cwd=git_repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "add feature"], cwd=git_repo, check=True, capture_output=True)

    runner = CliRunner()
    cli_res = runner.invoke(
        cli_app,
        ["scan", str(git_repo), "--diff", "HEAD~1", "--fail-on", "HIGH", "--format", "json"],
    )
    assert cli_res.exit_code == 1
    parsed_cli = json.loads(cli_res.stdout)
    assert parsed_cli["changed_files"] == ["new_feature.py"]
    assert parsed_cli["threshold_failed"] is True
    assert all(f["file_path"] == "new_feature.py" for f in parsed_cli["findings"])

    # 3. Kubernetes ValidatingAdmissionWebhook endpoint
    bad_adm = client.post(
        "/api/v1/runtime/k8s/admission",
        headers={"X-Nexus-Admission-Token": "k8s-adm-secret"},
        json={
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "pod-bad-1",
                "object": {"metadata": {}, "spec": {"containers": [{"name": "api", "image": "log4j-demo:2.14.0"}]}},
            },
        },
    )
    assert bad_adm.status_code == 200
    assert bad_adm.json()["response"]["allowed"] is False

    good_adm = client.post(
        "/api/v1/runtime/k8s/admission",
        headers=headers,
        json={
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "pod-good-1",
                "object": {"metadata": {}, "spec": {"containers": [{"name": "web", "image": "nginx:1.27-alpine"}]}},
            },
        },
    )
    assert good_adm.status_code == 200
    assert good_adm.json()["response"]["allowed"] is True

    # 4. SAML IdP XML Metadata Auto-Import
    priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp.okta-test.local")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(priv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .sign(priv_key, hashes.SHA256())
    )
    cert_der_b64 = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii")
    metadata_xml = f"""
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.okta-test.local/app/sentinel">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_der_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.okta-test.local/sso/saml"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>
"""
    xxe_resp = client.post(
        "/api/v1/auth/saml/metadata",
        json={"metadata_xml": "<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><EntityDescriptor/>"},
        headers=headers,
    )
    assert xxe_resp.status_code == 400

    imp_resp = client.post("/api/v1/auth/saml/metadata", json={"metadata_xml": metadata_xml}, headers=headers)
    assert imp_resp.status_code == 200
    assert imp_resp.json()["entity_id"] == "https://idp.okta-test.local/app/sentinel"
    assert imp_resp.json()["has_cert"] is True

    cfg_resp = client.get("/api/v1/auth/saml/config")
    assert cfg_resp.status_code == 200
    assert cfg_resp.json()["enabled"] is True
    assert cfg_resp.json()["sso_url"] == "https://idp.okta-test.local/sso/saml"

    # 5. Confirm compiled UI static routes exist for all Wave 5 panels
    web_out = Path(__file__).resolve().parents[1] / "apps" / "web" / "out"
    for route in ("models", "compliance", "integrations", "settings", "login", "projects", "findings"):
        assert (web_out / route / "index.html").is_file(), f"Missing built UI route: /{route}"
