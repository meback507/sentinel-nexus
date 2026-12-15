"""Wave 6 integration tests: WebAuthn Passkeys, SCIM 2.0 Group RBAC Sync, Authenticated HAR & DOM DAST, Sigstore Cosign & DSSE SLSA+VEX Attestations, Cross-Repo Campaign Orchestrator, Falco eBPF DaemonSet telemetry, and IDE Trust Score / Pre-Push Guard."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient


def _isolated_client(tmp_path: Path, name: str = "wave6.db"):
    from nexus_api.deps import get_store
    from nexus_api.main import create_app
    from nexus_db.sqlite_store import SentinelDB

    store = SentinelDB(str(tmp_path / name))
    store.bootstrap_admin("w6admin", "StrongPassword!123", "w6admin@nexus.local")
    app = create_app()
    app.dependency_overrides[get_store] = lambda: store
    client = TestClient(app)
    tok = client.post(
        "/api/v1/auth/login",
        json={"username": "w6admin", "password": "StrongPassword!123"},
    ).json()["access_token"]
    return client, store, {"Authorization": f"Bearer {tok}"}


def test_webauthn_passkeys_and_scim_group_rbac_sync(tmp_path, monkeypatch):
    monkeypatch.setenv("NEXUS_DISABLE_SCHEDULER", "true")
    monkeypatch.setenv("SCIM_BEARER_TOKEN", "scim-sync-secret-2026")
    client, store, headers = _isolated_client(tmp_path, "wave6_auth.db")

    # 1. WebAuthn / FIDO2 Passkey registration + signed challenge authentication
    begin_reg = client.post("/api/v1/auth/passkeys/register/begin", json={"label": "YubiKey 5C"}, headers=headers)
    assert begin_reg.status_code == 200
    reg_data = begin_reg.json()

    priv = ec.generate_private_key(ec.SECP256R1())
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    fin_reg = client.post(
        "/api/v1/auth/passkeys/register/finish",
        json={
            "challenge_id": reg_data["challenge_id"],
            "credential_id": "cred-yubi-001",
            "label": "YubiKey 5C",
            "public_key_pem": pub_pem,
        },
        headers=headers,
    )
    assert fin_reg.status_code == 201
    pk_id = fin_reg.json()["id"]
    assert len(client.get("/api/v1/auth/passkeys", headers=headers).json()) == 1

    # Authenticate via registered Passkey
    begin_auth = client.post("/api/v1/auth/passkeys/authenticate/begin", json={"username": "w6admin"})
    assert begin_auth.status_code == 200
    auth_ch = begin_auth.json()
    challenge_str = auth_ch["publicKey"]["challenge"]
    client_json = json.dumps({"type": "webauthn.get", "challenge": challenge_str, "origin": "http://localhost"}).encode("utf-8")
    # 37 bytes minimal authenticatorData (rpIdHash 32 + flags 1 + signCount BE 4)
    auth_data = (b"\x01" * 32) + b"\x05" + (1).to_bytes(4, "big")
    signed_bytes = auth_data + hashlib.sha256(client_json).digest()
    sig = priv.sign(signed_bytes, ec.ECDSA(hashes.SHA256()))

    def _b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    fin_auth = client.post(
        "/api/v1/auth/passkeys/authenticate/finish",
        json={
            "challenge_id": auth_ch["challenge_id"],
            "credential_id": "cred-yubi-001",
            "signature_b64url": _b64u(sig),
            "client_data_b64url": _b64u(client_json),
            "authenticator_data_b64url": _b64u(auth_data),
        },
    )
    assert fin_auth.status_code == 200
    assert fin_auth.json()["passkey_verified"] is True
    assert fin_auth.json()["access_token"]

    assert client.delete(f"/api/v1/auth/passkeys/{pk_id}", headers=headers).status_code == 200

    # 2. SCIM 2.0 Users & Group -> Role + Project RBAC Sync
    proj = store.create_project(name="payments-scim")
    scim_hdr = {"Authorization": "Bearer scim-sync-secret-2026"}
    u_resp = client.post(
        "/api/v1/auth/scim/v2/Users",
        json={"userName": "alice", "emails": [{"value": "alice@company.com"}], "role": "developer"},
        headers=scim_hdr,
    )
    assert u_resp.status_code == 201
    g_resp = client.post(
        "/api/v1/auth/scim/v2/Groups",
        json={
            "displayName": "appsec-reviewers",
            "mappedRole": "secops",
            "projectIds": [proj["id"]],
            "members": [{"email": "alice@company.com"}, {"email": "bob@company.com"}],
        },
        headers=scim_hdr,
    )
    assert g_resp.status_code == 201
    assert g_resp.json()["mapped_role"] == "secops"
    alice = store.get_user_by_email("alice@company.com")
    assert alice["role"] == "secops"
    assert proj["id"] in store.get_user_assigned_projects(alice["id"])
    assert client.get("/api/v1/auth/scim/v2/Groups", headers=scim_hdr).json()["totalResults"] >= 1


def test_har_dom_dast_cosign_slsa_vex_and_admission_gate(tmp_path, monkeypatch):
    monkeypatch.setenv("NEXUS_DISABLE_SCHEDULER", "true")
    client, store, headers = _isolated_client(tmp_path, "wave6_sc.db")

    # 1. Authenticated HAR Replay + DOM DAST Probe
    har_payload = {
        "log": {
            "entries": [
                {
                    "request": {"method": "GET", "url": "https://api.example.com/v1/orders/42?account_id=99", "headers": []},
                    "response": {"status": 200, "headers": [{"name": "Set-Cookie", "value": "session=xyz"}]},
                },
                {
                    "request": {
                        "method": "POST",
                        "url": "https://api.example.com/admin/roles",
                        "headers": [{"name": "Cookie", "value": "session=xyz"}],
                    },
                    "response": {"status": 200, "headers": []},
                },
            ]
        }
    }
    har_res = client.post(
        "/api/v1/runtime/dast/har-replay",
        json={"har_data": har_payload, "test_secondary_headers": {"X-Role": "guest"}},
        headers=headers,
    )
    assert har_res.status_code == 200
    cwe_hits = {f["cwe_id"] for f in har_res.json()["findings"]}
    assert "CWE-639" in cwe_hits  # BOLA/IDOR
    assert "CWE-352" in cwe_hits  # CSRF

    dom_res = client.post(
        "/api/v1/runtime/dast/dom-probe",
        json={"inline_html": "<div id='app'></div><script>app.innerHTML = location.search;</script>"},
        headers=headers,
    )
    assert dom_res.status_code == 200
    assert dom_res.json()["findings_count"] >= 1

    # 2. Sigstore Cosign cryptographic verify + Signed SLSA+OpenVEX Bundle
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")
    img = "ghcr.io/sentinel-nexus/api:2.0.0"
    canonical_payload = json.dumps({"critical": {"identity": {"docker-reference": img}}}, sort_keys=True)
    sig_b64 = base64.b64encode(priv.sign(canonical_payload.encode("utf-8"), ec.ECDSA(hashes.SHA256()))).decode("ascii")

    ver_ok = client.post(
        "/api/v1/supply-chain/cosign/verify",
        json={"image_ref": img, "signature_b64": sig_b64, "public_key_pem": pub_pem, "payload_text": canonical_payload},
        headers=headers,
    )
    assert ver_ok.status_code == 200
    assert ver_ok.json()["verified"] is True

    # Require Cosign in K8s admission policy
    proj = store.create_project(name="signed-k8s-svc")
    client.put(
        "/api/v1/policy",
        json={"project_id": proj["id"], "policy": {"require_cosign_signature": True}},
        headers=headers,
    )
    adm_denied = client.post(
        "/api/v1/runtime/k8s/admission",
        headers=headers,
        json={
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "cosign-deny",
                "object": {"metadata": {"labels": {"nexus.sentinel/project-id": proj["id"]}}, "spec": {"containers": [{"name": "api", "image": img}]}},
            },
        },
    )
    assert adm_denied.json()["response"]["allowed"] is False

    adm_allow = client.post(
        "/api/v1/runtime/k8s/admission",
        headers=headers,
        json={
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "cosign-allow",
                "object": {
                    "metadata": {
                        "labels": {"nexus.sentinel/project-id": proj["id"]},
                        "annotations": {"nexus.sentinel/cosign-signature": sig_b64, "nexus.sentinel/cosign-pubkey": pub_pem},
                    },
                    "spec": {"containers": [{"name": "api", "image": img}]},
                },
            },
        },
    )
    assert adm_allow.json()["response"]["allowed"] is True

    # Signed SLSA v1.0 + OpenVEX DSSE attestation with DORMANT proof
    scan_id = store.create_scan(proj["id"], proj["name"], "full")
    f = store.create_finding(
        {
            "id": "F-VEX-DORMANT",
            "project_id": proj["id"],
            "scan_id": scan_id,
            "type": "sca",
            "package_name": "urllib3",
            "installed_version": "1.26.5",
            "cve_id": "CVE-2023-45803",
            "severity": "MEDIUM",
            "file_path": "requirements.txt",
            "line_start": 1,
        }
    )
    store.update_finding_reachability(f["id"], "DORMANT", 25.0, "ROUTINE")
    attest_res = client.post(
        "/api/v1/supply-chain/slsa-vex/attest",
        json={"project_id": proj["id"], "commit_sha": "abc1234"},
        headers=headers,
    )
    assert attest_res.status_code == 200
    att = attest_res.json()
    assert att["signed"] is True
    assert att["algorithm"] == "Ed25519-DSSE"
    assert att["not_affected_dormant_count"] == 1


def test_cross_repo_campaign_falco_ebpf_telemetry_and_ide_trust_guard(tmp_path, monkeypatch):
    monkeypatch.setenv("NEXUS_DISABLE_SCHEDULER", "true")
    monkeypatch.setenv("TELEMETRY_INGEST_TOKEN", "falco-daemon-secret")
    client, store, headers = _isolated_client(tmp_path, "wave6_ops.db")

    # 1. Cross-Repo Remediation Campaign Orchestrator across 2 repos
    p1 = store.create_project(name="svc-alpha")
    p2 = store.create_project(name="svc-beta")
    for p, fid in ((p1, "F-CMP-1"), (p2, "F-CMP-2")):
        sid = store.create_scan(p["id"], p["name"], "full")
        store.create_finding(
            {
                "id": fid,
                "project_id": p["id"],
                "scan_id": sid,
                "type": "sast",
                "rule_id": "PY-SQLI",
                "title": "SQL Injection in query",
                "severity": "CRITICAL",
                "cwe_id": "CWE-89",
                "file_path": "db.py",
                "line_start": 3,
                "code_snippet": "cursor.execute('SELECT * FROM users WHERE id=' + uid)",
            }
        )

    cmp_res = client.post(
        "/api/v1/findings/campaigns",
        json={"name": "Eliminate SQLi Org-Wide", "cwe_id": "CWE-89"},
        headers=headers,
    )
    assert cmp_res.status_code == 201
    cdata = cmp_res.json()
    assert cdata["total_targets"] == 2
    assert cdata["patched_count"] == 2
    assert cdata["pr_count"] == 2
    assert len(client.get("/api/v1/findings/campaigns", headers=headers).json()["items"]) == 1

    # 2. Falco / Tetragon eBPF Kubernetes telemetry ingestion -> reachability calibration
    sid3 = store.create_scan(p1["id"], p1["name"], "full")
    sca_f = store.create_finding(
        {
            "id": "F-EBPF-REQ",
            "project_id": p1["id"],
            "scan_id": sid3,
            "type": "sca",
            "package_name": "requests",
            "installed_version": "2.19.0",
            "cve_id": "CVE-2023-32681",
            "severity": "HIGH",
            "file_path": "requirements.txt",
            "line_start": 1,
        }
    )
    falco_resp = client.post(
        "/api/v1/runtime/ebpf/falco",
        headers={"X-Nexus-Telemetry-Token": "falco-daemon-secret"},
        json={
            "events": [
                {
                    "rule": "Outbound network library loaded",
                    "priority": "Warning",
                    "output_fields": {
                        "proc.cmdline": "/app/api requests",
                        "fd.name": "/usr/local/lib/python3.12/site-packages/requests/api.py",
                        "k8s.ns.name": "prod",
                        "k8s.pod.name": "svc-alpha-0",
                        "k8s.pod.label.nexus.sentinel/project-id": p1["id"],
                    },
                }
            ]
        },
    )
    assert falco_resp.status_code == 200
    assert falco_resp.json()["events_processed"] == 1
    assert falco_resp.json()["recalibrated_findings"] >= 1
    assert store.get_finding_by_id(sca_f["id"])["reachability_status"] == "REACHABLE"

    # 3. Verify IDE extension Trust Score & Pre-Push Hook helper + Wave 6 UI pages
    ext_path = Path(__file__).resolve().parents[1] / "apps" / "ide-vscode" / "src" / "extension.js"
    chk = subprocess.run(["node", "--check", str(ext_path)], capture_output=True, text=True)
    assert chk.returncode == 0
    assert "computeWorkspaceTrustScore" in ext_path.read_text(encoding="utf-8", errors="ignore")
    assert "installGitPrePushHook" in ext_path.read_text(encoding="utf-8", errors="ignore")

    web_out = Path(__file__).resolve().parents[1] / "apps" / "web" / "out"
    for route in ("fixes", "supply-chain", "integrations", "settings", "login"):
        assert (web_out / route / "index.html").is_file(), f"Missing compiled UI route /{route}"

    web_root = Path(__file__).resolve().parents[1] / "apps" / "web" / "src" / "app"
    assert "Passkeys" in (web_root / "settings" / "page.tsx").read_text(encoding="utf-8")
    assert "SCIM 2.0" in (web_root / "settings" / "page.tsx").read_text(encoding="utf-8")
    assert "Cross-Repo Remediation Campaign" in (web_root / "fixes" / "page.tsx").read_text(encoding="utf-8")
    assert "Sigstore Cosign" in (web_root / "supply-chain" / "page.tsx").read_text(encoding="utf-8")
    assert "Authenticated HAR Replay" in (web_root / "integrations" / "page.tsx").read_text(encoding="utf-8")
    assert "Falco" in (web_root / "integrations" / "page.tsx").read_text(encoding="utf-8")
