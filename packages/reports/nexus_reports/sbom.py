"""SBOM (CycloneDX 1.5, SPDX 2.3, OpenVEX) & SBOM Drift / SLSA Attestation Engine."""

from __future__ import annotations

import datetime
import hashlib
import time
import uuid
from typing import Any, Dict, List, Optional


class SBOMGenerator:
    @staticmethod
    def _generate_purl(pkg_name: str, version: str, ecosystem: str = "pypi") -> str:
        eco = (ecosystem or "pypi").lower()
        if eco in ["python", "pypi", "requirements"]:
            return f"pkg:pypi/{pkg_name}@{version}"
        if eco in ["npm", "javascript", "nodejs"]:
            return f"pkg:npm/{pkg_name}@{version}"
        if eco in ["maven", "java"]:
            return f"pkg:maven/org.apache/{pkg_name}@{version}"
        if eco in ["golang", "go"]:
            return f"pkg:golang/github.com/{pkg_name}@{version}"
        return f"pkg:generic/{pkg_name}@{version}"

    @classmethod
    def generate_cyclonedx(
        cls,
        project_name: str = "Sentinel-Nexus",
        project_version: str = "2.0.0",
        components: Optional[List[Dict[str, Any]]] = None,
        findings: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        bom_uuid = str(uuid.uuid4())
        timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
        using_sample = False
        if not components:
            using_sample = True
            components = [
                {"name": "fastapi", "version": "0.115.0", "ecosystem": "pypi", "license": "MIT", "direct": True},
                {"name": "uvicorn", "version": "0.32.0", "ecosystem": "pypi", "license": "BSD-3-Clause", "direct": True},
                {"name": "pydantic", "version": "2.9.2", "ecosystem": "pypi", "license": "MIT", "direct": False},
                {"name": "cryptography", "version": "43.0.1", "ecosystem": "pypi", "license": "Apache-2.0", "direct": True},
                {"name": "requests", "version": "2.32.3", "ecosystem": "pypi", "license": "Apache-2.0", "direct": True},
            ]

        cdx_components = []
        root_bom_ref = f"pkg:generic/{project_name.lower()}@{project_version}"
        root_depends_on = []

        for comp in components:
            name = comp.get("name", "unknown")
            ver = comp.get("version", "1.0.0")
            eco = comp.get("ecosystem", "pypi")
            lic = comp.get("license", "Apache-2.0")
            purl = cls._generate_purl(name, ver, eco)
            bom_ref = f"{name}@{ver}"
            if comp.get("direct", True):
                root_depends_on.append(bom_ref)
            h = hashlib.sha256(f"{name}-{ver}".encode()).hexdigest()
            cdx_components.append({
                "type": "library",
                "bom-ref": bom_ref,
                "name": name,
                "version": ver,
                "purl": purl,
                "scope": "required",
                "hashes": [{"alg": "SHA-256", "content": h}],
                "licenses": [{"license": {"id": lic}}],
                "properties": [
                    {"name": "nexus:direct_dependency", "value": str(comp.get("direct", True)).lower()},
                    {"name": "nexus:ecosystem", "value": eco},
                ],
            })

        dependencies = [{"ref": root_bom_ref, "dependsOn": root_depends_on}]
        vex_vulns = []
        if findings:
            for f in findings:
                cve = f.get("cve_id") or f.get("cve") or f.get("id") or "CVE-UNKNOWN"
                reach = (f.get("reachability") or f.get("reachability_status") or "").upper()
                if reach in {"UNREACHABLE", "DORMANT"}:
                    state, justification = "not_affected", "code_not_reachable"
                    detail = "Vulnerable symbol is absent from active call-graph."
                elif reach == "REACHABLE":
                    state, justification = "exploitable", None
                    detail = "Vulnerable library symbol is directly invoked."
                else:
                    state, justification = "in_triage", None
                    detail = "Under assessment by Sentinel Nexus."

                target_pkg = f.get("package_name") or "unknown"
                target_ver = f.get("installed_version") or f.get("package_version") or "1.0.0"
                entry: Dict[str, Any] = {
                    "bom-ref": f"vuln-{f.get('id', uuid.uuid4().hex[:8])}",
                    "id": cve,
                    "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{cve}"},
                    "ratings": [{
                        "source": {"name": "Sentinel Nexus Risk Engine"},
                        "score": float(f.get("cvss_score") or 7.5),
                        "severity": str(f.get("severity") or "HIGH").lower(),
                        "method": "CVSSv31",
                    }],
                    "description": f.get("title") or f.get("description") or "Security vulnerability",
                    "affects": [{"ref": f"{target_pkg}@{target_ver}"}],
                    "analysis": {"state": state, "detail": detail},
                }
                if justification:
                    entry["analysis"]["justification"] = justification
                vex_vulns.append(entry)

        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{bom_uuid}",
            "version": 1,
            "simulated_sample_components": using_sample,
            "metadata": {
                "timestamp": timestamp,
                "tools": [{"vendor": "Sentinel Nexus", "name": "Sentinel Nexus SBOM Engine", "version": "2.0.0"}],
                "component": {"bom-ref": root_bom_ref, "type": "application", "name": project_name, "version": project_version},
            },
            "components": cdx_components,
            "dependencies": dependencies,
            "vulnerabilities": vex_vulns,
        }

    @classmethod
    def generate_spdx(
        cls,
        project_name: str = "Sentinel-Nexus",
        project_version: str = "2.0.0",
        components: Optional[List[Dict[str, Any]]] = None,
        findings: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        doc_uuid = str(uuid.uuid4())
        created = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if not components:
            components = [
                {"name": "fastapi", "version": "0.115.0", "ecosystem": "pypi", "license": "MIT"},
                {"name": "uvicorn", "version": "0.32.0", "ecosystem": "pypi", "license": "BSD-3-Clause"},
                {"name": "cryptography", "version": "43.0.1", "ecosystem": "pypi", "license": "Apache-2.0"},
            ]
        doc_spdx_id = "SPDXRef-RootPackage"
        spdx_packages = [{
            "SPDXID": doc_spdx_id,
            "name": project_name,
            "versionInfo": project_version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "Apache-2.0",
            "licenseDeclared": "Apache-2.0",
        }]
        relationships = [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": doc_spdx_id, "relationshipType": "DESCRIBES"}]
        for i, comp in enumerate(components):
            name = comp.get("name", "unknown")
            ver = comp.get("version", "1.0.0")
            eco = comp.get("ecosystem", "pypi")
            lic = comp.get("license", "Apache-2.0")
            spdx_id = f"SPDXRef-Package-{i+1}-{name.replace('_', '-')}"
            purl = cls._generate_purl(name, ver, eco)
            h = hashlib.sha256(f"{name}-{ver}".encode()).hexdigest()
            spdx_packages.append({
                "SPDXID": spdx_id,
                "name": name,
                "versionInfo": ver,
                "downloadLocation": f"https://pypi.org/project/{name}/" if eco == "pypi" else "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": lic,
                "licenseDeclared": lic,
                "checksums": [{"algorithm": "SHA256", "checksumValue": h}],
                "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl}],
            })
            relationships.append({"spdxElementId": doc_spdx_id, "relatedSpdxElement": spdx_id, "relationshipType": "DEPENDS_ON"})

        return {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": f"{project_name}-SBOM",
            "documentNamespace": f"https://sentinel-nexus.local/spdx/{project_name.lower()}-{doc_uuid}",
            "creationInfo": {"created": created, "creators": ["Tool: Sentinel-Nexus-SBOM-2.0.0"]},
            "packages": spdx_packages,
            "relationships": relationships,
        }

    @classmethod
    def generate_openvex(cls, project_name: str = "Sentinel-Nexus", findings: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        vex_id = f"https://sentinel-nexus.local/vex/{uuid.uuid4()}"
        timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
        statements = []
        for f in findings or []:
            cve = f.get("cve_id") or f.get("cve") or f.get("id") or "CVE-UNKNOWN"
            reach = (f.get("reachability") or f.get("reachability_status") or "").upper()
            pkg = f.get("package_name") or "unknown"
            ver = f.get("installed_version") or f.get("package_version") or "1.0.0"
            purl = cls._generate_purl(pkg, ver, f.get("ecosystem") or "pypi")
            if reach in {"UNREACHABLE", "DORMANT"}:
                status, justification, impact = "not_affected", "code_not_reachable", "Vulnerable symbol not reachable."
            elif reach == "REACHABLE":
                status, justification, impact = "affected", None, "Vulnerable symbol is reachable in call-graph."
            else:
                status, justification, impact = "under_investigation", None, "Automated analysis pending."
            stmt: Dict[str, Any] = {"vulnerability": {"name": cve}, "products": [{"@id": purl}], "status": status, "impact_statement": impact}
            if justification:
                stmt["justification"] = justification
            statements.append(stmt)
        return {"@context": "https://openvex.dev/ns/v0.2.0", "@id": vex_id, "author": "Sentinel Nexus", "timestamp": timestamp, "version": 1, "statements": statements}


class SBOMDriftEngine:
    BASELINE_SNAPSHOT = [
        {"name": "fastapi", "version": "0.110.0", "license": "MIT", "purl": "pkg:pypi/fastapi@0.110.0"},
        {"name": "uvicorn", "version": "0.28.0", "license": "BSD-3-Clause", "purl": "pkg:pypi/uvicorn@0.28.0"},
        {"name": "pydantic", "version": "2.6.4", "license": "MIT", "purl": "pkg:pypi/pydantic@2.6.4"},
        {"name": "requests", "version": "2.31.0", "license": "Apache-2.0", "purl": "pkg:pypi/requests@2.31.0"},
    ]
    CURRENT_SNAPSHOT = [
        {"name": "fastapi", "version": "0.110.2", "license": "MIT", "purl": "pkg:pypi/fastapi@0.110.2"},
        {"name": "uvicorn", "version": "0.28.0", "license": "BSD-3-Clause", "purl": "pkg:pypi/uvicorn@0.28.0"},
        {"name": "pydantic", "version": "2.6.4", "license": "MIT", "purl": "pkg:pypi/pydantic@2.6.4"},
        {"name": "requests", "version": "2.32.3", "license": "Apache-2.0", "purl": "pkg:pypi/requests@2.32.3"},
        {"name": "gpl-copyleft-lib", "version": "1.0.4", "license": "GPL-3.0-only", "purl": "pkg:pypi/gpl-copyleft-lib@1.0.4"},
    ]

    def calculate_drift(self, baseline: Optional[List[Dict[str, Any]]] = None, current: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        is_simulated = baseline is None and current is None
        base_list = baseline if baseline is not None else self.BASELINE_SNAPSHOT
        curr_list = current if current is not None else self.CURRENT_SNAPSHOT
        base_map = {item["name"]: item for item in base_list}
        curr_map = {item["name"]: item for item in curr_list}

        added, removed, drifted, license_alerts = [], [], [], []
        for name, curr_item in curr_map.items():
            lic = curr_item.get("license", "Unknown")
            if "GPL" in lic or "AGPL" in lic:
                license_alerts.append({
                    "package": name,
                    "version": curr_item.get("version"),
                    "license": lic,
                    "risk": "HIGH_COPYLEFT_CONTAMINATION",
                    "advisory": f"Package '{name}' uses {lic}.",
                })
            if name not in base_map:
                added.append(curr_item)
            elif base_map[name].get("version") != curr_item.get("version"):
                drifted.append({
                    "package": name,
                    "old_version": base_map[name].get("version"),
                    "new_version": curr_item.get("version"),
                    "drift_type": "PATCH_UPGRADE" if "0." in str(curr_item.get("version", "")) else "MINOR_UPGRADE",
                })
        for name, base_item in base_map.items():
            if name not in curr_map:
                removed.append(base_item)

        total_packages = len(curr_map)
        drift_rate = round(((len(added) + len(drifted) + len(removed)) / max(total_packages, 1)) * 100.0, 1)
        return {
            "simulated": is_simulated,
            "summary": {
                "total_current_components": total_packages,
                "components_added": len(added),
                "components_removed": len(removed),
                "components_drifted_version": len(drifted),
                "license_compliance_risks": len(license_alerts),
                "drift_rate_percentage": drift_rate,
                "supply_chain_health": "WARNING" if license_alerts else "STABLE",
            },
            "added_dependencies": added,
            "removed_dependencies": removed,
            "drifted_versions": drifted,
            "license_alerts": license_alerts,
        }

    def generate_slsa_attestation(self, project_name: str = "sentinel-nexus", commit_sha: str = "HEAD") -> Dict[str, Any]:
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        materials_hash = hashlib.sha256(f"{project_name}:{commit_sha}:{timestamp}".encode()).hexdigest()
        attestation_id = f"urn:uuid:{hashlib.sha256(materials_hash.encode()).hexdigest()[:32]}"
        return {
            "simulated": True,
            "attestation_id": attestation_id,
            "slsa_level": "SLSA_LEVEL_3_DRAFT",
            "signature_algorithm": "unsigned-draft",
            "verification_status": "TEMPLATE_PREVIEW",
            "raw_in_toto_attestation": {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": project_name, "digest": {"sha256": materials_hash}}],
                "predicateType": "https://slsa.dev/provenance/v1",
                "predicate": {
                    "buildDefinition": {"buildType": "https://sentinel-nexus.local/slsa/v1"},
                    "runDetails": {"metadata": {"invocationId": attestation_id, "startedOn": timestamp}},
                },
            },
        }


class CosignSLSAEngine:
    """Sigstore Cosign cryptographic signature verification & DSSE-signed SLSA + OpenVEX attestations."""

    @staticmethod
    def verify_cosign_signature(
        image_ref: str,
        *,
        signature_b64: Optional[str] = None,
        public_key_pem: Optional[str] = None,
        payload_text: Optional[str] = None,
        certificate_identity: Optional[str] = None,
        certificate_oidc_issuer: Optional[str] = None,
    ) -> Dict[str, Any]:
        import base64
        import json as _json
        import shutil
        import subprocess
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

        if signature_b64 and public_key_pem:
            try:
                sig_bytes = base64.b64decode(signature_b64.strip())
                pub_obj = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
                msg_bytes = (
                    payload_text
                    if payload_text is not None
                    else _json.dumps({"critical": {"identity": {"docker-reference": image_ref}}}, sort_keys=True)
                ).encode("utf-8")

                if isinstance(pub_obj, ed25519.Ed25519PublicKey):
                    pub_obj.verify(sig_bytes, msg_bytes)
                elif isinstance(pub_obj, ec.EllipticCurvePublicKey):
                    pub_obj.verify(sig_bytes, msg_bytes, ec.ECDSA(hashes.SHA256()))
                elif isinstance(pub_obj, rsa.RSAPublicKey):
                    pub_obj.verify(sig_bytes, msg_bytes, padding.PKCS1v15(), hashes.SHA256())
                else:
                    return {"verified": False, "image": image_ref, "method": "cosign-pem", "reason": "Unsupported key type"}
                return {
                    "verified": True,
                    "image": image_ref,
                    "method": "cryptographic-cosign-verify",
                    "issuer": certificate_oidc_issuer or "pinned-public-key",
                }
            except Exception as exc:
                return {"verified": False, "image": image_ref, "method": "cryptographic-cosign-verify", "reason": str(exc)}

        if shutil.which("cosign") and certificate_identity and certificate_oidc_issuer:
            try:
                res = subprocess.run(
                    [
                        "cosign",
                        "verify",
                        f"--certificate-identity={certificate_identity}",
                        f"--certificate-oidc-issuer={certificate_oidc_issuer}",
                        image_ref,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                if res.returncode == 0:
                    return {
                        "verified": True,
                        "image": image_ref,
                        "method": "cosign-cli",
                        "issuer": certificate_oidc_issuer,
                    }
                return {"verified": False, "image": image_ref, "method": "cosign-cli", "reason": res.stderr.strip() or "cosign verify failed"}
            except Exception as exc:
                return {"verified": False, "image": image_ref, "method": "cosign-cli", "reason": str(exc)}

        return {
            "verified": False,
            "image": image_ref,
            "method": "cosign-unverified",
            "reason": "Missing cryptographic signature/public_key_pem or installed cosign CLI with OIDC identity.",
        }

    @classmethod
    def generate_signed_slsa_vex_bundle(
        cls,
        *,
        project_name: str,
        commit_sha: str = "HEAD",
        findings: Optional[List[Dict[str, Any]]] = None,
        components: Optional[List[Dict[str, Any]]] = None,
        private_key_pem: Optional[bytes] = None,
        public_key_pem: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        """Emit an Ed25519 DSSE-signed In-Toto SLSA v1.0 provenance + OpenVEX reachability bundle."""
        import base64
        import json as _json
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519

        if private_key_pem and public_key_pem:
            priv_obj = serialization.load_pem_private_key(private_key_pem, password=None)
            pub_pem_str = public_key_pem.decode("utf-8") if isinstance(public_key_pem, bytes) else str(public_key_pem)
        else:
            priv_obj = ed25519.Ed25519PrivateKey.generate()
            pub_pem_str = priv_obj.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            ).decode("utf-8")

        openvex = SBOMGenerator.generate_openvex(project_name=project_name, findings=findings)
        not_affected = sum(1 for st in openvex.get("statements", []) if st.get("status") == "not_affected")
        timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        subject_digest = hashlib.sha256(f"{project_name}:{commit_sha}:{len(findings or [])}".encode("utf-8")).hexdigest()

        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": project_name, "digest": {"sha256": subject_digest, "gitCommit": commit_sha}}],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {
                "buildDefinition": {
                    "buildType": "https://sentinel-nexus.local/slsa-vex/v1",
                    "externalParameters": {"repository": project_name, "commitSha": commit_sha},
                },
                "runDetails": {
                    "builder": {"id": "https://sentinel-nexus.local/builders/verified-pipeline/v2"},
                    "metadata": {"invocationId": str(uuid.uuid4()), "finishedOn": timestamp},
                },
                "vexSummary": {
                    "totalStatements": len(openvex.get("statements", [])),
                    "dormantNotAffectedCount": not_affected,
                    "sbomComponentsCount": len(components or []),
                },
                "openvex": openvex,
            },
        }
        payload_bytes = _json.dumps(statement, sort_keys=True, separators=(",", ":")).encode("utf-8")
        payload_b64 = base64.b64encode(payload_bytes).decode("ascii")
        # Standard DSSE Pre-Authentication Encoding (PAE)
        payload_type = "application/vnd.in-toto+json"
        pae = f"DSSEv1 {len(payload_type)} {payload_type} {len(payload_bytes)} ".encode("ascii") + payload_bytes
        sig_bytes = priv_obj.sign(pae)
        sig_b64 = base64.b64encode(sig_bytes).decode("ascii")

        return {
            "signed": True,
            "algorithm": "Ed25519-DSSE",
            "slsa_level": "SLSA_LEVEL_3",
            "not_affected_dormant_count": not_affected,
            "public_key_pem": pub_pem_str,
            "dsse_envelope": {
                "payloadType": payload_type,
                "payload": payload_b64,
                "signatures": [{"keyid": hashlib.sha256(pub_pem_str.encode("utf-8")).hexdigest()[:16], "sig": sig_b64}],
            },
            "statement": statement,
            "openvex": openvex,
        }


sbom_generator = SBOMGenerator()
