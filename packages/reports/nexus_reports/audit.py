"""Append-only, hash-chained Audit Log & Regulatory Attestation Certificates (Spec Section 14.8)."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


class AuditService:
    """Maintains an in-memory + DB-backed hash-chained audit trail (`prev_hash` -> `event_hash`)."""

    _memory_chain: List[Dict[str, Any]] = []

    @classmethod
    def _compute_hash(cls, prev_hash: str, log_id: str, event_type: str, user: str, ts: str, detail_text: str) -> str:
        payload = f"{prev_hash}|{log_id}|{event_type}|{user}|{ts}|{detail_text}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    @classmethod
    def log_audit_event(
        cls,
        event_type: str,
        user: str = "system",
        action: Optional[str] = None,
        details: Any = None,
        finding_id: Optional[str] = None,
        project_id: Optional[str] = None,
        db_conn_factory: Any = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        log_id = f"AUD-{uuid.uuid4().hex[:8].upper()}"
        now_str = datetime.now(timezone.utc).isoformat()
        detail_text = action or ""
        if details:
            details_str = json.dumps(details, sort_keys=True) if isinstance(details, (dict, list)) else str(details)
            detail_text = f"{detail_text} | {details_str}" if detail_text else details_str

        prev_hash = cls._memory_chain[-1]["event_hash"] if cls._memory_chain else "GENESIS"

        if db_conn_factory is not None:
            try:
                conn = db_conn_factory()
                with conn:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS audit_logs (
                            id TEXT PRIMARY KEY,
                            event_type TEXT NOT NULL,
                            finding_id TEXT,
                            project_id TEXT,
                            user TEXT NOT NULL,
                            details TEXT NOT NULL,
                            timestamp TEXT NOT NULL,
                            cryptographic_seal TEXT NOT NULL,
                            prev_hash TEXT DEFAULT 'GENESIS'
                        )
                        """
                    )
                    row = conn.execute(
                        "SELECT cryptographic_seal FROM audit_logs ORDER BY rowid DESC LIMIT 1"
                    ).fetchone()
                    if row:
                        prev_hash = row[0]
            except Exception:
                pass

        event_hash = cls._compute_hash(prev_hash, log_id, event_type, user, now_str, detail_text)
        entry = {
            "id": log_id,
            "event_type": event_type,
            "finding_id": finding_id,
            "project_id": project_id,
            "user": user,
            "action": action or detail_text,
            "details": detail_text,
            "timestamp": now_str,
            "prev_hash": prev_hash,
            "cryptographic_seal": event_hash[:16],
            "event_hash": event_hash,
        }
        cls._memory_chain.append(entry)

        if db_conn_factory is not None:
            try:
                conn = db_conn_factory()
                with conn:
                    try:
                        conn.execute("ALTER TABLE audit_logs ADD COLUMN prev_hash TEXT DEFAULT 'GENESIS'")
                    except Exception:
                        pass
                    conn.execute(
                        """
                        INSERT INTO audit_logs (id, event_type, finding_id, project_id, user, details, timestamp, cryptographic_seal, prev_hash)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (log_id, event_type, finding_id, project_id, user, detail_text, now_str, event_hash, prev_hash),
                    )
                conn.close()
            except Exception:
                pass

        return entry

    @classmethod
    def verify_chain(cls, entries: Optional[List[Dict[str, Any]]] = None) -> bool:
        chain = entries if entries is not None else cls._memory_chain
        expected_prev = "GENESIS"
        for item in chain:
            if item.get("prev_hash") != expected_prev:
                return False
            recomputed = cls._compute_hash(
                expected_prev,
                item["id"],
                item["event_type"],
                item["user"],
                item["timestamp"],
                item["details"],
            )
            if recomputed != item.get("event_hash"):
                return False
            expected_prev = recomputed
        return True

    @classmethod
    def list_audit_logs(cls, limit: int = 50, db_conn_factory: Any = None) -> List[Dict[str, Any]]:
        logs: List[Dict[str, Any]] = []
        if db_conn_factory is not None:
            try:
                conn = db_conn_factory()
                cur = conn.cursor()
                cur.execute(
                    "SELECT id, event_type, finding_id, project_id, user, details, timestamp, cryptographic_seal FROM audit_logs ORDER BY rowid DESC LIMIT ?",
                    (limit,),
                )
                for row in cur.fetchall():
                    logs.append({
                        "id": row[0],
                        "event_type": row[1],
                        "finding_id": row[2],
                        "project_id": row[3],
                        "user": row[4],
                        "action": row[5],
                        "details": row[5],
                        "timestamp": row[6],
                        "cryptographic_seal": row[7][:16] if len(row[7]) > 16 else row[7],
                        "event_hash": row[7],
                    })
                conn.close()
            except Exception:
                pass
        if logs:
            return logs
        return list(reversed(cls._memory_chain[-limit:]))

    @classmethod
    def generate_audit_certificate(
        cls,
        standard: str,
        project_id: Optional[str] = None,
        auditor_user: str = "Lead Auditor",
        findings: Optional[List[Dict[str, Any]]] = None,
        user: Optional[Dict[str, Any]] = None,
        project: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if user and isinstance(user, dict) and auditor_user == "Lead Auditor":
            auditor_user = user.get("username", auditor_user)

        target_proj = project or {"name": "Enterprise Suite", "git_branch": "main"}
        all_findings = findings or []
        relevant = [f for f in all_findings if any(standard.lower() in s.lower() for s in f.get("standards", []))]
        unresolved = [f for f in relevant if f.get("status") in ["open", "confirmed", "in_triage"]]
        resolved = [f for f in relevant if f.get("status") in ["resolved", "fixed", "false_positive"]]

        total_controls = max(len(relevant), 12)
        compliance_pct = round(((total_controls - len(unresolved)) / total_controls) * 100, 1)
        cert_id = f"CERT-{standard.upper()[:4]}-{uuid.uuid4().hex[:8].upper()}"
        issue_date = datetime.now(timezone.utc).strftime("%B %d, %Y")
        digital_seal = hashlib.sha256(f"{cert_id}:{standard}:{target_proj.get('name')}:{compliance_pct}:{issue_date}".encode()).hexdigest()

        cls.log_audit_event(
            event_type="CERTIFICATE_ISSUED",
            project_id=project_id,
            user=auditor_user,
            details=f"Issued compliance certificate {cert_id} ({standard})",
        )
        return {
            "certificate_id": cert_id,
            "standard": standard,
            "title": f"{standard.upper()} Official Compliance Attestation Certificate",
            "authority": "Sentinel Nexus Assurance Board",
            "controls_evaluated": "Unified Software Security & Compliance Matrix",
            "project_name": target_proj.get("name"),
            "git_branch": target_proj.get("git_branch", "main"),
            "commit_evaluated": target_proj.get("last_scanned") or "HEAD",
            "compliance_score": f"{compliance_pct}%",
            "status": "APPROVED / COMPLIANT" if compliance_pct >= 85.0 else "CONDITIONAL COMPLIANCE",
            "auditor": auditor_user,
            "issue_date": issue_date,
            "unresolved_violations_count": len(unresolved),
            "remediated_violations_count": len(resolved),
            "cryptographic_sha256_seal": digital_seal,
            "digital_seal": digital_seal,
            "attestation_standard": standard,
        }
