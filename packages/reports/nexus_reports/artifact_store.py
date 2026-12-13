"""D8 Artifact Store: MinIO / S3 compatible object storage with deterministic local directory fallback."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Optional
from urllib.request import Request, urlopen


class ArtifactStore:
    """Persists scan artifacts (SARIF, CycloneDX SBOM, OpenVEX, PDF, CPG snapshots)."""

    def __init__(
        self,
        *,
        base_dir: Optional[str] = None,
        s3_endpoint: Optional[str] = None,
        bucket: Optional[str] = None,
    ) -> None:
        self.base_dir = Path(base_dir or os.getenv("NEXUS_ARTIFACT_DIR", "./artifacts"))
        self.s3_endpoint = (s3_endpoint or os.getenv("S3_ENDPOINT", "")).rstrip("/")
        self.bucket = bucket or os.getenv("S3_BUCKET", "nexus")
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def put_bytes(self, key: str, data: bytes, *, content_type: str = "application/octet-stream") -> dict[str, str]:
        safe_key = key.replace("\\", "/").lstrip("/")
        if ".." in safe_key.split("/"):
            raise ValueError("Invalid artifact key traversal")
        local_path = self.base_dir / safe_key
        local_path.parent.mkdir(parents=True, exist_ok=True)
        local_path.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()

        uri = f"file://{local_path.resolve()}"
        if self.s3_endpoint and os.getenv("S3_ACCESS_KEY") and os.getenv("S3_SECRET_KEY"):
            # Best-effort pre-authenticated internal MinIO/S3 PUT hook when configured
            try:
                req = Request(
                    f"{self.s3_endpoint}/{self.bucket}/{safe_key}",
                    data=data,
                    method="PUT",
                    headers={"Content-Type": content_type},
                )
                with urlopen(req, timeout=5):
                    uri = f"s3://{self.bucket}/{safe_key}"
            except Exception:
                pass

        return {"key": safe_key, "uri": uri, "sha256": digest, "bytes": str(len(data))}

    def get_bytes(self, key: str) -> Optional[bytes]:
        safe_key = key.replace("\\", "/").lstrip("/")
        if ".." in safe_key.split("/"):
            return None
        local_path = self.base_dir / safe_key
        if not local_path.is_file():
            return None
        return local_path.read_bytes()


artifact_store = ArtifactStore()
