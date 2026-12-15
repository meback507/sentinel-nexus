"""MLflow Experiment Sync & MinIO / S3 Artifact Store Client (Diagram 06 Production Backend)."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import requests


def _s3_config() -> Dict[str, str]:
    endpoint = (os.getenv("S3_ENDPOINT") or os.getenv("MINIO_ENDPOINT") or "").strip().rstrip("/")
    bucket = (os.getenv("S3_BUCKET") or "nexus").strip() or "nexus"
    access_key = (os.getenv("S3_ACCESS_KEY") or os.getenv("MINIO_ROOT_USER") or "").strip()
    secret_key = (os.getenv("S3_SECRET_KEY") or os.getenv("MINIO_ROOT_PASSWORD") or "").strip()
    region = (os.getenv("S3_REGION") or "us-east-1").strip()
    return {
        "endpoint": endpoint,
        "bucket": bucket,
        "access_key": access_key,
        "secret_key": secret_key,
        "region": region,
    }


def _sign_s3_request(
    *,
    method: str,
    url: str,
    payload: bytes,
    access_key: str,
    secret_key: str,
    region: str = "us-east-1",
    content_type: str = "application/json",
) -> Dict[str, str]:
    """Compute AWS Signature Version 4 headers for path-style MinIO / S3 requests."""
    parsed = urlparse(url)
    host = parsed.netloc
    canonical_uri = parsed.path or "/"
    now = dt.datetime.now(dt.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(payload).hexdigest()

    headers_to_sign = {
        "content-type": content_type,
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    signed_headers = ";".join(sorted(headers_to_sign.keys()))
    canonical_headers = "".join(f"{k}:{headers_to_sign[k]}\n" for k in sorted(headers_to_sign.keys()))
    canonical_request = f"{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"

    credential_scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = (
        f"AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n"
        f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}"
    )

    def _hmac(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _hmac(f"AWS4{secret_key}".encode("utf-8"), date_stamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, "s3")
    k_signing = _hmac(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    auth_header = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return {
        "Content-Type": content_type,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
        "Authorization": auth_header,
    }


def upload_model_artifact_s3(model_name: str, version: str, payload_bytes: bytes) -> Dict[str, Any]:
    """Upload serialized model artifact to configured MinIO/S3 endpoint via SigV4 PUT."""
    cfg = _s3_config()
    endpoint = cfg["endpoint"]
    if not endpoint or not cfg["access_key"] or not cfg["secret_key"]:
        return {"s3_synced": False, "s3_uri": None, "endpoint": endpoint or None, "reason": "s3_not_configured"}

    key = f"models/{model_name}/{version}.json"
    bucket_url = f"{endpoint}/{cfg['bucket']}"
    object_url = f"{bucket_url}/{key}"
    try:
        headers = _sign_s3_request(
            method="PUT",
            url=object_url,
            payload=payload_bytes,
            access_key=cfg["access_key"],
            secret_key=cfg["secret_key"],
            region=cfg["region"],
        )
        resp = requests.put(object_url, data=payload_bytes, headers=headers, timeout=3.0)
        if resp.status_code == 404:
            mk_headers = _sign_s3_request(
                method="PUT",
                url=bucket_url,
                payload=b"",
                access_key=cfg["access_key"],
                secret_key=cfg["secret_key"],
                region=cfg["region"],
                content_type="application/octet-stream",
            )
            requests.put(bucket_url, data=b"", headers=mk_headers, timeout=2.5)
            resp = requests.put(object_url, data=payload_bytes, headers=headers, timeout=3.0)
        if 200 <= resp.status_code < 300:
            return {
                "s3_synced": True,
                "s3_uri": f"s3://{cfg['bucket']}/{key}",
                "endpoint": endpoint,
                "http_status": resp.status_code,
            }
        return {"s3_synced": False, "s3_uri": None, "endpoint": endpoint, "reason": f"http_{resp.status_code}"}
    except Exception as exc:
        return {"s3_synced": False, "s3_uri": None, "endpoint": endpoint, "reason": str(exc)}


def download_model_artifact(artifact_uri: Optional[str]) -> Optional[Dict[str, Any]]:
    """Load model state from local path or MinIO/S3 URI."""
    if not artifact_uri:
        return None
    if not artifact_uri.startswith("s3://"):
        if os.path.isfile(artifact_uri):
            try:
                return json.loads(Path(artifact_uri).read_text(encoding="utf-8"))
            except Exception:
                return None
        return None

    cfg = _s3_config()
    if not cfg["endpoint"] or not cfg["access_key"] or not cfg["secret_key"]:
        return None
    path_part = artifact_uri[len("s3://") :].lstrip("/")
    url = f"{cfg['endpoint']}/{path_part}"
    try:
        headers = _sign_s3_request(
            method="GET",
            url=url,
            payload=b"",
            access_key=cfg["access_key"],
            secret_key=cfg["secret_key"],
            region=cfg["region"],
            content_type="application/octet-stream",
        )
        resp = requests.get(url, headers=headers, timeout=3.0)
        if resp.status_code == 200:
            return resp.json()
    except Exception:
        return None
    return None


def log_model_to_mlflow(
    *,
    model_name: str,
    version: str,
    metrics: Dict[str, Any],
    params: Optional[Dict[str, Any]] = None,
    artifact_uri: Optional[str] = None,
) -> Dict[str, Any]:
    """Log training job run, parameters, and numeric metrics to MLflow Tracking REST API."""
    tracking_uri = (os.getenv("MLFLOW_TRACKING_URI") or "").strip().rstrip("/")
    if not tracking_uri:
        return {"mlflow_synced": False, "run_id": None, "tracking_uri": None, "reason": "mlflow_not_configured"}

    exp_name = "sentinel-nexus-models"
    try:
        exp_resp = requests.get(
            f"{tracking_uri}/api/2.0/mlflow/experiments/get-by-name",
            params={"experiment_name": exp_name},
            timeout=2.5,
        )
        if exp_resp.status_code == 200:
            exp_id = str(exp_resp.json()["experiment"]["experiment_id"])
        else:
            create_exp = requests.post(
                f"{tracking_uri}/api/2.0/mlflow/experiments/create",
                json={"name": exp_name},
                timeout=2.5,
            )
            create_exp.raise_for_status()
            exp_id = str(create_exp.json()["experiment_id"])

        now_ms = int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000)
        run_resp = requests.post(
            f"{tracking_uri}/api/2.0/mlflow/runs/create",
            json={
                "experiment_id": exp_id,
                "run_name": f"{model_name}:{version}",
                "start_time": now_ms,
                "tags": [{"key": "model_name", "value": model_name}, {"key": "version", "value": version}],
            },
            timeout=2.5,
        )
        run_resp.raise_for_status()
        run_id = str(run_resp.json()["run"]["info"]["run_id"])

        numeric_metrics = [
            {"key": str(k), "value": float(v), "timestamp": now_ms, "step": 0}
            for k, v in metrics.items()
            if isinstance(v, (int, float)) and not isinstance(v, bool)
        ]
        param_items = [{"key": str(k), "value": str(v)[:250]} for k, v in (params or {}).items()]
        if artifact_uri:
            param_items.append({"key": "artifact_uri", "value": str(artifact_uri)[:250]})

        if numeric_metrics or param_items:
            requests.post(
                f"{tracking_uri}/api/2.0/mlflow/runs/log-batch",
                json={"run_id": run_id, "metrics": numeric_metrics, "params": param_items},
                timeout=2.5,
            )

        requests.post(
            f"{tracking_uri}/api/2.0/mlflow/runs/update",
            json={
                "run_id": run_id,
                "status": "FINISHED",
                "end_time": int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000),
            },
            timeout=2.5,
        )
        return {"mlflow_synced": True, "run_id": run_id, "tracking_uri": tracking_uri}
    except Exception as exc:
        return {"mlflow_synced": False, "run_id": None, "tracking_uri": tracking_uri, "reason": str(exc)}


def sync_trained_model(
    *,
    model_name: str,
    version: str,
    payload: Dict[str, Any],
    metrics: Dict[str, Any],
    local_path: Path,
    params: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Persist artifact locally, upload to MinIO/S3 if configured, and log run to MLflow."""
    local_path.parent.mkdir(parents=True, exist_ok=True)
    raw_bytes = json.dumps(payload, indent=2).encode("utf-8")
    local_path.write_bytes(raw_bytes)

    s3_res = upload_model_artifact_s3(model_name, version, raw_bytes)
    effective_uri = s3_res.get("s3_uri") or str(local_path)
    mlflow_res = log_model_to_mlflow(
        model_name=model_name,
        version=version,
        metrics=metrics,
        params=params,
        artifact_uri=effective_uri,
    )
    return {
        "artifact_uri": effective_uri,
        "local_path": str(local_path),
        "s3": s3_res,
        "mlflow": mlflow_res,
    }
