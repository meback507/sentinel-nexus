"""Hardened runtime configuration for Sentinel Nexus.

Enforces Section 14 security requirements:
- No default admin/admin credentials.
- Production mode refuses weak or known placeholder JWT secrets and passwords.
"""

from __future__ import annotations

import os
import secrets
from functools import lru_cache
from typing import Literal
from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

WEAK_SECRETS = {
    "",
    "admin",
    "changeme",
    "secret",
    "sentinel_platform_jwt_secret_2026_production",
    "sentinel_appsec_persistent_jwt_cluster_key_2026",
}


class NexusSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: Literal["development", "test", "production"] = Field(default="development", alias="APP_ENV")
    port: int = Field(default=8000, alias="PORT")

    # Storage & queue
    database_url: str = Field(default="sqlite:///./data/sentinel_nexus.db", alias="DATABASE_URL")
    sentinel_db_path: str = Field(default="", alias="SENTINEL_DB_PATH")
    redis_url: str = Field(default="", alias="REDIS_URL")
    s3_endpoint: str = Field(default="", alias="S3_ENDPOINT")
    s3_bucket: str = Field(default="nexus", alias="S3_BUCKET")
    s3_access_key: str = Field(default="", alias="S3_ACCESS_KEY")
    s3_secret_key: str = Field(default="", alias="S3_SECRET_KEY")

    # Auth & secrets
    jwt_secret: str = Field(default="", alias="JWT_SECRET")
    oidc_issuer: str = Field(default="", alias="OIDC_ISSUER")
    oidc_client_id: str = Field(default="", alias="OIDC_CLIENT_ID")
    oidc_client_secret: str = Field(default="", alias="OIDC_CLIENT_SECRET")
    local_admin_bootstrap_token: str = Field(default="", alias="LOCAL_ADMIN_BOOTSTRAP_TOKEN")
    local_admin_password: str = Field(default="", alias="ADMIN_PASSWORD")
    kms_provider: Literal["local", "vault", "aws"] = Field(default="local", alias="KMS_PROVIDER")
    master_key_ref: str = Field(default="", alias="MASTER_KEY_REF")
    allowed_origins: str = Field(
        default="http://localhost:3000,http://127.0.0.1:3000,http://localhost:8000,http://127.0.0.1:8000",
        alias="ALLOWED_ORIGINS",
    )

    # LLM Gateway
    llm_default_provider: Literal["ollama", "anthropic", "openai", "gemini", "none"] = Field(
        default="ollama", alias="LLM_DEFAULT_PROVIDER"
    )
    llm_endpoint: str = Field(default="http://localhost:11434", alias="LLM_ENDPOINT")
    llm_model: str = Field(default="qwen2.5-coder:7b", alias="LLM_MODEL")
    llm_api_key: str = Field(default="", alias="LLM_API_KEY")
    llm_monthly_budget_usd: float = Field(default=50.0, alias="LLM_MONTHLY_BUDGET_USD")
    llm_redact_secrets: bool = Field(default=True, alias="LLM_REDACT_SECRETS")

    # Embeddings & ML
    embedding_model: str = Field(default="unixcoder", alias="EMBEDDING_MODEL")
    embedding_device: str = Field(default="cpu", alias="EMBEDDING_DEVICE")
    mlflow_tracking_uri: str = Field(default="", alias="MLFLOW_TRACKING_URI")

    # Sandboxed ingest & execution limits
    workspace_root: str = Field(default="./workspaces", alias="WORKSPACE_ROOT")
    max_repo_mb: int = Field(default=500, alias="MAX_REPO_MB")
    max_repo_files: int = Field(default=10000, alias="MAX_REPO_FILES")
    max_file_mb: int = Field(default=5, alias="MAX_FILE_MB")
    scan_timeout_s: int = Field(default=1800, alias="SCAN_TIMEOUT_S")

    @model_validator(mode="after")
    def _validate_security_posture(self) -> "NexusSettings":
        if self.app_env == "production":
            if self.jwt_secret in WEAK_SECRETS or len(self.jwt_secret) < 32:
                raise ValueError("APP_ENV=production requires a strong JWT_SECRET (>= 32 chars, non-default).")
            if self.local_admin_password in {"admin", "password", "Admin@123!", "AdminPassword123!"}:
                raise ValueError("APP_ENV=production refuses weak or known default ADMIN_PASSWORD.")
        elif not self.jwt_secret:
            # Generate ephemeral strong secret in dev/test if not provided
            self.jwt_secret = os.getenv("SENTINEL_JWT_SECRET") or secrets.token_hex(32)
        return self


@lru_cache(maxsize=1)
def get_settings() -> NexusSettings:
    return NexusSettings()
