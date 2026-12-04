from __future__ import annotations
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict
BACKEND_DIR = Path(__file__).resolve().parents[2]
PROJECT_ROOT = Path(__file__).resolve().parents[3]
BACKEND_ENV = BACKEND_DIR / ".env"
ROOT_ENV = PROJECT_ROOT / ".env"
ENV_FILE = BACKEND_ENV if BACKEND_ENV.is_file() else (ROOT_ENV if ROOT_ENV.is_file() else BACKEND_ENV)
class Settings(BaseSettings):
    app_name: str = "DeadDrop"
    app_env: str = "development"
    debug: bool = True
    database_url: str
    jwt_algorithm: str = "HS256"  # "HS256" (shared secret) or "EdDSA" (Ed25519 keys, recommended)
    jwt_secret_key: str = "CHANGE_THIS_DEVELOPMENT_SECRET_TO_A_RANDOM_64_CHAR_VALUE"
    jwt_private_key_pem: str = ""  # EdDSA signing key (PKCS#8 PEM, "\\n" escapes allowed)
    jwt_extra_public_keys_json: str = ""  # {"kid": "public PEM"} kept for key rotation
    jwt_key_id: str = "k1"
    jwt_issuer: str = "deaddrop-api"
    jwt_audience: str = "deaddrop-console"
    jwt_leeway_seconds: int = 30
    access_token_expire_minutes: int = 10
    refresh_token_idle_days: int = 7
    refresh_token_absolute_days: int = 30
    refresh_reuse_grace_seconds: int = 5
    refresh_cookie_name: str = "deaddrop_refresh"
    refresh_cookie_path: str = "/api/auth"
    cookie_secure: bool | None = None  # default: True in production, False otherwise
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173"
    login_max_failures: int = 5
    login_lockout_base_seconds: int = 60
    login_lockout_max_seconds: int = 900
    allow_public_registration: bool = True
    blockchain_rpc_url: str = "http://127.0.0.1:8545"
    blockchain_chain_id: int = 31337
    blockchain_verifying_contract_address: str = "0x0000000000000000000000000000000000000000"
    model_config = SettingsConfigDict(env_file=str(ENV_FILE), env_file_encoding="utf-8", case_sensitive=False, extra="ignore")
    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip().rstrip("/") for o in self.cors_origins.split(",") if o.strip()]

    @property
    def refresh_cookie_secure(self) -> bool:
        if self.cookie_secure is not None:
            return self.cookie_secure
        return self.app_env.lower() == "production"


settings = Settings()
if settings.app_env.lower() == "production":
    problems: list[str] = []
    if settings.jwt_algorithm == "HS256" and (
        len(settings.jwt_secret_key) < 48 or settings.jwt_secret_key.startswith("CHANGE_THIS")
    ):
        problems.append("set a strong JWT_SECRET_KEY (at least 48 characters) or use JWT_ALGORITHM=EdDSA")
    if settings.jwt_algorithm == "EdDSA" and not settings.jwt_private_key_pem:
        problems.append("JWT_ALGORITHM=EdDSA requires JWT_PRIVATE_KEY_PEM")
    if not settings.refresh_cookie_secure:
        problems.append("refresh cookies must be Secure in production (COOKIE_SECURE=true)")
    if any(not o.startswith("https://") for o in settings.cors_origin_list):
        problems.append("CORS_ORIGINS must be https:// origins in production")
    if problems:
        raise RuntimeError("Unsafe production configuration: " + "; ".join(problems) + ".")
