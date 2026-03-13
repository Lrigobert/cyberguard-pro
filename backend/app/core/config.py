"""
Configuration Settings - CyberGuard Pro
Pydantic Settings avec validation
"""
from pydantic_settings import BaseSettings
from typing import List
import secrets


class Settings(BaseSettings):
    # Application
    APP_NAME: str = "CyberGuard Pro"
    VERSION: str = "2.0.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = True

    # Security
    SECRET_KEY: str = secrets.token_urlsafe(64)
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 8  # 8 heures

    # Database (MySQL - compatible MySQL Workbench)
    DATABASE_URL: str = "mysql+aiomysql://root:root_cyberguard2024@127.0.0.1:3306/cyberguard"

    # Redis
    REDIS_URL: str = "redis://localhost:6379/0"

    # APIs
    SHODAN_API_KEY: str = ""
    VT_API_KEY: str = ""
    HIBP_API_KEY: str = ""
    GSB_API_KEY: str = ""
    URLSCAN_API_KEY: str = ""

    # CORS
    ALLOWED_ORIGINS: List[str] = [
        "http://localhost:3000",
        "http://localhost:5173",
        "http://localhost:8000",
        "http://127.0.0.1:3000",
    ]

    # Rate Limiting (Éthique)
    SCAN_RATE_LIMIT: float = 1.0   # 1 req/sec max
    MAX_SCAN_TARGETS: int = 254    # Class C max

    # RGPD
    AUDIT_LOG_RETENTION_DAYS: int = 90
    ANONYMIZE_IPS: bool = True
    REQUIRE_SCAN_AUTHORIZATION: bool = True

    class Config:
        env_file = ".env"
        case_sensitive = True


settings = Settings()
