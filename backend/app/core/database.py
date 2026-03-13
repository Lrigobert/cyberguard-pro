"""
Database - SQLAlchemy Async + MySQL
Compatible MySQL Workbench (port 3306)
Connexion via aiomysql driver
"""
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy import (
    Column, String, Integer, DateTime, Text,
    Boolean, Float, JSON, DECIMAL
)
from sqlalchemy.dialects.mysql import VARCHAR, LONGTEXT
from sqlalchemy.sql import func
from app.core.config import settings
import uuid


# ─────────────────────────────────────────
# Engine MySQL (aiomysql driver)
# ─────────────────────────────────────────
engine = create_async_engine(
    settings.DATABASE_URL,          # mysql+aiomysql://...
    echo=settings.DEBUG,
    pool_pre_ping=True,
    pool_recycle=3600,              # reconnecte toutes les heures
    connect_args={
        "charset": "utf8mb4",       # support emoji & caractères spéciaux
    },
)

AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


# ─────────────────────────────────────────
# Models (MySQL Workbench compatible)
# ─────────────────────────────────────────

class User(Base):
    __tablename__ = "users"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}

    id = Column(VARCHAR(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    username = Column(VARCHAR(50), unique=True, nullable=False)
    email = Column(VARCHAR(100), unique=True, nullable=False)
    hashed_password = Column(VARCHAR(255), nullable=False)
    role = Column(VARCHAR(20), default="analyst")   # admin / analyst / viewer
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, server_default=func.now())


class ScanResult(Base):
    __tablename__ = "scan_results"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}

    id = Column(VARCHAR(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    target = Column(VARCHAR(255), nullable=False)
    target_anonymized = Column(VARCHAR(255))        # RGPD : IP masquée
    scan_type = Column(VARCHAR(50))
    status = Column(VARCHAR(20), default="pending")
    results = Column(JSON, default={})
    risk_score = Column(Float, default=0.0)
    authorized_by = Column(VARCHAR(255))
    created_at = Column(DateTime, server_default=func.now())
    duration_seconds = Column(Float, default=0.0)
    user_id = Column(VARCHAR(36), nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}

    id = Column(VARCHAR(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    action = Column(VARCHAR(100), nullable=False)
    module = Column(VARCHAR(50))
    target = Column(VARCHAR(255))
    user_id = Column(VARCHAR(36))
    ip_address = Column(VARCHAR(50))
    result = Column(VARCHAR(20))                    # success / failure
    details = Column(JSON, default={})
    timestamp = Column(DateTime, server_default=func.now())


class FirewallRule(Base):
    __tablename__ = "firewall_rules"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}

    id = Column(VARCHAR(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    chain = Column(VARCHAR(20))                     # INPUT / OUTPUT / FORWARD
    protocol = Column(VARCHAR(10))
    source = Column(VARCHAR(50))
    destination = Column(VARCHAR(50))
    port = Column(VARCHAR(50))
    action = Column(VARCHAR(10))                    # ACCEPT / DROP / REJECT
    comment = Column(VARCHAR(255))
    enabled = Column(Boolean, default=True)
    created_at = Column(DateTime, server_default=func.now())


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}

    id = Column(VARCHAR(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    title = Column(VARCHAR(255))
    severity = Column(VARCHAR(20))                  # critical / high / medium / low
    status = Column(VARCHAR(20), default="open")
    attack_type = Column(VARCHAR(100))
    mitre_tactics = Column(JSON, default=[])
    timeline = Column(JSON, default=[])
    iocs = Column(JSON, default=[])
    description = Column(Text)
    created_at = Column(DateTime, server_default=func.now())
    updated_at = Column(DateTime, onupdate=func.now())


class PhishingAnalysis(Base):
    __tablename__ = "phishing_analyses"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}

    id = Column(VARCHAR(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    url = Column(VARCHAR(2048))
    phishing_score = Column(Integer, default=0)     # 0-100
    verdict = Column(VARCHAR(20))                   # safe / suspicious / phishing
    indicators = Column(JSON, default=[])
    vt_result = Column(JSON, default={})
    created_at = Column(DateTime, server_default=func.now())


# ─────────────────────────────────────────
# DB Helpers
# ─────────────────────────────────────────
async def init_db():
    """Crée toutes les tables dans MySQL"""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def get_db() -> AsyncSession:
    """Dependency injection pour les routes FastAPI"""
    async with AsyncSessionLocal() as session:
        yield session

