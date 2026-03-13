"""
CyberGuard Pro - Main FastAPI Application
Master Cybersécurité - RSSI Platform
Conforme RGPD | Audit complet | Production Ready
"""

from fastapi import FastAPI, Depends, HTTPException, status, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, JSONResponse
from contextlib import asynccontextmanager
import uvicorn
import asyncio
import json
import time
from datetime import datetime
from loguru import logger
from pathlib import Path

from app.core.config import settings
from app.core.database import init_db, get_db
from app.core.security import get_current_user
from app.core.audit import AuditLogger
from app.routers import (
    scanner, firewall, phishing, osint,
    password_audit, ssl_analyzer, stego,
    terminal, incident, reports, auth, dashboard
)
from app.core.websocket import ConnectionManager

# ─────────────────────────────────────────
# WebSocket Manager (Alertes en temps réel)
# ─────────────────────────────────────────
ws_manager = ConnectionManager()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifecycle: startup/shutdown"""
    logger.info("🛡️  CyberGuard Pro starting up...")
    await init_db()
    logger.success("✅ Database initialized")
    logger.success("✅ CyberGuard Pro ready - http://localhost:8000")
    yield
    logger.info("🔴 CyberGuard Pro shutting down...")


# ─────────────────────────────────────────
# FastAPI Application
# ─────────────────────────────────────────
app = FastAPI(
    title="CyberGuard Pro",
    description="""
    ## 🛡️ CyberGuard Pro - Plateforme Cybersécurité Master RSSI
    
    Plateforme complète de cybersécurité conforme RGPD.
    
    ### Modules:
    - **Network Scanner** - nmap/masscan/nuclei intégrés
    - **Firewall Analyzer** - iptables/nftables analysis
    - **Phishing Intelligence** - ML + APIs (VT, GSB, PhishTank)
    - **OSINT Framework** - Shodan, WHOIS, crt.sh, HIBP
    - **Password Auditor** - zxcvbn + hashcat benchmarks
    - **SSL/TLS Analyzer** - sslyze + testssl
    - **Steganography Lab** - LSB/DCT detection & encoding
    - **Incident Response** - MITRE ATT&CK + NIST 800-61
    - **SOC Dashboard** - Métriques temps réel
    
    ### Conformité:
    - ✅ RGPD (anonymisation IP, rétention 90j)
    - ✅ Rate limiting (1 req/sec max)
    - ✅ Logs d'audit complets
    - ✅ Authorization scope limité
    """,
    version="2.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
    lifespan=lifespan
)

# ─────────────────────────────────────────
# Middleware
# ─────────────────────────────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(GZipMiddleware, minimum_size=1000)


# Audit middleware - log every request
@app.middleware("http")
async def audit_middleware(request, call_next):
    start_time = time.time()
    response = await call_next(request)
    duration = time.time() - start_time
    
    # Log pour audit académique
    logger.info(
        f"AUDIT | {request.method} {request.url.path} | "
        f"Status: {response.status_code} | "
        f"Duration: {duration:.3f}s | "
        f"IP: {request.client.host if request.client else 'unknown'}"
    )
    return response


# ─────────────────────────────────────────
# API Routers
# ─────────────────────────────────────────
app.include_router(auth.router,          prefix="/api/auth",      tags=["Authentication"])
app.include_router(dashboard.router,     prefix="/api/dashboard", tags=["Dashboard SOC"])
app.include_router(scanner.router,       prefix="/api/scanner",   tags=["Network Scanner"])
app.include_router(firewall.router,      prefix="/api/firewall",  tags=["Firewall Analyzer"])
app.include_router(phishing.router,      prefix="/api/phishing",  tags=["Phishing Intelligence"])
app.include_router(osint.router,         prefix="/api/osint",     tags=["OSINT Framework"])
app.include_router(password_audit.router, prefix="/api/password", tags=["Password Auditor"])
app.include_router(ssl_analyzer.router,  prefix="/api/ssl",       tags=["SSL/TLS Analyzer"])
app.include_router(stego.router,         prefix="/api/stego",     tags=["Steganography Lab"])
app.include_router(terminal.router,      prefix="/api/terminal",  tags=["Pentest Terminal"])
app.include_router(incident.router,      prefix="/api/incident",  tags=["Incident Response"])
app.include_router(reports.router,       prefix="/api/reports",   tags=["Reports & Export"])


# ─────────────────────────────────────────
# WebSocket - Alertes SOC Temps Réel
# ─────────────────────────────────────────
@app.websocket("/ws/soc/{client_id}")
async def soc_websocket(websocket: WebSocket, client_id: str):
    await ws_manager.connect(websocket, client_id)
    try:
        while True:
            data = await websocket.receive_text()
            await ws_manager.send_personal(f"Echo: {data}", client_id)
    except WebSocketDisconnect:
        ws_manager.disconnect(client_id)


# ─────────────────────────────────────────
# Static Files & Frontend SPA
# ─────────────────────────────────────────
frontend_dist = Path("../frontend/dist")
if frontend_dist.exists():
    app.mount("/assets", StaticFiles(directory=str(frontend_dist / "assets")), name="assets")

    @app.get("/{full_path:path}", response_class=HTMLResponse)
    async def serve_spa(full_path: str):
        index = frontend_dist / "index.html"
        return HTMLResponse(content=index.read_text(encoding="utf-8"))


# ─────────────────────────────────────────
# Health Check
# ─────────────────────────────────────────
@app.get("/api/health", tags=["System"])
async def health_check():
    return {
        "status": "operational",
        "version": "2.0.0",
        "platform": "CyberGuard Pro",
        "timestamp": datetime.utcnow().isoformat(),
        "modules": [
            "scanner", "firewall", "phishing", "osint",
            "password", "ssl", "stego", "terminal", "incident"
        ]
    }


# ─────────────────────────────────────────
# Entry Point
# ─────────────────────────────────────────
if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info",
        access_log=True,
    )
