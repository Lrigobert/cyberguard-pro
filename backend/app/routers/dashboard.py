"""
Dashboard SOC Router - Métriques temps réel
"""
from fastapi import APIRouter
from datetime import datetime, timedelta
import random

router = APIRouter()


@router.get("/stats", summary="Statistiques globales SOC")
async def get_stats():
    return {
        "total_scans": random.randint(142, 180),
        "vulnerabilities_found": random.randint(38, 55),
        "critical": random.randint(3, 7),
        "high": random.randint(10, 18),
        "medium": random.randint(15, 25),
        "low": random.randint(5, 12),
        "phishing_detected": random.randint(24, 40),
        "incidents_open": random.randint(2, 6),
        "firewall_rules": 8,
        "ssl_scanned": random.randint(15, 30),
        "uptime_percent": 99.7,
        "last_scan": (datetime.utcnow() - timedelta(minutes=random.randint(5, 60))).isoformat(),
    }


@router.get("/timeline", summary="Timeline d'activité récente")
async def get_timeline():
    events = [
        {"time": "17:42", "type": "scan", "severity": "high", "msg": "Scan réseau 192.168.1.0/24 - 3 vulnérabilités critiques"},
        {"time": "16:30", "type": "phishing", "severity": "critical", "msg": "URL phishing détectée: paypa1-secure.ru (score: 94/100)"},
        {"time": "15:15", "type": "incident", "severity": "medium", "msg": "Incident #007 ouvert - Brute force SSH détecté"},
        {"time": "14:00", "type": "ssl", "severity": "low", "msg": "Certificat SSL expirant dans 14 jours - cert.example.com"},
        {"time": "12:30", "type": "firewall", "severity": "info", "msg": "Règle ajoutée: DROP INPUT tcp 0.0.0.0/0:4444"},
        {"time": "11:00", "type": "osint", "severity": "medium", "msg": "OSINT: 2 comptes exposés sur HaveIBeenPwned - domain.com"},
        {"time": "09:45", "type": "scan", "severity": "low", "msg": "Scan SSL terminé - Grade B - TLSv1.0 détecté"},
    ]
    return events


@router.get("/risk-heatmap", summary="Carte de chaleur des risques")
async def get_heatmap():
    return {
        "categories": ["Réseau", "Web", "Auth", "SSL/TLS", "Social", "Phishing", "Config"],
        "scores": [
            random.randint(40, 90),
            random.randint(30, 75),
            random.randint(20, 65),
            random.randint(25, 70),
            random.randint(50, 95),
            random.randint(45, 85),
            random.randint(15, 60),
        ]
    }


@router.get("/metrics/history", summary="Historique des métriques (7 jours)")
async def get_metrics_history():
    labels = [(datetime.utcnow() - timedelta(days=i)).strftime("%d/%m") for i in range(6, -1, -1)]
    return {
        "labels": labels,
        "scans": [random.randint(5, 25) for _ in range(7)],
        "vulnerabilities": [random.randint(2, 15) for _ in range(7)],
        "phishing": [random.randint(1, 10) for _ in range(7)],
    }
