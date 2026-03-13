"""
Audit Logger - Conformité RGPD
Traçabilité complète pour audit académique
"""
from datetime import datetime
from loguru import logger
import hashlib
import json


class AuditLogger:
    @staticmethod
    def anonymize_ip(ip: str) -> str:
        """Anonymise une IP (RGPD)"""
        if not ip or ip == "unknown":
            return "0.0.0.0"
        parts = ip.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.xxx.xxx"
        return hashlib.sha256(ip.encode()).hexdigest()[:16]

    @staticmethod
    def log_action(
        action: str,
        module: str,
        target: str = "",
        user: str = "anonymous",
        result: str = "success",
        details: dict = None
    ):
        """Log standardisé pour audit"""
        entry = {
            "timestamp": datetime.utcnow().isoformat(),
            "action": action,
            "module": module,
            "target": target[:50] + "..." if len(target) > 50 else target,
            "user": user,
            "result": result,
            "details": details or {}
        }
        logger.bind(audit=True).info(json.dumps(entry))
        return entry
