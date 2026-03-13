"""
Incident Response Router
MITRE ATT&CK + NIST 800-61 + Playbooks
"""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel
from typing import List, Optional
from app.core.database import get_db, Incident
from datetime import datetime
import uuid

router = APIRouter()


class IncidentCreate(BaseModel):
    title: str
    severity: str           # critical / high / medium / low
    attack_type: str
    description: str
    mitre_tactics: List[str] = []
    iocs: List[str] = []


# MITRE ATT&CK Tactics mapping
MITRE_TACTICS = {
    "TA0001": {"name": "Initial Access", "techniques": ["T1190 Exploit Public-Facing App", "T1566 Phishing", "T1078 Valid Accounts"]},
    "TA0002": {"name": "Execution", "techniques": ["T1059 Command & Scripting", "T1203 Exploitation", "T1072 Software Deployment"]},
    "TA0003": {"name": "Persistence", "techniques": ["T1053 Scheduled Task", "T1136 Create Account", "T1547 Boot Autostart"]},
    "TA0004": {"name": "Privilege Escalation", "techniques": ["T1068 Exploitation", "T1548 Abuse Elevation Control", "T1055 Process Injection"]},
    "TA0005": {"name": "Defense Evasion", "techniques": ["T1070 Indicator Removal", "T1027 Obfuscated Files", "T1036 Masquerading"]},
    "TA0006": {"name": "Credential Access", "techniques": ["T1110 Brute Force", "T1555 Credentials from Password Stores", "T1003 OS Credential Dumping"]},
    "TA0007": {"name": "Discovery", "techniques": ["T1046 Network Service Discovery", "T1082 System Info Discovery", "T1083 File Discovery"]},
    "TA0010": {"name": "Exfiltration", "techniques": ["T1041 Exfil Over C2 Channel", "T1048 Exfil Over Alt Protocol", "T1567 Exfil Over Web Service"]},
    "TA0040": {"name": "Impact", "techniques": ["T1486 Data Encrypted for Impact", "T1490 Inhibit Recovery", "T1498 Network DoS"]},
}

# Playbooks IR par type d'attaque
IR_PLAYBOOKS = {
    "ransomware": {
        "name": "Ransomware Response",
        "nist_phase": "Containment → Eradication → Recovery",
        "steps": [
            {"order": 1, "action": "ISOLER immédiatement les systèmes affectés du réseau", "priority": "CRITIQUE", "time": "< 5 min"},
            {"order": 2, "action": "Identifier Patient Zero et vecteur d'infection", "priority": "CRITIQUE", "time": "< 30 min"},
            {"order": 3, "action": "Préserver les preuves forensiques (snapshot mémoire, logs)", "priority": "HIGH", "time": "< 1h"},
            {"order": 4, "action": "Notifier la DPO (RGPD - 72h pour signalement CNIL)", "priority": "HIGH", "time": "< 2h"},
            {"order": 5, "action": "Identifier la variante du ransomware (nomoreransom.org)", "priority": "MEDIUM", "time": "< 3h"},
            {"order": 6, "action": "Évaluer si restauration backup possible", "priority": "HIGH", "time": "< 4h"},
            {"order": 7, "action": "Nettoyer et durcir l'environnement avant reprise", "priority": "HIGH", "time": "< 12h"},
        ],
        "mitre_tactics": ["TA0001", "TA0003", "TA0005", "TA0040"],
        "ioc_types": ["Hash malware", "IP C2", "Domaine C2", "Nom fichiers chiffrés"],
    },
    "phishing": {
        "name": "Phishing Response",
        "steps": [
            {"order": 1, "action": "Bloquer l'URL/domaine malveillant dans le proxy/firewall", "priority": "CRITIQUE", "time": "< 10 min"},
            {"order": 2, "action": "Identifier tous les utilisateurs ayant cliqué", "priority": "CRITIQUE", "time": "< 30 min"},
            {"order": 3, "action": "Réinitialiser les credentials des comptes exposés", "priority": "CRITIQUE", "time": "< 1h"},
            {"order": 4, "action": "Analyser les pièces jointes suspectes en sandbox", "priority": "HIGH", "time": "< 2h"},
            {"order": 5, "action": "Vérifier les activités anormales sur les comptes touchés", "priority": "HIGH", "time": "< 4h"},
            {"order": 6, "action": "Sensibiliser les utilisateurs concernés", "priority": "MEDIUM", "time": "< 24h"},
        ],
        "mitre_tactics": ["TA0001", "TA0006"],
        "ioc_types": ["URL phishing", "Email expéditeur", "Hash pièce jointe"],
    },
    "bruteforce": {
        "name": "Brute Force Response",
        "steps": [
            {"order": 1, "action": "Bloquer l'IP source dans le firewall", "priority": "CRITIQUE", "time": "< 5 min"},
            {"order": 2, "action": "Vérifier si des comptes ont été compromis", "priority": "CRITIQUE", "time": "< 30 min"},
            {"order": 3, "action": "Activer l'authentification multi-facteurs (MFA)", "priority": "HIGH", "time": "< 2h"},
            {"order": 4, "action": "Configurer account lockout policy", "priority": "HIGH", "time": "< 4h"},
            {"order": 5, "action": "Analyser l'ensemble des logs d'authentification (7 jours)", "priority": "MEDIUM", "time": "< 8h"},
        ],
        "mitre_tactics": ["TA0006"],
        "ioc_types": ["IP attaquante", "Comptes ciblés", "User-Agent"],
    },
}


@router.post("/create", summary="Créer un incident")
async def create_incident(inc: IncidentCreate, db: AsyncSession = Depends(get_db)):
    new = Incident(
        title=inc.title,
        severity=inc.severity,
        attack_type=inc.attack_type,
        description=inc.description,
        mitre_tactics=inc.mitre_tactics,
        iocs=inc.iocs,
        timeline=[{"time": datetime.utcnow().isoformat(), "action": "Incident créé", "user": "analyst"}]
    )
    db.add(new)
    await db.commit()
    return {"id": new.id, "message": "Incident créé", "severity": inc.severity}


@router.get("/list", summary="Liste des incidents")
async def list_incidents(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Incident).order_by(Incident.created_at.desc()).limit(20))
    incidents = result.scalars().all()
    return [{"id": i.id, "title": i.title, "severity": i.severity,
             "status": i.status, "attack_type": i.attack_type,
             "created_at": i.created_at.isoformat() if i.created_at else None}
            for i in incidents]


@router.get("/playbook/{attack_type}", summary="Playbook de réponse à incident")
async def get_playbook(attack_type: str):
    playbook = IR_PLAYBOOKS.get(attack_type.lower())
    if not playbook:
        available = list(IR_PLAYBOOKS.keys())
        raise HTTPException(404, f"Playbook non trouvé. Disponibles: {available}")
    return {
        "attack_type": attack_type,
        "playbook": playbook,
        "mitre_details": {tactic: MITRE_TACTICS.get(tactic) for tactic in playbook.get("mitre_tactics", [])},
        "nist_800_61_ref": "NIST SP 800-61 Rev2 - Computer Security Incident Handling Guide",
    }


@router.get("/mitre/tactics", summary="MITRE ATT&CK Tactics")
async def get_mitre_tactics():
    return {"tactics": MITRE_TACTICS, "source": "MITRE ATT&CK Framework v14", "url": "https://attack.mitre.org/"}
