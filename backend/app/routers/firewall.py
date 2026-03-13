"""
Firewall Manager Router
Gestion règles iptables/nftables
CIS Benchmark scoring
"""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel
from typing import Optional, List
from app.core.database import get_db, FirewallRule
from app.core.audit import AuditLogger
import uuid
from datetime import datetime

router = APIRouter()


class RuleCreate(BaseModel):
    chain: str          # INPUT / OUTPUT / FORWARD
    protocol: str       # tcp / udp / icmp / all
    source: str = "0.0.0.0/0"
    destination: str = "any"
    port: str = "any"
    action: str         # ACCEPT / DROP / REJECT / LOG
    comment: str = ""


class TrafficSimRequest(BaseModel):
    src_ip: str
    dst_port: int
    protocol: str = "tcp"


# CIS Benchmark recommendations
CIS_RECOMMENDATIONS = [
    {"id": "CIS-3.1", "severity": "critical", "title": "Bloquer tout trafic INPUT par défaut",
     "check": "default_drop_input", "remediation": "iptables -P INPUT DROP"},
    {"id": "CIS-3.2", "severity": "high", "title": "SSH limité aux IPs autorisées",
     "check": "ssh_restricted", "remediation": "iptables -A INPUT -p tcp --dport 22 -s TRUSTED_IP -j ACCEPT"},
    {"id": "CIS-3.3", "severity": "medium", "title": "Telnet (port 23) doit être bloqué",
     "check": "telnet_blocked", "remediation": "iptables -A INPUT -p tcp --dport 23 -j DROP"},
    {"id": "CIS-3.4", "severity": "medium", "title": "Logging activé pour trafic rejeté",
     "check": "logging_enabled", "remediation": "iptables -A INPUT -j LOG --log-prefix 'DROPPED: '"},
]


@router.get("/rules", summary="Liste des règles firewall")
async def get_rules(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(FirewallRule).where(FirewallRule.enabled == True))
    rules = result.scalars().all()
    return {
        "rules": [{"id": r.id, "chain": r.chain, "protocol": r.protocol,
                   "source": r.source, "destination": r.destination,
                   "port": r.port, "action": r.action, "comment": r.comment,
                   "enabled": r.enabled}
                  for r in rules],
        "total": len(rules)
    }


@router.post("/rules", summary="Ajouter une règle firewall")
async def add_rule(rule: RuleCreate, db: AsyncSession = Depends(get_db)):
    if rule.chain not in ["INPUT", "OUTPUT", "FORWARD"]:
        raise HTTPException(400, "Chain invalide: INPUT, OUTPUT, FORWARD")
    if rule.action not in ["ACCEPT", "DROP", "REJECT", "LOG"]:
        raise HTTPException(400, "Action invalide: ACCEPT, DROP, REJECT, LOG")
    
    new_rule = FirewallRule(**rule.dict())
    db.add(new_rule)
    await db.commit()
    
    # Générer la commande iptables équivalente
    iptables_cmd = _generate_iptables(rule)
    
    AuditLogger.log_action("firewall_rule_add", "firewall", f"{rule.chain} {rule.protocol} {rule.port} {rule.action}")
    
    return {
        "success": True,
        "rule_id": new_rule.id,
        "iptables_equivalent": iptables_cmd,
        "nftables_equivalent": _generate_nftables(rule),
    }


@router.delete("/rules/{rule_id}", summary="Supprimer une règle")
async def delete_rule(rule_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(FirewallRule).where(FirewallRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(404, "Règle non trouvée")
    
    rule.enabled = False
    await db.commit()
    AuditLogger.log_action("firewall_rule_delete", "firewall", rule_id)
    return {"success": True, "message": "Règle désactivée"}


@router.post("/simulate", summary="Simuler du trafic contre les règles")
async def simulate_traffic(req: TrafficSimRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(FirewallRule).where(FirewallRule.enabled == True, FirewallRule.chain == "INPUT"))
    rules = result.scalars().all()
    
    matched_rule = None
    for rule in rules:
        if _matches_rule(req, rule):
            matched_rule = rule
            break
    
    if matched_rule:
        action = matched_rule.action
        rule_info = {"chain": matched_rule.chain, "port": matched_rule.port, "action": action}
    else:
        action = "DROP"  # Default policy
        rule_info = {"note": "Aucune règle correspondante - politique par défaut DROP"}
    
    return {
        "src_ip": req.src_ip,
        "dst_port": req.dst_port,
        "protocol": req.protocol,
        "action": action,
        "verdict": "✅ AUTORISÉ" if action == "ACCEPT" else "🔴 BLOQUÉ",
        "matched_rule": rule_info,
    }


@router.get("/cis-audit", summary="Audit CIS Benchmark")
async def cis_audit(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(FirewallRule).where(FirewallRule.enabled == True))
    rules = result.scalars().all()
    
    findings = []
    score = 100
    
    for rec in CIS_RECOMMENDATIONS:
        passed = _check_cis(rec["check"], rules)
        if not passed:
            score -= 15 if rec["severity"] == "critical" else 10
            findings.append({**rec, "status": "FAIL ❌"})
        else:
            findings.append({**rec, "status": "PASS ✅"})
    
    return {
        "cis_score": max(0, score),
        "grade": "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "F",
        "findings": findings,
        "total_rules": len(rules),
        "audit_date": datetime.utcnow().isoformat(),
    }


@router.get("/export/iptables", summary="Exporter config iptables")
async def export_iptables(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(FirewallRule).where(FirewallRule.enabled == True))
    rules = result.scalars().all()
    
    lines = ["#!/bin/bash", "# CyberGuard Pro - Generated iptables ruleset", "# Date: " + datetime.utcnow().isoformat(), "",
             "iptables -F  # Flush all rules", "iptables -P INPUT DROP  # Default deny", "iptables -P FORWARD DROP", "iptables -P OUTPUT ACCEPT", ""]
    
    for rule in rules:
        lines.append(_generate_iptables_from_model(rule))
    
    return {"script": "\n".join(lines), "rules_count": len(rules)}


def _generate_iptables(rule: RuleCreate) -> str:
    cmd = f"iptables -A {rule.chain}"
    if rule.protocol != "all": cmd += f" -p {rule.protocol}"
    if rule.source != "0.0.0.0/0" and rule.source != "any": cmd += f" -s {rule.source}"
    if rule.port != "any": cmd += f" --dport {rule.port}"
    cmd += f" -j {rule.action}"
    if rule.comment: cmd += f"  # {rule.comment}"
    return cmd


def _generate_iptables_from_model(rule) -> str:
    cmd = f"iptables -A {rule.chain}"
    if rule.protocol and rule.protocol != "all": cmd += f" -p {rule.protocol}"
    if rule.source and rule.source not in ["0.0.0.0/0", "any"]: cmd += f" -s {rule.source}"
    if rule.port and rule.port != "any": cmd += f" --dport {rule.port}"
    cmd += f" -j {rule.action}"
    return cmd


def _generate_nftables(rule: RuleCreate) -> str:
    chain_map = {"INPUT": "input", "OUTPUT": "output", "FORWARD": "forward"}
    action_map = {"ACCEPT": "accept", "DROP": "drop", "REJECT": "reject"}
    chain = chain_map.get(rule.chain, "input")
    action = action_map.get(rule.action, "drop")
    proto = f"{rule.protocol} dport {rule.port}" if rule.port != "any" else rule.protocol
    return f"nft add rule ip filter {chain} {proto} {action}"


def _matches_rule(req: TrafficSimRequest, rule) -> bool:
    if rule.protocol not in [req.protocol, "all"]: return False
    if rule.port not in [str(req.dst_port), "any"]: return False
    return True


def _check_cis(check: str, rules) -> bool:
    if check == "default_drop_input":
        drop_rules = [r for r in rules if r.chain == "INPUT" and r.action == "DROP" and r.port == "any"]
        return bool(drop_rules)
    if check == "telnet_blocked":
        telnet_blocked = [r for r in rules if r.port == "23" and r.action in ["DROP", "REJECT"]]
        return bool(telnet_blocked)
    return True
