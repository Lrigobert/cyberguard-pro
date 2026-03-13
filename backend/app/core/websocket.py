"""
WebSocket Connection Manager
Alertes SOC en temps réel (Redis Pub/Sub)
"""
from fastapi import WebSocket
from typing import Dict
import json
import asyncio
from datetime import datetime


class ConnectionManager:
    def __init__(self):
        self.active_connections: Dict[str, WebSocket] = {}

    async def connect(self, websocket: WebSocket, client_id: str):
        await websocket.accept()
        self.active_connections[client_id] = websocket

    def disconnect(self, client_id: str):
        if client_id in self.active_connections:
            del self.active_connections[client_id]

    async def send_personal(self, message: str, client_id: str):
        if client_id in self.active_connections:
            try:
                await self.active_connections[client_id].send_text(message)
            except Exception:
                self.disconnect(client_id)

    async def broadcast(self, message: dict):
        """Diffuse une alerte à tous les clients SOC"""
        payload = json.dumps({**message, "timestamp": datetime.utcnow().isoformat()})
        disconnected = []
        for client_id, ws in self.active_connections.items():
            try:
                await ws.send_text(payload)
            except Exception:
                disconnected.append(client_id)
        for cid in disconnected:
            self.disconnect(cid)

    async def send_alert(self, alert_type: str, severity: str, details: dict):
        """Envoi d'alerte structurée"""
        await self.broadcast({
            "type": "alert",
            "alert_type": alert_type,
            "severity": severity,
            "details": details,
        })
