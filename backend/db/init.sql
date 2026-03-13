-- ============================================
-- CyberGuard Pro - MySQL Database Init
-- Compatible MySQL Workbench 8.0
-- Charset: utf8mb4 | Engine: InnoDB
-- ============================================

CREATE DATABASE IF NOT EXISTS cyberguard
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE cyberguard;

-- Tables créées automatiquement par SQLAlchemy/Alembic
-- Ce script initialise uniquement les données de base

-- ─────────────────────────────
-- Utilisateur admin par défaut
-- (mot de passe: Admin@CyberGuard2024!)
-- ─────────────────────────────
INSERT IGNORE INTO users (id, username, email, hashed_password, role, is_active, created_at)
VALUES (
  UUID(),
  'admin',
  'admin@cyberguard.local',
  -- Hash Argon2 de "Admin@CyberGuard2024!" (généré par l'app au démarrage)
  '$argon2id$v=19$m=65536,t=3,p=4$placeholder',
  'admin',
  1,
  NOW()
);

-- ─────────────────────────────
-- Règles Firewall par défaut (CIS Benchmark)
-- ─────────────────────────────
INSERT IGNORE INTO firewall_rules (id, chain, protocol, source, destination, port, action, comment, enabled)
VALUES
  (UUID(), 'INPUT',  'tcp', '0.0.0.0/0', 'any', '22',   'ACCEPT', 'SSH - Limiter aux IPs autorisées en prod', 1),
  (UUID(), 'INPUT',  'tcp', '0.0.0.0/0', 'any', '80',   'ACCEPT', 'HTTP entrant', 1),
  (UUID(), 'INPUT',  'tcp', '0.0.0.0/0', 'any', '443',  'ACCEPT', 'HTTPS entrant', 1),
  (UUID(), 'INPUT',  'tcp', '0.0.0.0/0', 'any', '8000', 'ACCEPT', 'API FastAPI', 1),
  (UUID(), 'INPUT',  'icmp','0.0.0.0/0', 'any', 'any',  'ACCEPT', 'Ping autorisé', 1),
  (UUID(), 'INPUT',  'all', '0.0.0.0/0', 'any', 'any',  'DROP',   'Bloquer tout le reste', 1),
  (UUID(), 'OUTPUT', 'all', 'any',        'any', 'any',  'ACCEPT', 'Tout autoriser en sortie', 1),
  (UUID(), 'FORWARD','all', '0.0.0.0/0', 'any', 'any',  'DROP',   'Pas de forwarding', 1);
