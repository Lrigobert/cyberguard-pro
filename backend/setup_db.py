import asyncio
import pymysql
import sys
import os

# Ensure backend is in path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

async def main():
    print("1. Cr\u00e9ation de la base de donn\u00e9es 'cyberguard'...")
    # Connexion sans base de donn\u00e9es pour la cr\u00e9er
    try:
        conn = pymysql.connect(host='127.0.0.1', user='root', password='root_cyberguard2024')
        cursor = conn.cursor()
        cursor.execute('CREATE DATABASE IF NOT EXISTS cyberguard CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;')
        conn.commit()
        conn.close()
        print("Base de donn\u00e9es cr\u00e9\u00e9e avec succ\u00e8s.")
    except Exception as e:
        print(f"Erreur lors de la cr\u00e9ation de la base de donn\u00e9es: {e}")
        return

    print("2. Cr\u00e9ation des tables via SQLAlchemy...")
    from app.core.database import init_db
    try:
        await init_db()
        print("Tables cr\u00e9\u00e9es avec succ\u00e8s.")
    except Exception as e:
        print(f"Erreur lors de la cr\u00e9ation des tables: {e}")
        return

    print("3. Insertion des donn\u00e9es initiales...")
    try:
        conn = pymysql.connect(host='127.0.0.1', user='root', password='root_cyberguard2024', database='cyberguard')
        cursor = conn.cursor()
        
        # Read init.sql
        init_sql_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'db', 'init.sql')
        with open(init_sql_path, 'r', encoding='utf-8') as f:
            sql_script = f.read()
            
        # Pymysql doesn't execute multiple statements natively without configuration, 
        # so we extract the INSERT statements or execute them one by one.
        # But we can also just execute the specific inserts since we know what they are.
        
        # Insert admin
        cursor.execute('''
        INSERT IGNORE INTO users (id, username, email, hashed_password, role, is_active, created_at)
        VALUES (UUID(), 'admin', 'admin@cyberguard.local', '$argon2id$v=19$m=65536,t=3,p=4$placeholder', 'admin', 1, NOW())
        ''')
        
        # Insert firewall rules
        rules = [
            ("INPUT", "tcp", "0.0.0.0/0", "any", "22", "ACCEPT", "SSH - Limiter aux IPs autorisées en prod", 1),
            ("INPUT", "tcp", "0.0.0.0/0", "any", "80", "ACCEPT", "HTTP entrant", 1),
            ("INPUT", "tcp", "0.0.0.0/0", "any", "443", "ACCEPT", "HTTPS entrant", 1),
            ("INPUT", "tcp", "0.0.0.0/0", "any", "8000", "ACCEPT", "API FastAPI", 1),
            ("INPUT", "icmp", "0.0.0.0/0", "any", "any", "ACCEPT", "Ping autorisé", 1),
            ("INPUT", "all", "0.0.0.0/0", "any", "any", "DROP", "Bloquer tout le reste", 1),
            ("OUTPUT", "all", "any", "any", "any", "ACCEPT", "Tout autoriser en sortie", 1),
            ("FORWARD","all", "0.0.0.0/0", "any", "any", "DROP", "Pas de forwarding", 1)
        ]
        
        for r in rules:
            cursor.execute('''
            INSERT IGNORE INTO firewall_rules (id, chain, protocol, source, destination, port, action, comment, enabled)
            VALUES (UUID(), %s, %s, %s, %s, %s, %s, %s, %s)
            ''', r)
        
        conn.commit()
        conn.close()
        print("Donn\u00e9es initiales ins\u00e9r\u00e9es avec succ\u00e8s.")
    except Exception as e:
        print(f"Erreur lors de l'insertion des donn\u00e9es: {e}")

if __name__ == "__main__":
    asyncio.run(main())
