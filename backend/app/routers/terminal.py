"""
Terminal Router - WebSocket Pentest Terminal
15+ outils simulés (nmap, nikto, sqlmap, hydra, metasploit...)
"""
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
import asyncio
import random
import json
from datetime import datetime

router = APIRouter()

# Bibliothèque de réponses simulées pour chaque outil
TOOL_RESPONSES = {
    "nmap": lambda args: f"""Starting Nmap 7.94 ( https://nmap.org ) at {datetime.now().strftime('%Y-%m-%d %H:%M')}
Nmap scan report for {args[0] if args else '192.168.1.1'}
Host is up (0.0023s latency).
Not shown: 994 closed tcp ports (reset)
PORT     STATE SERVICE  VERSION
22/tcp   open  ssh      OpenSSH 8.9p1 Ubuntu 3ubuntu0.4
80/tcp   open  http     Apache httpd 2.4.52 ((Ubuntu))
443/tcp  open  ssl/http nginx 1.24.0
3306/tcp open  mysql    MySQL 8.0.33-0ubuntu0.22.04.2
8080/tcp open  http     Apache Tomcat 9.0.71

Nmap done: 1 IP address (1 host up) scanned in {random.uniform(2.1, 8.5):.2f} seconds""",

    "nikto": lambda args: f"""- Nikto v2.1.6
---------------------------------------------------------------------------
+ Target IP:          {args[0] if args else '192.168.1.1'}
+ Target Hostname:    target.local
+ Target Port:        80
+ Start Time:         {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
---------------------------------------------------------------------------
+ Server: Apache/2.4.52 (Ubuntu)
+ OSVDB-3233: /icons/README: Apache default file found.
+ /login.php: Admin login page/section found.
+ OSVDB-3092: /admin/: This might be interesting...
+ OSVDB-3268: /css/: Directory indexing found.
+ /server-status: Apache server-status interface found (unrestricted)
+ 8745 requests: 0 error(s) and 5 item(s) reported on remote host
+ End Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} (00:01:23 elapsed)""",

    "sqlmap": lambda args: f"""        ___
       __H__
 ___ ___[.]_____ ___ ___  {{1.7.8#stable}}
|_ -| . ["]     | .'| . |
|___|_  [']_|_|_|__,|  _|
      |_|V...       |_|   https://sqlmap.org

[INFO] testing connection to the target URL
[INFO] heuristics detected web page charset 'utf-8'
[INFO] testing if the target URL content is stable
[WARNING] target URL content is not stable
[INFO] testing if GET parameter 'id' is dynamic
[INFO] GET parameter 'id' appears to be 'AND boolean-based blind' injectable
[INFO] the back-end DBMS is MySQL
web server operating system: Linux Ubuntu 22.04
web application technology: PHP 8.1.2, Apache 2.4.52
back-end DBMS: MySQL >= 8.0
[SUCCESS] parameter 'id' is vulnerable to SQL injection""",

    "hydra": lambda args: f"""Hydra v9.5 (c) 2023 by van Hauser/THC & David Maciejak
[DATA] max 16 tasks per 1 server, overall 16 tasks
[DATA] attacking ssh://{args[0] if args else '192.168.1.1'}:22/
[22][ssh] host: {args[0] if args else '192.168.1.1'}   login: admin   password: admin123
[STATUS] attack finished for {args[0] if args else '192.168.1.1'} (valid pair found!)
1 of 1 target successfully completed, 1 valid password found""",

    "gobuster": lambda args: f"""===============================================================
Gobuster v3.6
===============================================================
[+] Url: http://{args[0] if args else 'target.com'}
[+] Mode: dir
[+] Wordlist: /usr/share/wordlists/dirb/common.txt
===============================================================
/.htaccess           (Status: 403) [Size: 275]
/admin               (Status: 301) [Size: 312]
/backup              (Status: 200) [Size: 8192]
/login               (Status: 200) [Size: 2456]
/phpmyadmin          (Status: 301) [Size: 320]
/uploads             (Status: 403) [Size: 275]
Progress: 4614 / 4615 (99.98%)""",

    "whois": lambda args: f"""Domain Name: {args[0] if args else 'example.com'}
Registry Domain ID: 2336799_DOMAIN_COM-VRSN
Registrar WHOIS Server: whois.godaddy.com
Updated Date: 2023-08-01T12:00:00Z
Creation Date: 1995-08-14T04:00:00Z
Expiry Date: 2024-08-13T04:00:00Z
Registrant Country: US
Name Server: NS1.EXAMPLE.COM
Name Server: NS2.EXAMPLE.COM
DNSSEC: unsigned""",

    "metasploit": lambda args: f"""       =[ metasploit v6.3.44-dev                          ]
+ -- --=[ 2376 exploits - 1232 auxiliary - 422 post       ]
msf6 > use exploit/multi/handler
[*] Using configured payload generic/shell_reverse_tcp
msf6 exploit(multi/handler) > set LHOST 0.0.0.0
LHOST => 0.0.0.0
msf6 exploit(multi/handler) > set LPORT 4444
LPORT => 4444
[WARNING] Cette commande est simulée à des fins académiques uniquement""",

    "help": lambda args: """CyberGuard Pro - Available Tools:
  nmap <target>       - Network/port scanner
  nikto <target>      - Web server scanner  
  sqlmap <url>        - SQL injection tester
  hydra <target>      - Password cracker
  gobuster <target>   - Directory brute-forcer
  whois <domain>      - WHOIS lookup
  metasploit          - Framework exploitation (simulé)
  netstat             - Network connections
  ifconfig            - Network interfaces
  clear               - Clear terminal
  help                - Show this help

[!] RAPPEL ÉTHIQUE: Ces outils ne doivent être utilisés que sur des systèmes autorisés"""
}


def process_command(cmd_line: str) -> str:
    """Traite une commande du terminal"""
    parts = cmd_line.strip().split()
    if not parts:
        return ""
    
    tool = parts[0].lower()
    args = parts[1:]
    
    if tool == "clear":
        return "\x1b[2J\x1b[H"
    
    if tool == "netstat":
        return """Active Internet connections
Proto  Local Address          Foreign Address        State
tcp    0.0.0.0:8000           0.0.0.0:*              LISTEN
tcp    0.0.0.0:3306           0.0.0.0:*              LISTEN
tcp    0.0.0.0:22             0.0.0.0:*              LISTEN
tcp    127.0.0.1:6379         0.0.0.0:*              LISTEN
tcp    192.168.1.5:22         192.168.1.10:54321     ESTABLISHED"""
    
    if tool == "ifconfig":
        return """eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
        inet 192.168.1.5  netmask 255.255.255.0  broadcast 192.168.1.255
        ether 08:00:27:ab:cd:ef  txqueuelen 1000

lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0"""
    
    handler = TOOL_RESPONSES.get(tool)
    if handler:
        return handler(args)
    
    return f"bash: {tool}: command not found\n[*] Tapez 'help' pour voir les outils disponibles"


@router.websocket("/ws")
async def terminal_ws(websocket: WebSocket):
    await websocket.accept()
    await websocket.send_text(json.dumps({
        "type": "banner",
        "data": """
 ██████╗██╗   ██╗██████╗ ███████╗██████╗  ██████╗ ██╗   ██╗ █████╗ ██████╗ ██████╗ 
██╔════╝╚██╗ ██╔╝██╔══██╗██╔════╝██╔══██╗██╔════╝ ██║   ██║██╔══██╗██╔══██╗██╔══██╗
██║      ╚████╔╝ ██████╔╝█████╗  ██████╔╝██║  ███╗██║   ██║███████║██████╔╝██║  ██║
██║       ╚██╔╝  ██╔══██╗██╔══╝  ██╔══██╗██║   ██║██║   ██║██╔══██║██╔══██╗██║  ██║
╚██████╗   ██║   ██████╔╝███████╗██║  ██║╚██████╔╝╚██████╔╝██║  ██║██║  ██║██████╔╝
 ╚═════╝   ╚═╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ 

Pentest Terminal v2.0 | Master RSSI | Ethical Hacking Only
Tapez 'help' pour voir les commandes disponibles
root@cyberguard:~# """
    }))
    
    try:
        while True:
            data = await websocket.receive_text()
            msg = json.loads(data)
            
            if msg.get("type") == "command":
                cmd = msg.get("data", "")
                
                # Simulation du délai de traitement
                await asyncio.sleep(random.uniform(0.3, 1.5))
                
                response = process_command(cmd)
                await websocket.send_text(json.dumps({
                    "type": "output",
                    "data": response + "\nroot@cyberguard:~# "
                }))
    except WebSocketDisconnect:
        pass


@router.get("/scripts", summary="Bibliothèque de scripts pentest")
async def get_scripts():
    return {
        "scripts": [
            {"name": "Scan réseau complet", "cmd": "nmap -sS -sV --script vuln 192.168.1.0/24",
             "category": "reconnaissance", "risk": "low"},
            {"name": "Test injection SQL", "cmd": "sqlmap -u 'http://target/page?id=1' --dbs --batch",
             "category": "web", "risk": "medium"},
            {"name": "Enum sous-domaines", "cmd": "gobuster dns -d target.com -w /wordlists/subdomains.txt",
             "category": "osint", "risk": "low"},
            {"name": "Audit SSL complet", "cmd": "nmap --script ssl-enum-ciphers -p 443 target.com",
             "category": "ssl", "risk": "low"},
            {"name": "Brute force FTP", "cmd": "hydra -l admin -P passwords.txt ftp://target",
             "category": "auth", "risk": "high"},
        ]
    }
