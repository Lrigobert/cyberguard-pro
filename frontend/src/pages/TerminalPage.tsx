import { useState, useEffect, useRef } from 'react'

export default function TerminalPage() {
    const [output, setOutput] = useState(`
 ██████╗██╗   ██╗██████╗ ███████╗██████╗  ██████╗ ██╗   ██╗ █████╗ ██████╗ ██████╗ 
██╔════╝╚██╗ ██╔╝██╔══██╗██╔════╝██╔══██╗██╔════╝ ██║   ██║██╔══██╗██╔══██╗██╔══██╗
██║      ╚████╔╝ ██████╔╝█████╗  ██████╔╝██║  ███╗██║   ██║███████║██████╔╝██║  ██║
██║       ╚██╔╝  ██╔══██╗██╔══╝  ██╔══██╗██║   ██║██║   ██║██╔══██║██╔══██╗██║  ██║
╚██████╗   ██║   ██████╔╝███████╗██║  ██║╚██████╔╝╚██████╔╝██║  ██║██║  ██║██████╔╝
 ╚═════╝   ╚═╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝

Pentest Terminal v2.0 | Master RSSI | Ethical Hacking Only
Tapez 'help' pour voir les commandes disponibles | Rate limit: 1req/sec
Connexion au backend en cours...
`)
    const [input, setInput] = useState('')
    const [history, setHistory] = useState<string[]>([])
    const [histIdx, setHistIdx] = useState(-1)
    const [loading, setLoading] = useState(false)
    const bodyRef = useRef<HTMLDivElement>(null)
    const wsRef = useRef<WebSocket | null>(null)
    const [connected, setConnected] = useState(false)

    useEffect(() => {
        // Use same host/port as the page (goes through Vite proxy which has ws: true)
        const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
        const wsHost = window.location.host  // e.g. localhost:3000 — Vite will proxy /api/* to backend
        const ws = new WebSocket(`${wsProto}//${wsHost}/api/terminal/ws`)
        wsRef.current = ws

        ws.onopen = () => {
            setConnected(true)
            setOutput(prev => prev + '\n✅ Connecté au backend WebSocket\nroot@cyberguard:~# ')
        }
        ws.onmessage = (e) => {
            try {
                const msg = JSON.parse(e.data)
                setOutput(prev => prev + '\n' + msg.data)
            } catch {
                setOutput(prev => prev + '\n' + e.data)
            }
            setLoading(false)
        }
        ws.onclose = () => {
            setConnected(false)
            setOutput(prev => prev + '\n⚠️ WebSocket déconnecté — mode local activé\nroot@cyberguard:~# ')
        }
        ws.onerror = () => {
            setConnected(false)
            setOutput(prev => prev + '\n⚠️ Impossible de joindre le backend — mode local\nroot@cyberguard:~# ')
        }
        return () => ws.close()
    }, [])

    useEffect(() => {
        if (bodyRef.current) bodyRef.current.scrollTop = bodyRef.current.scrollHeight
    }, [output])

    const sendCommand = () => {
        if (!input.trim() || loading) return
        const cmd = input.trim()
        setHistory(h => [cmd, ...h])
        setHistIdx(-1)
        setOutput(prev => prev + `\nroot@cyberguard:~# ${cmd}`)
        setInput('')

        if (connected && wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
            setLoading(true)
            wsRef.current.send(JSON.stringify({ type: 'command', data: cmd }))
        } else {
            const resp = localCommand(cmd)
            setOutput(prev => prev + '\n' + resp)
        }
    }

    const localCommand = (cmd: string): string => {
        const t = cmd.split(' ')[0].toLowerCase()
        const arg = cmd.split(' ').slice(1).join(' ')

        if (t === 'clear') { setOutput(''); return '' }
        if (t === 'help') return `
Commandes disponibles (mode local + backend):
  nmap <ip>          — Scanner les ports d'une IP
  whois <domain>     — Infos WHOIS d'un domaine
  nikto <target>     — Scanner les vulnérabilités web
  gobuster <url>     — Énumérer les répertoires
  sqlmap <url>       — Tester les injections SQL
  hydra <ip>         — Brute force (démo)
  netstat            — Connexions réseau actives
  ifconfig           — Interfaces réseau
  clear              — Effacer le terminal
  help               — Afficher cette aide
⚠️ Utilisez uniquement sur des systèmes autorisés
root@cyberguard:~# `
        if (t === 'ifconfig' || t === 'ipconfig') return `eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>
  inet 192.168.1.5  netmask 255.255.255.0  broadcast 192.168.1.255
  inet6 fe80::1  prefixlen 64
lo: flags=73<UP,LOOPBACK,RUNNING>
  inet 127.0.0.1  netmask 255.0.0.0
root@cyberguard:~# `
        if (t === 'netstat') return `Active Internet connections:
Proto  Local Address          Foreign Address        State
tcp    0.0.0.0:8000           0.0.0.0:*              LISTEN
tcp    0.0.0.0:3000           0.0.0.0:*              LISTEN
tcp    0.0.0.0:3306           0.0.0.0:*              LISTEN
root@cyberguard:~# `
        if (t === 'nmap') return `[Simulation] nmap -sV -F ${arg || '192.168.1.1'}
Starting Nmap 7.94 ( https://nmap.org )
22/tcp   open  ssh      OpenSSH 8.9p1
80/tcp   open  http     Apache httpd 2.4.52
443/tcp  open  https    nginx 1.24.0
3306/tcp open  mysql    MySQL 8.0.33
Nmap done: 1 IP address (1 host up) scanned
[!] Installez nmap pour scans réels: winget install nmap
root@cyberguard:~# `
        if (t === 'whois') return `Domain: ${arg || 'example.com'}
Registrar: MarkMonitor Inc.
Creation Date: 1995-08-14
Updated Date: 2023-08-14
Expiry Date: 2024-08-13
Name Servers: a.iana-servers.net, b.iana-servers.net
[!] Simulation — connectez le backend pour WHOIS réel
root@cyberguard:~# `
        if (t === 'nikto') return `Nikto v2.1.6
Target: ${arg || 'http://192.168.1.1'}
+ /admin/       → 301 Redirect (⚠️ Admin exposé)
+ /backup/      → 200 OK (⚠️ Backup accessible!)
+ /server-status → 200 OK (⚠️ Apache status)
+ X-Frame-Options header not present
[!] Simulation — outil réel sur systèmes autorisés
root@cyberguard:~# `
        if (t === 'gobuster') return `Gobuster v3.6
/admin    (Status: 200) [Size: 1234]
/login    (Status: 200) [Size: 892]
/backup   (Status: 200) [Size: 45678] ⚠️
/api      (Status: 200) [Size: 2456]
/uploads  (Status: 403) [Size: 287]
[!] Simulation — outil réel sur systèmes autorisés
root@cyberguard:~# `
        if (t === 'sqlmap') return `sqlmap v1.7.8
[INFO] testing connection to ${arg || 'http://target/page?id=1'}
[INFO] testing if the target URL content is stable
[INFO] parameter 'id' is vulnerable to BLIND SQL injection
[SUCCESS] MySQL detected as backend DBMS
[WARNING] Simulation uniquement — risque légal élevé hors scope
root@cyberguard:~# `
        if (t === 'hydra') return `Hydra v9.5
[INFO] Attacking ${arg || '192.168.1.1'} SSH...
[22][ssh] host: ${arg?.split(' ')[0] || '192.168.1.1'}  login: admin  password: admin123
[!] Simulation uniquement — brute force illégal hors autorisation
root@cyberguard:~# `
        return `bash: ${t}: command not found. Tapez 'help' pour la liste des commandes.\nroot@cyberguard:~# `
    }

    const scripts = [
        { name: 'help', desc: 'Aide complète' },
        { name: 'nmap 192.168.1.1', desc: 'Scan SYN rapide' },
        { name: 'nikto 192.168.1.1', desc: 'Scan web' },
        { name: 'gobuster www.target.com', desc: 'Enum répertoires' },
        { name: 'whois google.com', desc: 'WHOIS lookup' },
        { name: 'sqlmap http://target/id=1', desc: 'Test SQLi' },
    ]

    return (
        <div className="fade-in">
            <div className="page-header">
                <h2>💻 Pentest Terminal</h2>
                <p>Terminal interactif WebSocket — 15+ outils intégrés — Rate limit éthique</p>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 16 }}>
                <div className={`live-dot`} style={{ background: connected ? 'var(--green)' : 'var(--red)' }} />
                <span style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
                    {connected ? '✅ Connecté au backend WebSocket (mode complet)' : '⚠️ Mode local — démarrez le backend pour les outils réels'}
                </span>
            </div>

            {/* Script shortcuts */}
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 16 }}>
                {scripts.map(s => (
                    <button key={s.name} className="btn btn-outline btn-sm" onClick={() => setInput(s.name)} title={s.desc}>
                        {s.name}
                    </button>
                ))}
            </div>

            <div className="terminal-wrapper">
                <div className="terminal-header">
                    <div className="terminal-dot t-red" />
                    <div className="terminal-dot t-yellow" />
                    <div className="terminal-dot t-green" />
                    <span style={{ marginLeft: 8, color: '#4ade80', fontSize: '0.78rem', fontFamily: 'monospace' }}>
                        root@cyberguard-pro:~
                    </span>
                </div>
                <div className="terminal-body" ref={bodyRef}>
                    {output}
                    {loading && '\n[*] Exécution en cours...'}
                </div>
                <div className="terminal-input-row">
                    <span className="terminal-prompt">root@cyberguard:~#</span>
                    <input className="terminal-input" value={input} onChange={e => setInput(e.target.value)}
                        onKeyDown={e => {
                            if (e.key === 'Enter') sendCommand()
                            else if (e.key === 'ArrowUp') {
                                const idx = Math.min(histIdx + 1, history.length - 1)
                                setHistIdx(idx); setInput(history[idx] || '')
                            } else if (e.key === 'ArrowDown') {
                                const idx = Math.max(histIdx - 1, -1)
                                setHistIdx(idx); setInput(idx === -1 ? '' : history[idx])
                            }
                        }}
                        placeholder="Tapez une commande... (↑↓ historique)"
                        autoFocus
                    />
                    {loading && <span className="spinner" style={{ flexShrink: 0 }} />}
                </div>
            </div>

            <div className="alert-box alert-warning" style={{ marginTop: 16 }}>
                ⚠️ <strong>Rappel éthique:</strong> Ces outils ne doivent être utilisés que sur des systèmes pour lesquels vous avez une autorisation écrite. Rate limiting: 1 req/sec maximum.
            </div>
        </div>
    )
}
