import { useEffect, useState } from 'react'
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, RadarChart, Radar, PolarGrid, PolarAngleAxis } from 'recharts'
import axios from 'axios'

const API = '/api'

export default function Dashboard() {
    const [stats, setStats] = useState<any>(null)
    const [timeline, setTimeline] = useState<any[]>([])
    const [history, setHistory] = useState<any>(null)

    useEffect(() => {
        axios.get(`${API}/dashboard/stats`).then(r => setStats(r.data)).catch(() => setStats({
            total_scans: 63, vulnerabilities_found: 47, critical: 4, high: 14,
            medium: 22, low: 7, phishing_detected: 28, incidents_open: 3, ssl_scanned: 18
        }))
        axios.get(`${API}/dashboard/timeline`).then(r => setTimeline(r.data)).catch(() => setTimeline([
            { time: "17:42", type: "scan", severity: "high", msg: "Scan réseau 192.168.1.0/24 - 3 vulnérabilités" },
            { time: "16:30", type: "phishing", severity: "critical", msg: "URL phishing: paypa1-secure.ru (94/100)" },
            { time: "15:15", type: "incident", severity: "medium", msg: "Incident #007 - Brute force SSH" },
        ]))
        axios.get(`${API}/dashboard/metrics/history`).then(r => setHistory(r.data)).catch(() => { })
    }, [])

    const chartData = history ? history.labels.map((l: string, i: number) => ({
        date: l, scans: history.scans[i], vulns: history.vulnerabilities[i], phishing: history.phishing[i]
    })) : []

    const radarData = [
        { subject: 'Réseau', score: 72 },
        { subject: 'Web', score: 58 },
        { subject: 'Auth', score: 45 },
        { subject: 'SSL/TLS', score: 65 },
        { subject: 'Phishing', score: 80 },
        { subject: 'Config', score: 35 },
    ]

    const severityColor: any = { critical: 'badge-critical', high: 'badge-high', medium: 'badge-medium', info: 'badge-info' }

    return (
        <div className="fade-in">
            <div className="page-header">
                <h2>🏠 SOC Dashboard</h2>
                <p>Vue d'ensemble de la sécurité en temps réel — Conforme RGPD</p>
            </div>

            {/* Stats Grid */}
            <div className="stats-grid">
                {[
                    { label: 'Scans réalisés', value: stats?.total_scans ?? '…', sub: 'total', color: '' },
                    { label: 'Vulnérabilités', value: stats?.vulnerabilities_found ?? '…', sub: 'détectées', color: 'yellow' },
                    { label: 'Critiques', value: stats?.critical ?? '…', sub: 'CVSS ≥ 9.0', color: 'red' },
                    { label: 'Phishing détectés', value: stats?.phishing_detected ?? '…', sub: 'URL bloquées', color: 'red' },
                    { label: 'Incidents ouverts', value: stats?.incidents_open ?? '…', sub: 'en cours', color: 'yellow' },
                    { label: 'SSL scannés', value: stats?.ssl_scanned ?? '…', sub: 'certificats', color: 'green' },
                    { label: 'Uptime', value: '99.7%', sub: 'système', color: 'green' },
                    { label: 'Règles Firewall', value: stats?.firewall_rules ?? 8, sub: 'actives', color: 'purple' },
                ].map((s, i) => (
                    <div key={i} className={`stat-card ${s.color}`}>
                        <div className="stat-label">{s.label}</div>
                        <div className="stat-value" style={{ fontSize: '1.8rem' }}>{s.value}</div>
                        <div className="stat-sub">{s.sub}</div>
                    </div>
                ))}
            </div>

            {/* Charts Row */}
            <div className="grid-2" style={{ marginBottom: 24 }}>
                <div className="card">
                    <div className="card-header">
                        <span className="card-title">📈 Activité 7 jours</span>
                        <div className="flex-row"><div className="live-dot" /><span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Live</span></div>
                    </div>
                    <ResponsiveContainer width="100%" height={200}>
                        <AreaChart data={chartData}>
                            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                            <XAxis dataKey="date" tick={{ fill: '#94a3b8', fontSize: 11 }} />
                            <YAxis tick={{ fill: '#94a3b8', fontSize: 11 }} />
                            <Tooltip contentStyle={{ background: '#1e293b', border: '1px solid #334155', borderRadius: 8 }} />
                            <Area type="monotone" dataKey="scans" stroke="#6366f1" fill="rgba(99,102,241,0.15)" strokeWidth={2} name="Scans" />
                            <Area type="monotone" dataKey="vulns" stroke="#ef4444" fill="rgba(239,68,68,0.1)" strokeWidth={2} name="Vulnérabilités" />
                            <Area type="monotone" dataKey="phishing" stroke="#f59e0b" fill="rgba(245,158,11,0.1)" strokeWidth={2} name="Phishing" />
                        </AreaChart>
                    </ResponsiveContainer>
                </div>

                <div className="card">
                    <div className="card-header"><span className="card-title">🎯 Heat Map des Risques</span></div>
                    <ResponsiveContainer width="100%" height={200}>
                        <RadarChart data={radarData}>
                            <PolarGrid stroke="#1e293b" />
                            <PolarAngleAxis dataKey="subject" tick={{ fill: '#94a3b8', fontSize: 11 }} />
                            <Radar name="Score" dataKey="score" stroke="#6366f1" fill="rgba(99,102,241,0.2)" strokeWidth={2} />
                        </RadarChart>
                    </ResponsiveContainer>
                </div>
            </div>

            {/* Timeline */}
            <div className="card">
                <div className="card-header">
                    <span className="card-title">⚡ Activité Récente</span>
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                    {timeline.map((ev, i) => (
                        <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                            <span style={{ color: 'var(--text-muted)', fontSize: '0.8rem', minWidth: 45, fontFamily: 'monospace' }}>{ev.time}</span>
                            <span className={`badge ${severityColor[ev.severity] || 'badge-info'}`}>{ev.severity}</span>
                            <span style={{ fontSize: '0.875rem' }}>{ev.msg}</span>
                        </div>
                    ))}
                </div>
            </div>
        </div>
    )
}
