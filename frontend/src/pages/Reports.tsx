import { useState, useEffect } from 'react'
import axios from 'axios'
const API = '/api'

export default function Reports() {
    const [summary, setSummary] = useState<any>(null)
    const [generating, setGenerating] = useState(false)

    const loadSummary = async () => {
        try {
            const r = await axios.get(`${API}/reports/summary`)
            setSummary(r.data)
        } catch { /* backend not started yet */ }
    }

    const downloadPDF = async () => {
        setGenerating(true)
        try {
            const r = await axios.get(`${API}/reports/generate`, { responseType: 'blob' })
            const url = URL.createObjectURL(r.data)
            const a = document.createElement('a')
            a.href = url
            a.download = `cyberguard_report_${new Date().toISOString().slice(0, 10)}.pdf`
            a.click()
        } catch { alert('Erreur génération PDF — démarrez le backend') }
        setGenerating(false)
    }

    useEffect(() => { loadSummary() }, [])

    return (
        <div className="fade-in">
            <div className="page-header">
                <h2>📄 Reports & Export</h2>
                <p>Rapport PDF professionnel • ReportLab • Conformité RGPD/NIST/CIS</p>
            </div>

            <div className="grid-2" style={{ marginBottom: 20 }}>
                <div className="card">
                    <div className="card-title" style={{ marginBottom: 16 }}>⬇️ Télécharger le rapport</div>
                    <button onClick={downloadPDF} disabled={generating} className="btn btn-primary" style={{ width: '100%', padding: '14px', fontSize: '1rem' }}>
                        {generating ? <><span className="spinner" /> Génération PDF…</> : '📄 Générer & Télécharger PDF'}
                    </button>
                    <div className="alert-box alert-info" style={{ marginTop: 12 }}>
                        Le rapport inclut: résumé exécutif, vulnérabilités, recommandations prioritaires, conformité RGPD/CIS/NIST, graphiques
                    </div>
                    <div style={{ marginTop: 16 }}>
                        <div className="form-label" style={{ marginBottom: 8 }}>Formats disponibles</div>
                        {[
                            { fmt: '📄 PDF', desc: 'Rapport complet ReportLab', active: true },
                            { fmt: '📊 JSON', desc: 'Données brutes via API', active: true },
                            { fmt: '📋 CSV', desc: 'Export vulnérabilités', active: false },
                        ].map(({ fmt, desc, active }) => (
                            <div key={fmt} style={{ display: 'flex', justifyContent: 'space-between', padding: '8px 0', borderBottom: '1px solid var(--border)' }}>
                                <span>{fmt} — {desc}</span>
                                <span style={{ color: active ? 'var(--green)' : 'var(--text-muted)' }}>{active ? '✅' : '🔜'}</span>
                            </div>
                        ))}
                    </div>
                </div>

                {/* Conformité */}
                <div className="card">
                    <div className="card-title" style={{ marginBottom: 16 }}>⚖️ Conformité & Standards</div>
                    {[
                        { std: 'RGPD (EU 2016/679)', items: ['Anonymisation IP ✅', 'Rétention 90j ✅', 'Signalement 72h CNIL ✅'], color: 'var(--green)' },
                        { std: 'NIST 800-61 (IR)', items: ['Phases IR documentées ✅', 'Playbooks structurés ✅'], color: 'var(--cyan)' },
                        { std: 'CIS Benchmarks', items: ['Firewall audit ✅', 'Password policy ✅'], color: 'var(--accent)' },
                        { std: 'NIST 800-63B (Auth)', items: ['Password strength ✅', 'MFA recommandé ✅'], color: 'var(--purple)' },
                    ].map(({ std, items, color }) => (
                        <div key={std} style={{ marginBottom: 14, paddingLeft: 12, borderLeft: `3px solid ${color}` }}>
                            <div style={{ fontWeight: 700, marginBottom: 4 }}>{std}</div>
                            {items.map(i => <div key={i} style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>{i}</div>)}
                        </div>
                    ))}
                </div>
            </div>

            {/* Summary */}
            {summary && (
                <div className="card">
                    <div className="card-title" style={{ marginBottom: 16 }}>📊 Résumé de la période ({summary.period})</div>
                    <div className="stats-grid">
                        <div className="stat-card"><div className="stat-label">Scans réalisés</div><div className="stat-value">{summary.executive_summary.total_scans}</div></div>
                        <div className="stat-card red"><div className="stat-label">Critiques</div><div className="stat-value">{summary.executive_summary.vulnerabilities.critical}</div></div>
                        <div className="stat-card yellow"><div className="stat-label">High</div><div className="stat-value">{summary.executive_summary.vulnerabilities.high}</div></div>
                        <div className="stat-card"><div className="stat-label">Phishing bloqués</div><div className="stat-value">{summary.executive_summary.phishing_blocked}</div></div>
                        <div className="stat-card green"><div className="stat-label">Incidents résolus</div><div className="stat-value">{summary.executive_summary.incidents_resolved}</div></div>
                        <div className="stat-card green"><div className="stat-label">Grade SSL moyen</div><div className="stat-value">{summary.executive_summary.ssl_grade_avg}</div></div>
                    </div>

                    <div style={{ marginTop: 20 }}>
                        <div className="card-title" style={{ marginBottom: 12 }}>🏆 Top 3 menaces</div>
                        {summary.top_threats.map((t: any) => (
                            <div key={t.rank} style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 10, padding: 12, background: 'var(--bg-secondary)', borderRadius: 8 }}>
                                <div style={{ width: 32, height: 32, borderRadius: '50%', background: 'var(--red)', display: 'flex', alignItems: 'center', justifyContent: 'center', fontWeight: 800, flexShrink: 0 }}>#{t.rank}</div>
                                <div style={{ flex: 1 }}>
                                    <div style={{ fontWeight: 600 }}>{t.name}</div>
                                </div>
                                <span className="badge badge-critical">CVSS {t.cvss}</span>
                            </div>
                        ))}
                    </div>

                    <div className="alert-box alert-success" style={{ marginTop: 12 }}>
                        <strong>Conformité:</strong> {summary.executive_summary.compliance}
                    </div>
                </div>
            )}
        </div>
    )
}
