import { useState } from 'react'
import axios from 'axios'

const API = '/api'

export default function Scanner() {
    const [target, setTarget] = useState('192.168.1.1')
    const [ports, setPorts] = useState('top-1000')
    const [scanType, setScanType] = useState('SYN')
    const [authorizedBy, setAuthorizedBy] = useState('')
    const [loading, setLoading] = useState(false)
    const [result, setResult] = useState<any>(null)
    const [error, setError] = useState('')

    const handleScan = async () => {
        if (!authorizedBy) { setError('⚠️ Autorisation requise : indiquez votre nom/rôle'); return }
        setLoading(true); setError(''); setResult(null)
        try {
            const r = await axios.post(`${API}/scanner/scan`, { target, ports, scan_type: scanType, authorized_by: authorizedBy })
            setResult(r.data)
        } catch (e: any) {
            setError(e.response?.data?.detail || 'Erreur lors du scan')
        }
        setLoading(false)
    }

    const riskBadge = (r: string) => ({ critical: 'badge-critical', high: 'badge-high', medium: 'badge-medium', low: 'badge-low', info: 'badge-info' }[r] || 'badge-info')

    return (
        <div className="fade-in">
            <div className="page-header">
                <h2>🔍 Network Scanner</h2>
                <p>nmap/masscan intégré — Scanning éthique uniquement (scope /24 max)</p>
            </div>

            <div className="grid-2" style={{ marginBottom: 20 }}>
                <div className="card">
                    <div className="card-title" style={{ marginBottom: 16 }}>⚙️ Configuration du Scan</div>

                    {error && <div className="alert-box alert-error">{error}</div>}

                    <div className="form-group">
                        <label className="form-label">Cible (IP / CIDR)</label>
                        <input className="form-input" value={target} onChange={e => setTarget(e.target.value)} placeholder="192.168.1.1 ou 192.168.1.0/24" />
                    </div>
                    <div className="form-row">
                        <div className="form-group">
                            <label className="form-label">Ports</label>
                            <select className="form-select" value={ports} onChange={e => setPorts(e.target.value)}>
                                <option value="top-1000">Top 1000</option>
                                <option value="1-65535">Tous (1-65535)</option>
                                <option value="21,22,23,25,53,80,443,3306,8080">Ports clés</option>
                            </select>
                        </div>
                        <div className="form-group">
                            <label className="form-label">Type de scan</label>
                            <select className="form-select" value={scanType} onChange={e => setScanType(e.target.value)}>
                                <option value="SYN">SYN Stealth (-sS)</option>
                                <option value="UDP">UDP (-sU)</option>
                                <option value="FULL">Complet + Vuln scripts</option>
                            </select>
                        </div>
                    </div>
                    <div className="form-group">
                        <label className="form-label">✅ Autorisé par (obligatoire — conformité éthique)</label>
                        <input className="form-input" value={authorizedBy} onChange={e => setAuthorizedBy(e.target.value)} placeholder="Jean DUPONT — RSSI / Responsable SI" />
                    </div>
                    <button className="btn btn-primary" onClick={handleScan} disabled={loading} style={{ width: '100%' }}>
                        {loading ? <><span className="spinner" /> Scan en cours…</> : '🚀 Lancer le scan'}
                    </button>

                    <div className="alert-box alert-info" style={{ marginTop: 12 }}>
                        <strong>Éthique:</strong> Rate limiting 1 req/sec • Scope max /24 • Logs d'audit RGPD complets
                    </div>
                </div>

                <div className="card">
                    <div className="card-title" style={{ marginBottom: 16 }}>📋 Exemples de Commandes</div>
                    {[
                        'nmap -sS -sV --script vuln 192.168.1.1',
                        'nmap -sU -p 53,161,500 192.168.1.0/24',
                        'nmap --script ssl-enum-ciphers -p 443 target.com',
                        'masscan -p1-65535 192.168.1.0/24 --rate=1000',
                        'nuclei -l targets.txt -t cves/ -c 10',
                    ].map((cmd, i) => (
                        <div key={i} style={{ background: 'var(--bg-secondary)', borderRadius: 6, padding: '8px 12px', marginBottom: 8, fontFamily: 'monospace', fontSize: '0.78rem', cursor: 'pointer', color: 'var(--green)' }}
                            onClick={() => { const parts = cmd.split(' '); if (parts[3]) setTarget(parts[3]) }}>
                            $ {cmd}
                        </div>
                    ))}
                </div>
            </div>

            {result && (
                <div className="fade-in">
                    {/* Summary */}
                    <div className="card" style={{ marginBottom: 16 }}>
                        <div className="card-header">
                            <div className="card-title">🎯 Résultat: {result.target ?? 'N/A'}</div>
                            <span className={`badge badge-${result.risk_level ?? 'info'}`}>
                                Risk: {result.risk_score != null ? `${result.risk_score}/10` : `${result.open_ports ?? 0} ports`}
                            </span>
                        </div>
                        <div className="stats-grid">
                            <div className="stat-card"><div className="stat-label">Ports ouverts</div><div className="stat-value">{result.open_ports ?? 0}</div></div>
                            <div className="stat-card"><div className="stat-label">Ports scannés</div><div className="stat-value">{result.total_ports_scanned ?? result.open_ports ?? '?'}</div></div>
                            <div className="stat-card"><div className="stat-label">Durée</div><div className="stat-value" style={{ fontSize: '1.4rem' }}>{result.duration != null ? `${result.duration}s` : 'N/A'}</div></div>
                            <div className="stat-card"><div className="stat-label">OS détecté</div><div className="stat-value" style={{ fontSize: '0.85rem' }}>{result.os_detection ?? 'N/A'}</div></div>
                        </div>
                        <div style={{ marginTop: 8 }}>
                            <span className="form-label">Commande nmap: </span>
                            <code style={{ fontSize: '0.78rem', color: 'var(--green)' }}>{result.nmap_command ?? 'N/A'}</code>
                        </div>
                        {result.source && (
                            <div className="alert-box alert-info" style={{ marginTop: 8 }}>
                                ℹ️ {result.source}
                                {result.install_hint && <><br /><strong>💡 {result.install_hint}</strong></>}
                            </div>
                        )}
                    </div>

                    {/* Ports Table */}
                    <div className="card">
                        <div className="card-title" style={{ marginBottom: 16 }}>🔌 Ports Ouverts &amp; CVEs</div>
                        {result.ports && result.ports.length > 0 ? (
                            <div className="table-wrap">
                                <table>
                                    <thead>
                                        <tr><th>PORT</th><th>SERVICE</th><th>VERSION</th><th>RISQUE</th><th>CVEs</th></tr>
                                    </thead>
                                    <tbody>
                                        {result.ports.map((p: any, i: number) => (
                                            <tr key={i}>
                                                <td><code style={{ color: 'var(--cyan)' }}>{p.port}/tcp</code></td>
                                                <td>{p.service ?? 'unknown'}</td>
                                                <td style={{ color: 'var(--text-secondary)', fontSize: '0.82rem' }}>{p.version ?? 'N/A'}</td>
                                                <td><span className={`badge ${riskBadge(p.risk ?? 'info')}`}>{p.risk ?? 'info'}</span></td>
                                                <td>
                                                    {(p.cves ?? []).map((cv: any, j: number) => (
                                                        <span key={j} className="badge badge-critical" style={{ marginRight: 4, display: 'inline-flex' }}>
                                                            {cv.id} ({cv.score})
                                                        </span>
                                                    ))}
                                                </td>
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                            </div>
                        ) : (
                            <div className="alert-box alert-info">Aucun port ouvert détecté.</div>
                        )}
                    </div>
                </div>
            )}
        </div>
    )
}
