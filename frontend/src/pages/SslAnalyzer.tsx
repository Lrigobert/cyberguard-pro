import { useState } from 'react'
import axios from 'axios'
const API = '/api'

export default function SslAnalyzer() {
    const [host, setHost] = useState('')
    const [loading, setLoading] = useState(false)
    const [result, setResult] = useState<any>(null)

    const analyze = async () => {
        setLoading(true); setResult(null)
        try {
            const r = await axios.post(`${API}/ssl/analyze`, { hostname: host })
            setResult(r.data)
        } catch { setResult({ error: 'Hôte inaccessible ou erreur réseau' }) }
        setLoading(false)
    }

    const gradeColor: Record<string, string> = {
        'A+': 'var(--cyan)', A: 'var(--green)', 'A-': 'var(--green)',
        B: 'var(--yellow)', C: 'var(--orange)', F: 'var(--red)', 'N/A': 'var(--text-muted)'
    }

    return (
        <div className="fade-in">
            <div className="page-header">
                <h2>🔒 SSL/TLS Analyzer</h2>
                <p>Analyse réelle du certificat + versions TLS + HSTS + Mozilla Config</p>
            </div>

            <div className="card" style={{ marginBottom: 20 }}>
                <div className="flex-row">
                    <input className="form-input flex-1" value={host} onChange={e => setHost(e.target.value)}
                        onKeyDown={e => e.key === 'Enter' && analyze()} placeholder="google.com / github.com / example.com" />
                    <button className="btn btn-primary" onClick={analyze} disabled={loading || !host}>
                        {loading ? <span className="spinner" /> : '🔍 Analyser SSL'}
                    </button>
                </div>
                <div style={{ display: 'flex', gap: 8, marginTop: 10 }}>
                    {['google.com', 'github.com', 'expired.badssl.com'].map(h => (
                        <button key={h} className="btn btn-outline btn-sm" onClick={() => setHost(h)}>{h}</button>
                    ))}
                </div>
            </div>

            {result?.error && <div className="alert-box alert-error">{result.error}</div>}

            {result && !result.error && (
                <div className="fade-in">
                    {/* Grade */}
                    <div className="card" style={{ marginBottom: 16, textAlign: 'center' }}>
                        <div style={{ fontSize: '5rem', fontWeight: 900, color: gradeColor[result.grade] || 'var(--text-muted)', lineHeight: 1 }}>
                            {result.grade}
                        </div>
                        <div style={{ fontSize: '1rem', color: 'var(--text-secondary)', marginTop: 8 }}>{result.hostname}:{result.port}</div>
                        <div style={{ marginTop: 8 }}>
                            <span className={`badge ${result.hsts_enabled ? 'badge-success' : 'badge-high'}`}>
                                {result.hsts_enabled ? '✅ HSTS Activé' : '⚠️ HSTS Manquant'}
                            </span>
                        </div>
                    </div>

                    <div className="grid-2" style={{ marginBottom: 16 }}>
                        {/* Certificate */}
                        <div className="card">
                            <div className="card-title" style={{ marginBottom: 12 }}>📜 Certificat SSL</div>
                            {result.certificate?.error ? (
                                <div className="alert-box alert-warning">{result.certificate.error}</div>
                            ) : (
                                <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                                    {[
                                        ['Émetteur', result.certificate?.issuer],
                                        ['Expire dans', `${result.certificate?.days_remaining} jours`],
                                        ['Version', result.certificate?.version],
                                        ['Valide depuis', result.certificate?.not_before?.substring(0, 10)],
                                        ['Expire le', result.certificate?.not_after?.substring(0, 10)],
                                    ].map(([k, v]) => (
                                        <div key={String(k)} style={{ display: 'flex', justifyContent: 'space-between', gap: 8, padding: '6px 0', borderBottom: '1px solid var(--border)' }}>
                                            <span style={{ color: 'var(--text-secondary)', fontSize: '0.82rem' }}>{k}</span>
                                            <span style={{
                                                fontSize: '0.82rem', fontWeight: 500, wordBreak: 'break-all', textAlign: 'right',
                                                color: k === 'Expire dans' && Number(v?.toString().replace(/\D/g, '')) < 30 ? 'var(--red)' : 'inherit'
                                            }}>
                                                {String(v)}
                                            </span>
                                        </div>
                                    ))}
                                </div>
                            )}
                        </div>

                        {/* TLS Versions */}
                        <div className="card">
                            <div className="card-title" style={{ marginBottom: 12 }}>🔐 Versions TLS</div>
                            {Object.entries(result.tls_versions || {}).map(([ver, status]: any) => (
                                <div key={ver} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 0', borderBottom: '1px solid var(--border)' }}>
                                    <span style={{ fontFamily: 'monospace' }}>{ver}</span>
                                    <span className={`badge ${status === 'supported' ?
                                        (['TLSv1.0', 'TLSv1.1'].includes(ver) ? 'badge-critical' : 'badge-success') : 'badge-info'}`}>
                                        {status === 'supported' ? '✅ Supporté' : '❌ Désactivé'}
                                    </span>
                                </div>
                            ))}
                        </div>
                    </div>

                    {/* Vulnerabilities */}
                    {result.vulnerabilities?.length > 0 && (
                        <div className="card" style={{ marginBottom: 16 }}>
                            <div className="card-title" style={{ marginBottom: 12 }}>🚨 Vulnérabilités Détectées</div>
                            {result.vulnerabilities.map((v: any, i: number) => (
                                <div key={i} className="alert-box alert-error">
                                    <strong>{v.id}</strong> — {v.desc}
                                </div>
                            ))}
                        </div>
                    )}

                    {/* Recommendations */}
                    <div className="card">
                        <div className="card-title" style={{ marginBottom: 12 }}>💡 Recommandations</div>
                        {result.recommendations?.map((r: string, i: number) => (
                            <div key={i} className={`alert-box ${r.startsWith('✅') ? 'alert-success' : 'alert-warning'}`}>{r}</div>
                        ))}
                        <a href="https://ssl-config.mozilla.org/" target="_blank" rel="noopener"
                            className="btn btn-outline" style={{ marginTop: 8 }}>
                            🌐 Mozilla SSL Config Generator
                        </a>
                    </div>
                </div>
            )}
        </div>
    )
}
