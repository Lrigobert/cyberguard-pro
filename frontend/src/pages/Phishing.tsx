import { useState } from 'react'
import axios from 'axios'

const API = '/api'

export default function Phishing() {
    const [url, setUrl] = useState('')
    const [emailHeaders, setEmailHeaders] = useState('')
    const [tab, setTab] = useState<'url' | 'email'>('url')
    const [loading, setLoading] = useState(false)
    const [result, setResult] = useState<any>(null)

    const analyze = async () => {
        setLoading(true); setResult(null)
        try {
            if (tab === 'url') {
                const r = await axios.post(`${API}/phishing/analyze-url`, { url })
                setResult({ type: 'url', ...r.data })
            } else {
                const r = await axios.post(`${API}/phishing/analyze-email`, { headers: emailHeaders })
                setResult({ type: 'email', ...r.data })
            }
        } catch {
            setResult({ error: true })
        }
        setLoading(false)
    }

    const scoreColor = (s: number) => s >= 70 ? 'var(--red)' : s >= 40 ? 'var(--yellow)' : 'var(--green)'
    const sevBadge = (s: string) => ({ critical: 'badge-critical', high: 'badge-high', medium: 'badge-medium', low: 'badge-low' }[s] || 'badge-info')

    return (
        <div className="fade-in">
            <div className="page-header">
                <h2>🎣 Phishing Intelligence</h2>
                <p>Analyse URL + Email Headers (SPF/DKIM/DMARC) + VirusTotal API</p>
            </div>

            <div className="card" style={{ marginBottom: 20 }}>
                <div style={{ display: 'flex', gap: 8, marginBottom: 16 }}>
                    {(['url', 'email'] as const).map(t => (
                        <button key={t} className={`btn ${tab === t ? 'btn-primary' : 'btn-outline'}`} onClick={() => setTab(t)}>
                            {t === 'url' ? '🌐 Analyse URL' : '📧 Analyse Email'}
                        </button>
                    ))}
                </div>

                {tab === 'url' ? (
                    <div className="form-group">
                        <label className="form-label">URL à analyser</label>
                        <div className="flex-row">
                            <input className="form-input flex-1" value={url} onChange={e => setUrl(e.target.value)} placeholder="https://exemple-suspect.ru/login" />
                            <button className="btn btn-primary" onClick={analyze} disabled={loading || !url}>
                                {loading ? <span className="spinner" /> : '🔍 Analyser'}
                            </button>
                        </div>
                    </div>
                ) : (
                    <div className="form-group">
                        <label className="form-label">En-têtes email bruts (coller ici)</label>
                        <textarea className="form-textarea" rows={6} value={emailHeaders} onChange={e => setEmailHeaders(e.target.value)} placeholder="Received: from mail.evil.com...&#10;spf=fail&#10;dkim=fail" />
                        <button className="btn btn-primary" style={{ marginTop: 8 }} onClick={analyze} disabled={loading || !emailHeaders}>
                            {loading ? <span className="spinner" /> : '🔍 Analyser'}
                        </button>
                    </div>
                )}
            </div>

            {/* URLs Exemples */}
            <div className="card" style={{ marginBottom: 20 }}>
                <div className="card-title" style={{ marginBottom: 12 }}>🧪 URLs de test</div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                    {['paypa1-secure.ru/login', 'secure-paypal.ru/verify', 'amazon-security.cn/update', 'https://google.com'].map(u => (
                        <button key={u} className="btn btn-outline btn-sm" onClick={() => { setUrl(u); setTab('url') }}>
                            {u.includes('google') ? '✅' : '🚨'} {u}
                        </button>
                    ))}
                </div>
            </div>

            {result && !result.error && result.type === 'url' && (
                <div className="fade-in">
                    <div className="card" style={{ marginBottom: 16 }}>
                        <div className="card-header">
                            <div className="card-title">📊 Analyse: {result.url?.substring(0, 60)}</div>
                            <span className="badge" style={{ background: scoreColor(result.phishing_score) + '22', color: scoreColor(result.phishing_score), border: `1px solid ${scoreColor(result.phishing_score)}44`, fontSize: '1rem', padding: '4px 14px' }}>
                                {result.phishing_score}/100
                            </span>
                        </div>

                        <div style={{ marginBottom: 16 }}>
                            <div style={{ fontSize: '1.1rem', fontWeight: 700, color: scoreColor(result.phishing_score), marginBottom: 8 }}>
                                {result.risk_level}
                            </div>
                            <div className="score-bar">
                                <div className="score-fill" style={{ width: `${result.phishing_score}%`, background: `linear-gradient(90deg, ${scoreColor(result.phishing_score)}, ${scoreColor(result.phishing_score)}88)` }} />
                            </div>
                            <p style={{ fontSize: '0.875rem', marginTop: 8 }}>{result.recommendation}</p>
                        </div>

                        {/* Indicators */}
                        {result.indicators?.length > 0 && (
                            <div>
                                <div className="form-label" style={{ marginBottom: 8 }}>🚩 Indicateurs de compromission</div>
                                {result.indicators.map((ind: any, i: number) => (
                                    <div key={i} style={{ display: 'flex', alignItems: 'flex-start', gap: 10, marginBottom: 8, padding: '10px 12px', background: 'var(--bg-secondary)', borderRadius: 6 }}>
                                        <span className={`badge ${sevBadge(ind.severity)}`}>{ind.severity}</span>
                                        <div>
                                            <div style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginBottom: 2 }}>{ind.type}</div>
                                            <div style={{ fontSize: '0.875rem' }}>{ind.detail}</div>
                                        </div>
                                    </div>
                                ))}
                            </div>
                        )}
                    </div>

                    {/* VirusTotal */}
                    {result.virustotal && (
                        <div className="card">
                            <div className="card-title" style={{ marginBottom: 12 }}>🔎 VirusTotal Results</div>
                            <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap' }}>
                                <div className="stat-card" style={{ minWidth: 140 }}>
                                    <div className="stat-label">Moteurs positifs</div>
                                    <div className="stat-value" style={{ color: result.virustotal.positives > 0 ? 'var(--red)' : 'var(--green)' }}>
                                        {result.virustotal.positives}/{result.virustotal.total}
                                    </div>
                                </div>
                                {Object.entries(result.virustotal.engines || {}).map(([eng, verdict]: any) => (
                                    <div key={eng} className="stat-card" style={{ minWidth: 120 }}>
                                        <div className="stat-label">{eng}</div>
                                        <div style={{ fontSize: '0.85rem', color: verdict === 'clean' ? 'var(--green)' : 'var(--red)', fontWeight: 700 }}>{verdict}</div>
                                    </div>
                                ))}
                            </div>
                        </div>
                    )}
                </div>
            )}

            {result && result.type === 'email' && (
                <div className="fade-in card">
                    <div className="card-header">
                        <div className="card-title">📧 Analyse Email Headers</div>
                        <span className={`badge badge-${result.phishing_score >= 60 ? 'critical' : result.phishing_score >= 30 ? 'high' : 'success'}`}>
                            Score: {result.phishing_score}/100
                        </span>
                    </div>
                    <div className="grid-3" style={{ marginBottom: 16 }}>
                        {[
                            { label: 'SPF', data: result.spf },
                            { label: 'DKIM', data: result.dkim },
                            { label: 'DMARC', data: result.dmarc },
                        ].map(({ label, data }) => (
                            <div key={label} style={{ background: 'var(--bg-secondary)', borderRadius: 8, padding: 14 }}>
                                <div className="form-label">{label}</div>
                                <div style={{ fontWeight: 700, color: data?.valid ? 'var(--green)' : 'var(--red)', fontSize: '0.95rem' }}>{data?.status}</div>
                            </div>
                        ))}
                    </div>
                    {result.issues?.map((issue: any, i: number) => (
                        <div key={i} className={`alert-box ${issue.severity === 'critical' ? 'alert-error' : 'alert-warning'}`}>
                            <strong>{issue.check}:</strong> {issue.detail}
                        </div>
                    ))}
                </div>
            )}
        </div>
    )
}
