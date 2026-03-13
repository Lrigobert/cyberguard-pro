import { useState } from 'react'
import axios from 'axios'

const API = '/api'

export default function Osint() {
    const [target, setTarget] = useState('')
    const [qtype, setQtype] = useState('domain')
    const [loading, setLoading] = useState(false)
    const [result, setResult] = useState<any>(null)

    const search = async () => {
        setLoading(true); setResult(null)
        try {
            const r = await axios.post(`${API}/osint/search`, { target, query_type: qtype })
            setResult(r.data)
        } catch { setResult({ error: 'Erreur OSINT' }) }
        setLoading(false)
    }

    const examples: Record<string, string[]> = {
        domain: ['google.com', 'github.com', 'example.com'],
        ip: ['8.8.8.8', '1.1.1.1', '93.184.216.34'],
        email: ['test@example.com', 'admin@company.fr'],
        hash: ['5d41402abc4b2a76b9719d911017c592'],
    }

    return (
        <div className="fade-in">
            <div className="page-header">
                <h2>🌍 OSINT Framework</h2>
                <p>Shodan • WHOIS • crt.sh • HaveIBeenPwned • DNS • Subdomain Enum</p>
            </div>

            <div className="card" style={{ marginBottom: 20 }}>
                <div style={{ display: 'flex', gap: 8, marginBottom: 16, flexWrap: 'wrap' }}>
                    {[['domain', '🌐 Domaine'], ['ip', '📡 IP'], ['email', '📧 Email'], ['hash', '🔐 Hash']].map(([t, l]) => (
                        <button key={t} className={`btn ${qtype === t ? 'btn-primary' : 'btn-outline'}`} onClick={() => setQtype(t)}>{l}</button>
                    ))}
                </div>
                <div className="flex-row">
                    <input className="form-input flex-1" value={target} onChange={e => setTarget(e.target.value)}
                        placeholder={qtype === 'domain' ? 'example.com' : qtype === 'ip' ? '8.8.8.8' : qtype === 'email' ? 'user@domain.com' : 'md5/sha1 hash'} />
                    <button className="btn btn-primary" onClick={search} disabled={loading || !target}>
                        {loading ? <span className="spinner" /> : '🔍 Rechercher'}
                    </button>
                </div>
                <div style={{ display: 'flex', gap: 8, marginTop: 10, flexWrap: 'wrap' }}>
                    {examples[qtype]?.map(ex => (
                        <button key={ex} className="btn btn-outline btn-sm" onClick={() => setTarget(ex)}>{ex}</button>
                    ))}
                </div>
            </div>

            {result && !result.error && (
                <div className="fade-in" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                    {/* WHOIS */}
                    {result.whois && (
                        <div className="card">
                            <div className="card-title" style={{ marginBottom: 12 }}>📋 WHOIS — {target}</div>
                            <div className="grid-2">
                                {Object.entries(result.whois).filter(([k]) => k !== 'error').map(([k, v]: any) => (
                                    <div key={k} style={{ background: 'var(--bg-secondary)', borderRadius: 6, padding: '10px 12px' }}>
                                        <div className="stat-label">{k.replace(/_/g, ' ').toUpperCase()}</div>
                                        <div style={{ fontSize: '0.85rem', fontWeight: 500, marginTop: 2, wordBreak: 'break-all' }}>{String(v).substring(0, 80)}</div>
                                    </div>
                                ))}
                            </div>
                        </div>
                    )}

                    {/* Shodan */}
                    {result.shodan && (
                        <div className="card">
                            <div className="card-title" style={{ marginBottom: 12 }}>📡 Shodan ({result.shodan.source})</div>
                            <div className="grid-2">
                                <div style={{ background: 'var(--bg-secondary)', borderRadius: 6, padding: 12 }}>
                                    <div className="stat-label">Organisation</div>
                                    <div style={{ fontWeight: 600 }}>{result.shodan.org}</div>
                                    <div className="stat-label" style={{ marginTop: 8 }}>Pays</div>
                                    <div>{result.shodan.country}</div>
                                    <div className="stat-label" style={{ marginTop: 8 }}>Ports ouverts</div>
                                    <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', marginTop: 4 }}>
                                        {result.shodan.ports?.map((p: number) => <span key={p} className="badge badge-info">{p}</span>)}
                                    </div>
                                </div>
                                <div style={{ background: 'var(--bg-secondary)', borderRadius: 6, padding: 12 }}>
                                    <div className="stat-label">Vulnérabilités Shodan</div>
                                    {result.shodan.vulns?.length ? result.shodan.vulns.map((v: string) => (
                                        <span key={v} className="badge badge-critical" style={{ marginRight: 4, marginTop: 4, display: 'inline-flex' }}>{v}</span>
                                    )) : <span className="badge badge-success">Aucune détectée</span>}
                                </div>
                            </div>
                        </div>
                    )}

                    {/* Subdomains */}
                    {result.subdomains && (
                        <div className="card">
                            <div className="card-title" style={{ marginBottom: 12 }}>🌿 Sous-domaines (crt.sh) — {result.subdomains.length} trouvés</div>
                            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                                {result.subdomains.map((s: string, i: number) => (
                                    <span key={i} style={{ background: 'var(--bg-secondary)', padding: '4px 10px', borderRadius: 6, fontSize: '0.82rem', fontFamily: 'monospace' }}>{s}</span>
                                ))}
                            </div>
                        </div>
                    )}

                    {/* HIBP */}
                    {result.hibp && (
                        <div className={`card ${result.hibp.breached ? 'alert-error' : 'alert-success'}`}>
                            <div className="card-title" style={{ marginBottom: 8 }}>💥 HaveIBeenPwned</div>
                            {result.hibp.breached ? (
                                <>
                                    <div style={{ color: 'var(--red)', fontWeight: 700, marginBottom: 8 }}>
                                        ⚠️ Compte trouvé dans {result.hibp.count} fuite(s) de données !
                                    </div>
                                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                                        {result.hibp.breaches.map((b: string) => <span key={b} className="badge badge-critical">{b}</span>)}
                                    </div>
                                </>
                            ) : <div style={{ color: 'var(--green)', fontWeight: 700 }}>✅ Aucune fuite détectée</div>}
                        </div>
                    )}

                    {/* VT Hash */}
                    {result.virustotal && (
                        <div className="card">
                            <div className="card-title" style={{ marginBottom: 12 }}>🦠 VirusTotal — Hash Analysis</div>
                            <div className="grid-2">
                                <div style={{ background: 'var(--bg-secondary)', borderRadius: 6, padding: 12 }}>
                                    <div className="stat-label">Détections</div>
                                    <div style={{ fontSize: '1.5rem', fontWeight: 800, color: result.virustotal.positives > 0 ? 'var(--red)' : 'var(--green)' }}>
                                        {result.virustotal.positives}/{result.virustotal.total}
                                    </div>
                                </div>
                                <div style={{ background: 'var(--bg-secondary)', borderRadius: 6, padding: 12 }}>
                                    <div className="stat-label">Famille malware</div>
                                    <div style={{ fontWeight: 600, color: result.virustotal.malware_family === 'clean' ? 'var(--green)' : 'var(--red)' }}>
                                        {result.virustotal.malware_family}
                                    </div>
                                </div>
                            </div>
                        </div>
                    )}
                </div>
            )}
        </div>
    )
}
