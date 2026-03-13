import { useState } from 'react'
import axios from 'axios'
const API = '/api'

export default function PasswordAudit() {
    const [password, setPassword] = useState('')
    const [show, setShow] = useState(false)
    const [loading, setLoading] = useState(false)
    const [result, setResult] = useState<any>(null)
    const [generated, setGenerated] = useState<string[]>([])

    const analyze = async () => {
        if (!password) return
        setLoading(true); setResult(null)
        try {
            const r = await axios.post(`${API}/password/analyze`, { password })
            setResult(r.data)
        } catch { setResult({ error: true }) }
        setLoading(false)
    }

    const generate = async () => {
        const r = await axios.get(`${API}/password/generate?count=5&length=20`)
        setGenerated(r.data.passwords || [])
    }

    const scoreColors = ['var(--red)', 'var(--red)', 'var(--yellow)', 'var(--green)', 'var(--cyan)']

    return (
        <div className="fade-in">
            <div className="page-header">
                <h2>🔑 Password Auditor</h2>
                <p>zxcvbn + HaveIBeenPwned (k-anonymity) + Hashcat benchmarks + NIST 800-63B</p>
            </div>

            <div className="grid-2">
                <div className="card">
                    <div className="card-title" style={{ marginBottom: 16 }}>🔐 Analyser un mot de passe</div>
                    <div className="form-group">
                        <label className="form-label">Mot de passe</label>
                        <div className="flex-row">
                            <input type={show ? 'text' : 'password'} className="form-input flex-1" value={password}
                                onChange={e => setPassword(e.target.value)} onKeyDown={e => e.key === 'Enter' && analyze()} placeholder="Entrez le mot de passe à auditer…" />
                            <button className="btn btn-outline btn-sm" onClick={() => setShow(!show)}>{show ? '🙈' : '👁️'}</button>
                        </div>
                    </div>
                    <button className="btn btn-primary" onClick={analyze} disabled={loading || !password} style={{ width: '100%', marginBottom: 12 }}>
                        {loading ? <span className="spinner" /> : '🔍 Analyser'}
                    </button>
                    <div className="alert-box alert-info">Le mot de passe est hashé SHA1 avant tout envoi (HIBP k-anonymity — jamais envoyé en clair)</div>
                </div>

                <div className="card">
                    <div className="card-title" style={{ marginBottom: 16 }}>⚡ Générateur de mots de passe</div>
                    <button className="btn btn-primary" onClick={generate} style={{ width: '100%', marginBottom: 12 }}>🎲 Générer 5 passwords forts</button>
                    {generated.map((p, i) => (
                        <div key={i} style={{ background: 'var(--bg-secondary)', borderRadius: 6, padding: '8px 12px', marginBottom: 6, fontFamily: 'monospace', fontSize: '0.88rem', cursor: 'pointer', display: 'flex', justifyContent: 'space-between' }}
                            onClick={() => { setPassword(p); navigator.clipboard.writeText(p) }}>
                            <span>{p}</span>
                            <span style={{ color: 'var(--text-muted)', fontSize: '0.72rem' }}>copier</span>
                        </div>
                    ))}
                    <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: 8 }}>Clique sur un password pour le copier & l'analyser</div>
                </div>
            </div>

            {result && !result.error && (
                <div className="fade-in" style={{ marginTop: 20 }}>
                    <div className="grid-2" style={{ marginBottom: 16 }}>
                        {/* Strength */}
                        <div className="card">
                            <div className="card-title" style={{ marginBottom: 16 }}>💪 Force du mot de passe</div>
                            <div style={{ textAlign: 'center', marginBottom: 16 }}>
                                <div style={{ fontSize: '3rem', fontWeight: 900, color: scoreColors[result.strength?.score ?? 0] }}>
                                    {result.strength?.score ?? 0}/4
                                </div>
                                <div style={{ fontSize: '1.1rem', fontWeight: 700, color: scoreColors[result.strength?.score ?? 0] }}>
                                    {result.strength?.label}
                                </div>
                            </div>
                            <div className="score-bar">
                                <div className="score-fill" style={{ width: `${(result.strength?.score / 4) * 100}%`, background: scoreColors[result.strength?.score ?? 0] }} />
                            </div>
                            <div className="grid-2" style={{ marginTop: 12, gap: 8 }}>
                                <div style={{ background: 'var(--bg-secondary)', borderRadius: 6, padding: 10, textAlign: 'center' }}>
                                    <div className="stat-label">Entropie</div>
                                    <div style={{ fontWeight: 700 }}>{result.strength?.entropy_bits} bits</div>
                                </div>
                                <div style={{ background: 'var(--bg-secondary)', borderRadius: 6, padding: 10, textAlign: 'center' }}>
                                    <div className="stat-label">Crack (GPU)</div>
                                    <div style={{ fontWeight: 700, fontSize: '0.85rem' }}>{result.strength?.crack_time_gpu}</div>
                                </div>
                            </div>
                            {result.strength?.feedback?.map((f: string, i: number) => (
                                <div key={i} className="alert-box alert-warning" style={{ marginTop: 8 }}>💡 {f}</div>
                            ))}
                        </div>

                        {/* HIBP + NIST */}
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                            <div className={`card ${result.hibp_check?.pwned ? 'alert-error' : 'alert-success'}`}>
                                <div className="card-title" style={{ marginBottom: 8 }}>💥 HaveIBeenPwned</div>
                                {result.hibp_check?.pwned ? (
                                    <div>
                                        <div style={{ color: 'var(--red)', fontWeight: 700 }}>⛔ COMPROMIS!</div>
                                        <div style={{ fontSize: '0.875rem' }}>Trouvé {result.hibp_check.count.toLocaleString()} fois dans des bases de données de fuites</div>
                                        <div style={{ fontSize: '0.75rem', marginTop: 4, color: 'var(--text-muted)' }}>Source: {result.hibp_check.source}</div>
                                    </div>
                                ) : <div style={{ color: 'var(--green)', fontWeight: 700 }}>✅ Non compromis (introuvable dans les leaks)</div>}
                            </div>

                            <div className="card">
                                <div className="card-title" style={{ marginBottom: 12 }}>📋 NIST 800-63B</div>
                                {Object.entries(result.nist_800_63b?.rules || {}).map(([rule, pass]: any) => (
                                    <div key={rule} style={{ display: 'flex', justifyContent: 'space-between', padding: '6px 0', borderBottom: '1px solid var(--border)' }}>
                                        <span style={{ fontSize: '0.85rem' }}>{rule.replace(/_/g, ' ')}</span>
                                        <span style={{ color: pass ? 'var(--green)' : 'var(--red)' }}>{pass ? '✅' : '❌'}</span>
                                    </div>
                                ))}
                                <div style={{ marginTop: 10, fontWeight: 700 }}>
                                    Conforme NIST: <span style={{ color: result.nist_800_63b?.compliant ? 'var(--green)' : 'var(--red)' }}>
                                        {result.nist_800_63b?.compliant ? '✅ OUI' : '❌ NON'}
                                    </span>
                                </div>
                            </div>
                        </div>
                    </div>

                    {/* Hashcat */}
                    <div className="card">
                        <div className="card-title" style={{ marginBottom: 12 }}>⚡ Hashcat Benchmarks (RTX 4090)</div>
                        <div className="table-wrap">
                            <table>
                                <thead><tr><th>Algorithme</th><th>Estimation crack</th></tr></thead>
                                <tbody>
                                    {Object.entries(result.hashcat_benchmarks || {}).map(([algo, time]: any) => (
                                        <tr key={algo}>
                                            <td><code style={{ color: 'var(--cyan)' }}>{algo}</code></td>
                                            <td>{time}</td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>
            )}
        </div>
    )
}
